"""Analysis pipeline: schedules analyzers, merges and scores the results.

The pipeline is independent of the CLI, the web API and storage: it takes a
:class:`~esqa.core.project.Project` and :class:`RunOptions` and returns a
:class:`~esqa.models.RunResult`. Callers persist, compare or render it.
"""

from __future__ import annotations

import os
import re
import threading
import time
import traceback
import unicodedata
import uuid
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from . import __version__
from .analyzers.base import AnalysisCancelled, AnalysisContext, Analyzer, AnalyzerOutput, registry, tool_status_for
from .core.evidence import attach_repro
from .core.git import git_info
from .core.postprocess import load_fp_rules, postprocess, uncompared_analyzers
from .core.project import Project
from .core.utils import record_commands
from .models import Category, Finding, RunResult, RunSummary, Severity, ToolStatus
from .scoring import compute_score
from .standards.compliance import evaluate_compliance

ProgressFn = Callable[[str, float, str], None]

# configuration toggles that are options of another analyzer rather than analyzers
_OPTION_TOGGLES = {"misra": "cppcheck", "gcc_analyzer": "gcc"}
_DEAD_CODE_KINDS = {"dead-code", "unused-function", "unused-variable", "unused-parameter", "always-false"}


@dataclass
class RunOptions:
    only: list[str] | None = None  # run only these analyzers (plus their requirements)
    skip: list[str] = field(default_factory=list)
    jobs: int = field(default_factory=lambda: max(1, (os.cpu_count() or 2)))
    run_build: bool = True
    build_skip_reason: str = "build disabled for this run"
    work_dir: Path | None = None
    baseline: RunResult | None = None
    triage: dict[str, dict] | None = None  # fingerprint -> {state, comment}
    manual_reviews: dict[str, dict] | None = None  # "<standard>/<check>" -> review
    project_id: str | None = None
    run_id: str | None = None
    progress: ProgressFn | None = None
    # structured analyzer state changes for live progress views: {"name", "title", "state", ...}
    # with state pending | running | done | failed | unavailable | skipped
    on_step: Callable[[dict], None] | None = None
    cancel_event: threading.Event | None = None
    # SARIF files of external tools (CodeQL, ...) given by the operator (CLI --sarif); unlike
    # paths in esqa.yml they may lie outside the project. Not handed to baseline runs.
    sarif_files: list[Path] = field(default_factory=list)


def new_run_id() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]


_TR = str.maketrans("çğıöşüÇĞİÖŞÜ", "cgiosuCGIOSU")


def slugify(name: str) -> str:
    """Project id from a name: Turkish and other accented letters become their ASCII base letter
    ("Kör test (geçici)" -> "kor-test-gecici")."""
    ascii_name = unicodedata.normalize("NFKD", name.translate(_TR)).encode("ascii", "ignore").decode("ascii")
    s = re.sub(r"[^a-zA-Z0-9]+", "-", ascii_name).strip("-").lower()
    return s or "project"


def legacy_slugify(name: str) -> str:
    """The id esqa < 1.1 derived (non-ASCII letters dropped); existing projects keep it."""
    s = re.sub(r"[^a-zA-Z0-9]+", "-", name).strip("-").lower()
    return s or "project"


def plan_analyzers(project: Project, opts: RunOptions) -> tuple[list[type[Analyzer]], dict[str, str]]:
    """Return the analyzers to run (topologically ordered) and the skip reasons of the others."""
    reg = registry()
    cfg = project.config
    skipped: dict[str, str] = {}
    wanted: set[str] = set()
    for name in reg:
        if name == "build" and not opts.run_build:
            skipped[name] = opts.build_skip_reason
            continue
        if not cfg.is_enabled(name):
            skipped[name] = "disabled in configuration"
            continue
        if name in opts.skip:
            skipped[name] = "skipped by request"
            continue
        reason = reg[name].not_applicable(project, opts)
        if reason:
            skipped[name] = reason
            continue
        wanted.add(name)
    if opts.only:
        keep: set[str] = set()
        stack = [n for n in opts.only if n in reg]
        while stack:
            n = stack.pop()
            if n in keep:
                continue
            keep.add(n)
            stack.extend(r for r in reg[n].requires if r in reg)
        for n in list(wanted):
            if n not in keep:
                wanted.discard(n)
                skipped[n] = "not selected for this run"
    # topological order (requires + after)
    order: list[str] = []
    state: dict[str, int] = {}

    def visit(n: str) -> None:
        if state.get(n) == 2:
            return
        if state.get(n) == 1:
            raise ValueError(f"analyzer dependency cycle at '{n}'")
        state[n] = 1
        cls = reg[n]
        for dep in (*cls.requires, *cls.after):
            if dep in wanted:
                visit(dep)
        state[n] = 2
        order.append(n)

    for n in sorted(wanted):
        visit(n)
    for n in order:
        missing = [r for r in reg[n].requires if r not in wanted]
        if missing:
            skipped[n] = f"requires {', '.join(missing)} which will not run"
    order = [n for n in order if n not in skipped]
    return [reg[n] for n in order], skipped


class Pipeline:
    def __init__(self, project: Project, opts: RunOptions | None = None):
        self.project = project
        self.opts = opts or RunOptions()
        self.run_id = self.opts.run_id or new_run_id()
        self.work_dir = self.opts.work_dir or (project.root / ".esqa" / "work")
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.cancel = self.opts.cancel_event or threading.Event()
        self._progress_lock = threading.Lock()
        self._done_weight = 0.0
        self._total_weight = 1.0
        self._stage_pct: dict[str, float] = {}

    # ------------------------------------------------------------------ progress
    def _emit(self, stage: str, pct: float, msg: str) -> None:
        if self.opts.progress:
            try:
                self.opts.progress(stage, max(0.0, min(1.0, pct)), msg)
            except Exception:  # noqa: BLE001 - a broken listener must not stop the analysis
                pass

    def _step(self, cls_or_name, state: str, **extra) -> None:
        if not self.opts.on_step:
            return
        name = cls_or_name if isinstance(cls_or_name, str) else cls_or_name.name
        title = name if isinstance(cls_or_name, str) else (cls_or_name.title or name)
        try:
            self.opts.on_step({"name": name, "title": title, "state": state, **extra})
        except Exception:  # noqa: BLE001 - a broken listener must not stop the analysis
            pass

    def _analyzer_progress(self, stage: str, pct: float, msg: str) -> None:
        with self._progress_lock:
            self._stage_pct[stage] = max(self._stage_pct.get(stage, 0.0), min(1.0, pct))
            overall = (self._done_weight + sum(self._stage_pct.values())) / self._total_weight
        self._emit(stage, 0.05 + 0.85 * overall, msg)

    # ------------------------------------------------------------------ run
    def run(self) -> RunResult:
        p = self.project
        t0 = time.monotonic()
        result = RunResult(
            run_id=self.run_id, project_id=self.opts.project_id or slugify(p.config.name or p.root.name),
            project_name=p.config.name or p.root.name, project_root=str(p.root), engine_version=__version__,
            config_snapshot=p.config.model_dump(mode="json"),
        )
        result.git = git_info(p.root)
        self._emit("init", 0.01, f"proje taranıyor: {p.root}")
        ctx = AnalysisContext(project=p, work_dir=self.work_dir, progress=self._analyzer_progress,
                              cancel_event=self.cancel, jobs=self.opts.jobs)
        ctx.put("git_commit", result.git.commit)
        ctx.put("sarif_files", list(self.opts.sarif_files))
        try:
            plan, skipped = plan_analyzers(p, self.opts)
            ctx.log(f"{len(p.files)} dosya bulundu ({len(p.sources())} birinci taraf kaynak)")
            with record_commands(p.root, self.work_dir) as commands:
                statuses, findings, metrics = self._execute(ctx, plan, skipped)
            metrics["evidence"] = {"commands": attach_repro(p, findings, commands)}
            result.tools = statuses
            result.metrics = metrics
            self._emit("postprocess", 0.92, "bulgular birleştiriliyor")
            extra_fp = p.config.analyzer("postprocess").options.get("false_positives", [])
            new_only, base_only = uncompared_analyzers(statuses, self.opts.baseline.tools if self.opts.baseline else [])
            findings, fixed, stats = postprocess(
                p, findings, fp_rules=load_fp_rules(extra_fp),
                baseline=self.opts.baseline.findings if self.opts.baseline else None, triage=self.opts.triage,
                uncompared=(new_only, base_only),
                inactive=getattr(ctx.shared.get("code_model"), "inactive_lines", None))
            for e in stats.get("expired_suppressions", []):
                ctx.log(f"UYARI: {e}")
            if stats.get("uncompared"):
                ctx.log(f"baseline karşılaştırması: {', '.join(sorted(new_only))} baseline analizinde çalışmamış; "
                        f"{stats['uncompared']} bulgusu yeni sayılmadı ('karşılaştırılmadı'). Kalite kapısının yeni "
                        "bulgu koşullarına girmezler; sınır için quality_gate.max_total kullanın")
            if stats.get("not_fixed_uncompared"):
                ctx.log(f"baseline karşılaştırması: {', '.join(sorted(base_only))} bu analizde çalışmadı; baseline'daki "
                        f"{stats['not_fixed_uncompared']} bulgusu 'düzeltildi' sayılmadı")
            result.metrics["postprocess"] = stats
            result.findings = findings
            result.fixed_findings = fixed
            result.baseline_run_id = self.opts.baseline.run_id if self.opts.baseline else None
            self._emit("compliance", 0.95, "standart uyumluluğu değerlendiriliyor")
            result.compliance = evaluate_compliance(p.config, findings, metrics, statuses,
                                                    git=result.git.model_dump(), manual=self.opts.manual_reviews)
            kloc = self._kloc(metrics)
            result.score = compute_score(findings, kloc, p.config, metrics, result.compliance.get("overall_pct"))
            result.summary = build_summary(result)
            result.status = "completed"
        except AnalysisCancelled:
            result.status, result.error = "cancelled", "analysis cancelled by user"
        except Exception as exc:  # noqa: BLE001 - surface any engine error in the run record
            result.status = "failed"
            result.error = f"{type(exc).__name__}: {exc}"
            ctx.log(traceback.format_exc())
        result.finished_at = datetime.now(timezone.utc)
        result.duration_s = round(time.monotonic() - t0, 2)
        result.log = list(ctx._log)
        self._emit("done", 1.0, {"completed": "analiz tamamlandı", "cancelled": "analiz iptal edildi"}.get(
            result.status, f"analiz başarısız: {result.error}"))
        return result

    @staticmethod
    def _kloc(metrics: dict) -> float:
        lines = (metrics.get("complexity") or {}).get("lines") or {}
        return float(lines.get("code", 0)) / 1000.0

    def _execute(self, ctx: AnalysisContext, plan: list[type[Analyzer]], skipped: dict[str, str]):
        cfg = self.project.config
        statuses: dict[str, ToolStatus] = {}
        reg = registry()
        for name, reason in skipped.items():
            st = tool_status_for(reg[name], enabled=False)
            st.notes.append(reason)
            statuses[name] = st
            self._step(reg[name], "skipped", reason=reason)
        findings: list[Finding] = []
        metrics: dict = {}
        runnable: list[type[Analyzer]] = []
        for cls in plan:
            st = tool_status_for(cls, enabled=True)
            statuses[cls.name] = st
            if not st.available:
                st.notes.append(f"{cls.name}: araç bulunamadı, atlandı")
                ctx.log(f"{cls.name}: {st.error}")
                self._step(cls, "unavailable", reason=st.error)
            else:
                runnable.append(cls)
                self._step(cls, "pending")
        self._total_weight = float(max(1, len(runnable)))
        names = {c.name for c in runnable}
        deps = {c.name: {d for d in (*c.requires, *c.after) if d in names} for c in runnable}
        finished: set[str] = set()
        failed: set[str] = set()
        pending = {c.name: c for c in runnable}
        max_workers = max(1, min(len(runnable) or 1, max(2, self.opts.jobs // 2)))
        running: dict[Future, str] = {}
        with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="esqa-an") as pool:
            while pending or running:
                ctx.check_cancel()
                for name in list(pending):
                    if len(running) >= max_workers:
                        break
                    d = deps[name]
                    if not d <= finished:
                        continue
                    cls = pending.pop(name)
                    hard_failed = [r for r in cls.requires if r in failed]
                    if hard_failed:
                        statuses[name].error = f"bağımlı analizör başarısız: {', '.join(hard_failed)}"
                        failed.add(name)
                        finished.add(name)
                        self._step(cls, "failed", error=statuses[name].error)
                        continue
                    self._analyzer_progress(name, 0.0, f"{cls.title or name} başlatıldı")
                    self._step(cls, "running")
                    running[pool.submit(self._run_one, ctx, cls)] = name
                if not running:
                    if pending:  # unsatisfiable (should not happen after planning)
                        for name in list(pending):
                            statuses[name].error = "bağımlılık çözülemedi"
                            pending.pop(name)
                    break
                done, _ = wait(list(running), timeout=0.5, return_when=FIRST_COMPLETED)
                for fut in done:
                    name = running.pop(fut)
                    st = statuses[name]
                    out, dur, err = fut.result()
                    st.ran = err is None
                    st.duration_s = round(dur, 2)
                    if err:
                        st.error = err
                        failed.add(name)
                        ctx.log(f"{name}: HATA {err}")
                    if out is not None:
                        for f in out.findings:  # which analyzer made it: baseline comparison needs it
                            f.extra.setdefault("analyzer", name)
                        findings.extend(out.findings)
                        st.findings = len(out.findings)
                        if out.version:
                            st.version = out.version
                        st.notes.extend(_relative_notes(out.notes[:20], self.project.root))
                        key = reg[name].metrics_key or name
                        if out.metrics:
                            metrics[key] = out.metrics
                    finished.add(name)
                    with self._progress_lock:
                        self._stage_pct.pop(name, None)
                        self._done_weight += 1.0
                    self._analyzer_progress(name, 0.0, f"{name} tamamlandı ({st.findings} bulgu, {st.duration_s}s)")
                    self._step(reg[name], "failed" if err else "done", findings=st.findings, duration_s=st.duration_s,
                               error=err)
                    ctx.log(f"{name}: {st.findings} bulgu, {st.duration_s}s")
        # option toggles shown as tool rows for transparency
        for opt, parent in _OPTION_TOGGLES.items():
            if opt in cfg.analyzers and opt not in statuses:
                parent_st = statuses.get(parent)
                statuses[opt] = ToolStatus(name=opt, available=bool(parent_st and parent_st.available),
                                           version=parent_st.version if parent_st else None,
                                           enabled=cfg.is_enabled(opt) and cfg.is_enabled(parent),
                                           ran=bool(parent_st and parent_st.ran and cfg.is_enabled(opt)),
                                           notes=[f"{parent} analizörünün seçeneği"])
                statuses[opt].findings = sum(
                    1 for f in findings if (opt == "misra" and f.tool == "cppcheck-misra")
                    or (opt == "gcc_analyzer" and f.tool == "gcc-analyzer"))
        order = [c.name for c in plan] + sorted(n for n in statuses if n not in {c.name for c in plan})
        return [statuses[n] for n in order if n in statuses], findings, metrics

    def _run_one(self, ctx: AnalysisContext, cls: type[Analyzer]) -> tuple[AnalyzerOutput | None, float, str | None]:
        t = time.monotonic()
        try:
            ctx.check_cancel()
            inst = cls(ctx)
            out = inst.run()
            return out, time.monotonic() - t, None
        except AnalysisCancelled:
            raise
        except Exception as exc:  # noqa: BLE001 - isolate analyzer failures
            ctx.log(f"{cls.name} exception:\n{traceback.format_exc()}")
            return None, time.monotonic() - t, f"{type(exc).__name__}: {exc}"


def _relative_notes(notes: list[str], root) -> list[str]:
    """Tool notes are shown in the UI and in reports: print paths relative to the project root, as findings do,
    instead of the analysis host's absolute checkout path."""
    prefixes = sorted({str(root).rstrip("/") + "/", str(os.path.realpath(root)).rstrip("/") + "/"}, key=len, reverse=True)
    out = []
    for n in notes:
        for pre in prefixes:
            n = n.replace(pre, "")
        out.append(n)
    return out


def _active_misra_by_rule(run: RunResult, act: list[Finding]) -> None:
    """Replace cppcheck's raw per-rule MISRA counter with the count of active first-party violations.

    The raw counter is incremented for every report cppcheck prints, including third-party code, repeats of the
    same header line from several translation units and findings post-processing later drops; shown next to the
    MISRA KPI it would not add up. The raw value is kept as ``misra_by_rule_raw``. Recomputed on every summary
    so a triage change updates the chart too."""
    cp = run.metrics.get("cppcheck")
    if not isinstance(cp, dict) or "misra_by_rule" not in cp:
        return
    cp.setdefault("misra_by_rule_raw", dict(cp["misra_by_rule"]))
    by_rule: dict[str, int] = {}
    for f in act:
        if f.kind != "misra":
            continue
        for ref in f.standards.get("MISRA C:2012", []):
            rule = ref[5:] if ref.startswith("Rule ") else ref
            by_rule[rule] = by_rule.get(rule, 0) + 1
    cp["misra_by_rule"] = by_rule


def _active_gcc_by_option(run: RunResult, act: list[Finding]) -> None:
    """Same as :func:`_active_misra_by_rule` for the compiler warning chart: the GCC analyzer counts every
    diagnostic it parses, but the "Derleyici uyarısı" KPI counts active GCC findings after duplicates were merged
    into other tools' findings and suppressions applied. The chart is recomputed from those findings and the raw
    counter kept as ``warnings_by_option_raw``."""
    g = run.metrics.get("gcc")
    if not isinstance(g, dict) or "warnings_by_option" not in g:
        return
    g.setdefault("warnings_by_option_raw", dict(g["warnings_by_option"]))
    by_option: dict[str, int] = {}
    for f in act:
        if f.tool in ("gcc", "gcc-analyzer"):
            opt = f.rule_id[4:] if f.rule_id.startswith("gcc:") else f.rule_id
            by_option[opt] = by_option.get(opt, 0) + 1
    g["warnings_by_option"] = dict(sorted(by_option.items(), key=lambda kv: -kv[1]))


def _active_tidy_by_check(run: RunResult, act: list[Finding]) -> None:
    """Same as :func:`_active_gcc_by_option` for the clang-tidy chart (raw counter kept as ``by_check_raw``)."""
    c = run.metrics.get("clang_tidy")
    if not isinstance(c, dict) or "by_check" not in c:
        return
    c.setdefault("by_check_raw", dict(c["by_check"]))
    by_check: dict[str, int] = {}
    for f in act:
        if f.tool == "clang-tidy":
            chk = f.rule_id.split(":", 1)[1] if f.rule_id.startswith("clang-tidy:") else f.rule_id
            by_check[chk] = by_check.get(chk, 0) + 1
    c["by_check"] = dict(sorted(by_check.items(), key=lambda kv: -kv[1]))


def build_summary(run: RunResult) -> RunSummary:
    act = run.active_findings()
    s = RunSummary()
    s.score, s.grade = run.score.overall, run.score.grade
    s.findings_total = len(act)
    for f in act:
        s.by_severity[f.severity.value] = s.by_severity.get(f.severity.value, 0) + 1
        s.by_category[f.category.value] = s.by_category.get(f.category.value, 0) + 1
        s.by_tool[f.tool] = s.by_tool.get(f.tool, 0) + 1
    for sev in Severity:
        s.by_severity.setdefault(sev.value, 0)
    sec = [f for f in act if f.category == Category.SECURITY]
    s.security_vulnerabilities = len(sec)
    s.critical_security = sum(1 for f in sec if f.severity == Severity.CRITICAL)
    s.misra_violations = sum(1 for f in act if f.kind == "misra")
    _active_misra_by_rule(run, act)
    _active_gcc_by_option(run, act)
    _active_tidy_by_check(run, act)
    s.compiler_warnings = sum(1 for f in act if f.tool in ("gcc", "gcc-analyzer"))
    for f in act:
        if f.kind in _DEAD_CODE_KINDS:
            s.dead_code_by_kind[f.kind] = s.dead_code_by_kind.get(f.kind, 0) + 1
    s.dead_code = sum(s.dead_code_by_kind.values())
    m = run.metrics
    cx = m.get("complexity") or {}
    s.avg_complexity = float(cx.get("avg_ccn") or 0.0)
    s.max_complexity = int(cx.get("max_ccn") or 0)
    s.functions = int(cx.get("function_count") or 0)
    s.files = len(cx.get("files") or [])
    s.loc = int((cx.get("lines") or {}).get("code", 0))
    s.duplication_pct = float((m.get("duplication") or {}).get("duplication_pct") or 0.0)
    mem = m.get("memory") or {}
    if mem.get("available"):
        s.ram_used, s.ram_total = mem["ram"]["used"], mem["ram"]["total"]
        s.flash_used, s.flash_total = mem["flash"]["used"], mem["flash"]["total"]
    st = m.get("stack") or {}
    if st.get("available"):
        s.max_stack_bytes = st.get("max_worst_case")
    s.compliance_pct = run.compliance.get("overall_pct") if run.compliance else None
    if run.baseline_run_id:
        s.new_findings = sum(1 for f in act if f.baseline_state == "new")
        s.fixed_findings = len(run.fixed_findings)
    s.suppressed = sum(1 for f in run.findings if f.suppressed and not f.third_party)
    return s


def run_analysis(project: Project, opts: RunOptions | None = None) -> RunResult:
    return Pipeline(project, opts).run()
