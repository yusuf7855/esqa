"""Application service: glue between pipeline, storage and gate.

Used identically by the CLI (``esqa analyze``), the web API (background jobs)
and the git / CI integrations, so that a run started from any entry point
produces the same record.
"""

from __future__ import annotations

import hashlib
import json
import logging
import subprocess
import tempfile
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .config import ProjectConfig, find_config_file, load_config
from .core.postprocess import apply_triage
from .core.project import Project
from .gate import GateResult, evaluate_gate
from .models import RunResult, TriageState
from .pipeline import ProgressFn, RunOptions, build_summary, legacy_slugify, run_analysis, slugify
from .scoring import compute_score
from .standards.compliance import evaluate_compliance
from .storage.db import Store

log = logging.getLogger(__name__)


@dataclass
class AnalysisRequest:
    root: Path
    config_path: Path | None = None
    project_id: str | None = None
    trigger: str = "manual"  # manual | cli | ci | webhook | hook | schedule
    baseline: str | None = "auto"  # auto | none | <run id> | <path/to/run.json> | branch:<name> | git:<ref>
    only: list[str] | None = None
    skip: list[str] | None = None
    run_build: bool = True
    build_skip_reason: str | None = None  # shown in the tool table when run_build is False
    jobs: int | None = None
    run_id: str | None = None
    branch: str | None = None  # branch hint for detached checkouts (webhooks / CI)
    sarif_files: list[Path] = field(default_factory=list)  # operator-given external results (CLI --sarif)


def load_project(root: Path, config_path: Path | None = None) -> Project:
    root = root.resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"project directory not found: {root}")
    cfg_path = config_path or find_config_file(root)
    cfg = load_config(root, cfg_path)
    return Project(root, cfg, cfg_path)


def project_id_for(store: Store | None, project: Project, explicit: str | None = None) -> str:
    if explicit:
        return explicit
    if store is not None:
        for p in store.list_projects():
            if Path(p.root_path).resolve() == project.root:
                return p.id
    name = project.config.name or project.root.name
    if store is not None and slugify(name) != legacy_slugify(name) and store.get_project(legacy_slugify(name)):
        return legacy_slugify(name)
    return slugify(name)


def resolve_baseline(store: Store | None, project_id: str, spec: str | None, branch: str | None,
                     default_branch: str | None = None, exclude: str | None = None) -> RunResult | None:
    if not spec or spec == "none":
        return None
    p = Path(spec)
    if spec.endswith(".json") and p.is_file():
        return RunResult.model_validate_json(p.read_text(encoding="utf-8"))
    if store is None:
        return None
    if spec.startswith("branch:"):
        row = store.latest_run(project_id, branch=spec.split(":", 1)[1], exclude=exclude)
        return store.get_run(row.id) if row else None
    if spec == "auto":
        row = None
        if branch:
            row = store.latest_run(project_id, branch=branch, exclude=exclude)
        if row is None and default_branch and default_branch != branch:
            row = store.latest_run(project_id, branch=default_branch, exclude=exclude)
        if row is None:
            row = store.latest_run(project_id, exclude=exclude)
        return store.get_run(row.id) if row else None
    return store.get_run(spec)


def _git(root: Path, *args: str, timeout: int = 300) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, timeout=timeout)


def resolve_git_ref(root: Path, ref: str) -> str:
    """Commit to compare against for ``git:<ref>``: the merge base of HEAD and *ref*
    (so that only changes introduced on the current branch count as new)."""
    if not ref or ref.startswith("-"):
        raise ValueError(f"geçersiz git referansı: {ref!r}")
    from .core.git import is_project_repo

    if not is_project_repo(root):
        raise ValueError(f"git baseline istendi ancak {root} bir git deposu değil (ya da üst depo bu dizini izlemiyor)")
    candidates = [ref] if ref.startswith(("origin/", "refs/")) or "~" in ref or "^" in ref else [ref, f"origin/{ref}"]
    for cand in candidates:
        rev = _git(root, "rev-parse", "--verify", "--quiet", f"{cand}^{{commit}}")
        if rev.returncode != 0:
            continue
        sha = rev.stdout.strip()
        if "~" in ref or "^" in ref:
            return sha  # explicit ancestor expression: use as is
        mb = _git(root, "merge-base", "HEAD", sha)
        return mb.stdout.strip() if mb.returncode == 0 and mb.stdout.strip() else sha
    raise ValueError(f"baseline git referansı bulunamadı: {ref} (CI'da tam geçmiş için fetch-depth: 0 / GIT_DEPTH: 0 kullanın)")


def baseline_from_git(project: Project, ref: str, *, run_build: bool = True, jobs: int | None = None,
                      only: list[str] | None = None, skip: list[str] | None = None,
                      progress: ProgressFn | None = None,
                      cancel_event: threading.Event | None = None) -> RunResult:
    """Analyse the merge base with *ref* in a temporary git worktree, using the
    current configuration so both sides are measured with the same rules.

    Results are cached in ``.esqa/baselines/`` keyed by commit + configuration +
    engine version, which makes repeated local runs and cached CI jobs cheap."""
    from . import __version__

    sha = resolve_git_ref(project.root, ref)
    head = _git(project.root, "rev-parse", "HEAD").stdout.strip()
    cfg_key = json.dumps(project.config.model_dump(mode="json"), sort_keys=True)
    key = hashlib.sha1(f"{sha}|{cfg_key}|{__version__}|{only}|{skip}|{run_build}".encode()).hexdigest()[:16]
    cache_dir = project.root / ".esqa" / "baselines"
    cache = cache_dir / f"{sha[:12]}-{key}.json"
    if cache.is_file():
        try:
            return RunResult.model_validate_json(cache.read_text(encoding="utf-8"))
        except ValueError:
            log.warning("ignoring unreadable baseline cache %s", cache)
    if progress:
        progress("baseline", 0.0, f"baseline: {ref} ({sha[:10]}) geçici çalışma ağacında analiz ediliyor")
    tmp = Path(tempfile.mkdtemp(prefix="esqa-baseline-"))
    wt = tmp / "src"
    add = _git(project.root, "worktree", "add", "--detach", str(wt), sha)
    if add.returncode != 0:
        raise RuntimeError(f"git worktree oluşturulamadı: {add.stderr.strip()}")
    try:
        if (project.root / ".gitmodules").is_file():
            _git(wt, "submodule", "update", "--init", "--recursive", "--depth", "1", timeout=900)
        base_project = Project(wt, project.config.model_copy(deep=True))
        sub = (lambda s, p, m: progress("baseline", p, f"baseline: {m}")) if progress else None
        opts = RunOptions(only=only, skip=list(skip or []), run_build=run_build, project_id="baseline",
                          progress=sub, cancel_event=cancel_event, work_dir=wt / ".esqa" / "work")
        if jobs:
            opts.jobs = jobs
        base = run_analysis(base_project, opts)
    finally:
        rm = _git(project.root, "worktree", "remove", "--force", str(wt))
        if rm.returncode != 0:
            log.warning("temporary worktree %s could not be removed: %s", wt, rm.stderr.strip())
        _git(project.root, "worktree", "prune")
        try:
            tmp.rmdir()
        except OSError:
            pass
    if base.status != "completed":
        raise RuntimeError(f"baseline analizi başarısız: {base.error}")
    base.git.branch = ref
    if sha == head:
        log.info("baseline commit equals HEAD; no finding will be reported as new")
    cache_dir.mkdir(parents=True, exist_ok=True)
    cache.write_text(base.model_dump_json(), encoding="utf-8")
    return base


def analyze(req: AnalysisRequest, store: Store | None = None, progress: ProgressFn | None = None,
            cancel_event: threading.Event | None = None,
            on_step: Callable[[dict], None] | None = None) -> tuple[RunResult, GateResult]:
    project = load_project(req.root, req.config_path)
    pid = project_id_for(store, project, req.project_id)
    default_branch = None
    triage = manual = None
    if store is not None:
        existing = store.get_project(pid)
        # a name given when the project was registered (UI/API) wins over esqa.yml's
        store.upsert_project(pid, existing.name if existing else (project.config.name or project.root.name),
                             str(project.root), description=project.config.description)
        default_branch = existing.default_branch if existing else None
        triage = store.triage_map(pid)
        manual = store.manual_reviews(pid)
    from .core.git import git_info

    gi = git_info(project.root)
    branch = gi.branch or req.branch or _ci_branch()
    main_progress = progress
    if req.baseline and req.baseline.startswith("git:"):
        # two-phase run: baseline takes the first 40 % of the progress bar
        b_prog = (lambda s, p, m: progress(s, 0.4 * p, m)) if progress else None
        try:
            baseline = baseline_from_git(project, req.baseline[4:], run_build=req.run_build, jobs=req.jobs,
                                         only=req.only, skip=req.skip, progress=b_prog, cancel_event=cancel_event)
        except ValueError as exc:
            # unknown ref (first commit, shallow clone, new branch without upstream): fall back to stored history
            log.warning("%s – falling back to the stored history", exc)
            if progress:
                progress("baseline", 0.0, f"uyarı: {exc}; kayıtlı geçmiş kullanılıyor")
            baseline = resolve_baseline(store, pid, "auto", branch, default_branch, exclude=req.run_id)
        main_progress = (lambda s, p, m: progress(s, 0.4 + 0.6 * p, m)) if progress else None
    else:
        baseline = resolve_baseline(store, pid, req.baseline, branch, default_branch, exclude=req.run_id)
    opts = RunOptions(only=req.only, skip=list(req.skip or []), run_build=req.run_build, baseline=baseline,
                      build_skip_reason=req.build_skip_reason or "build disabled for this run",
                      triage=triage, manual_reviews=manual, project_id=pid, run_id=req.run_id, progress=main_progress,
                      on_step=on_step, cancel_event=cancel_event, work_dir=project.root / ".esqa" / "work",
                      sarif_files=[Path(p).resolve() for p in req.sarif_files])
    if req.jobs:
        opts.jobs = req.jobs
    run = run_analysis(project, opts)
    if not run.git.branch and branch:
        run.git.branch = branch
    gate = evaluate_gate(run, project.config.quality_gate) if run.status == "completed" else GateResult(passed=False)
    if store is not None:
        store.save_run(run, trigger=req.trigger, gate=gate.model_dump())
    return run, gate


def _ci_branch() -> str | None:
    """Branch name provided by common CI systems for detached checkouts."""
    import os

    for var in ("CI_MERGE_REQUEST_SOURCE_BRANCH_NAME", "CI_COMMIT_BRANCH", "GITHUB_HEAD_REF", "GITHUB_REF_NAME",
                "BRANCH_NAME", "BITBUCKET_BRANCH"):
        v = os.environ.get(var)
        if v:
            return v
    return None


def refresh_run(run: RunResult, store: Store | None) -> RunResult:
    """Re-apply the current triage decisions and manual reviews to a stored run
    and recompute compliance, score and summary (stored runs are immutable records;
    this produces the up-to-date view used by the UI and reports)."""
    if store is None:
        return run
    triage = store.triage_map(run.project_id)
    for f in run.findings:
        f.triage, f.triage_comment = TriageState.OPEN, None
    apply_triage(run.findings, triage)
    if run.status != "completed":
        return run
    cfg = ProjectConfig.model_validate(run.config_snapshot) if run.config_snapshot else ProjectConfig()
    run.compliance = evaluate_compliance(cfg, run.findings, run.metrics, run.tools, git=run.git.model_dump(),
                                         manual=store.manual_reviews(run.project_id))
    kloc = float(((run.metrics.get("complexity") or {}).get("lines") or {}).get("code", 0)) / 1000.0
    run.score = compute_score(run.findings, kloc, cfg, run.metrics, run.compliance.get("overall_pct"))
    run.summary = build_summary(run)
    return run


def gate_for(run: RunResult) -> GateResult:
    cfg = ProjectConfig.model_validate(run.config_snapshot) if run.config_snapshot else ProjectConfig()
    return evaluate_gate(run, cfg.quality_gate)


def ensure_config(root: Path) -> ProjectConfig:
    return load_config(root.resolve())
