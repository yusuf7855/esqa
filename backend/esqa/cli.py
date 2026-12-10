"""Command line interface.

Exit codes (stable, used by CI integrations):
  0  analysis completed and quality gate passed (or gate not enforced)
  1  quality gate failed
  2  analysis failed / invalid usage
"""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
import textwrap
from pathlib import Path

from . import __version__

EXIT_OK, EXIT_GATE, EXIT_ERROR = 0, 1, 2


class UsageError(Exception):
    """Invalid input or missing data: reported on stderr with exit code 2, never 1 (gate failure)."""
FORMATS = ("json", "html", "pdf", "sarif", "gitlab", "junit", "cyclonedx", "csv", "md")
_EXT = {"json": "esqa.json", "html": "html", "pdf": "pdf", "sarif": "sarif", "gitlab": "gl-code-quality.json",
        "junit": "junit.xml", "cyclonedx": "cdx.json", "csv": "csv", "md": "md"}


def _c(code: str, text: str) -> str:
    if not sys.stdout.isatty() or os.environ.get("NO_COLOR"):
        return text
    return f"\033[{code}m{text}\033[0m"


SEV_CODE = {"critical": "1;31", "high": "31", "medium": "33", "low": "34", "info": "90"}


def _store(args):
    if getattr(args, "no_store", False):
        return None
    return _open_store(args.db)


def _open_store(db: str | None):
    """Open the run store; an unwritable data directory is a usage error with a remedy, not a traceback."""
    from sqlalchemy.exc import OperationalError

    from .storage.db import Store, default_data_dir

    try:
        return Store(db)
    except (OSError, OperationalError) as exc:
        where = db or os.environ.get("ESQA_DB_URL") or str(default_data_dir() / "esqa.db")
        raise UsageError(
            f"veritabanı açılamadı: {where} ({getattr(exc, 'orig', None) or exc}). Yazılabilir bir veri dizini verin "
            "(ESQA_DATA_DIR=<dizin> veya --db sqlite:///<dosya>; Docker'da -v esqa-data:/data) ya da sonucu "
            "geçmişe kaydetmeden çalıştırmak için --no-store kullanın."
        ) from exc


# --------------------------------------------------------------------------- report writing
def write_reports(run, gate, formats: list[str], out_dir: Path, basename: str | None = None) -> list[Path]:
    from .reporting import exporters as ex
    from .reporting.html import render_html, render_pdf

    out_dir.mkdir(parents=True, exist_ok=True)
    base = basename or f"esqa-{run.project_id}-{run.git.short_commit or run.run_id}"
    written = []
    for fmt in formats:
        path = out_dir / f"{base}.{_EXT[fmt]}"
        if fmt == "json":
            path.write_text(ex.to_json(run), encoding="utf-8")
        elif fmt == "html":
            path.write_text(render_html(run, gate), encoding="utf-8")
        elif fmt == "pdf":
            path.write_bytes(render_pdf(run, gate))
        elif fmt == "sarif":
            path.write_text(ex.dumps(ex.to_sarif(run)), encoding="utf-8")
        elif fmt == "gitlab":
            path.write_text(ex.dumps(ex.to_gitlab_codequality(run)), encoding="utf-8")
        elif fmt == "junit":
            path.write_text(ex.to_junit(run, gate), encoding="utf-8")
        elif fmt == "cyclonedx":
            path.write_text(ex.dumps(ex.to_cyclonedx(run)), encoding="utf-8")
        elif fmt == "csv":
            path.write_text(ex.to_csv(run), encoding="utf-8")
        elif fmt == "md":
            path.write_text(ex.to_markdown(run, gate), encoding="utf-8")
        written.append(path)
    return written


def _parse_formats(value: str | None) -> list[str]:
    if not value:
        return []
    fmts = [f.strip().lower() for f in value.split(",") if f.strip()]
    if "all" in fmts:
        return list(FORMATS)
    bad = [f for f in fmts if f not in FORMATS]
    if bad:
        raise UsageError(f"bilinmeyen rapor biçimi: {', '.join(bad)} (geçerli: {', '.join(FORMATS)}, all)")
    return fmts


def print_summary(run, gate, top: int = 10) -> None:
    s = run.summary
    print()
    print(_c("1", f"esqa {run.engine_version} · {run.project_name} · {run.run_id}"
             + (f" · {run.git.branch}@{run.git.short_commit}" if run.git.short_commit else "")))
    if run.status != "completed":
        print(_c("1;31", f"Analiz durumu: {run.status} – {run.error or ''}"))
        return
    print(f"  Kalite skoru     : {_c('1', f'{s.score} ({s.grade})')}  "
          f"[güvenlik {run.score.security}, kalite {run.score.quality}, bellek {run.score.memory}, "
          f"mimari {run.score.architecture}, uyum {run.score.compliance if run.score.compliance is not None else '-'}]")
    sev = " ".join(_c(SEV_CODE[k], f"{k}={s.by_severity.get(k, 0)}") for k in ("critical", "high", "medium", "low", "info"))
    print(f"  Açık bulgular    : {s.findings_total}  ({sev})")
    print(f"  Güvenlik / MISRA : {s.security_vulnerabilities} güvenlik ({s.critical_security} kritik), "
          f"{s.misra_violations} MISRA, {s.compiler_warnings} derleyici uyarısı")
    print(f"  Kod              : {s.files} dosya, {s.loc} satır, {s.functions} fonksiyon, CCN ort {s.avg_complexity} "
          f"maks {s.max_complexity}, tekrar %{s.duplication_pct}")
    mem = [f"{label} {used or 0}/{total} B (%{100 * (used or 0) / total:.1f})"
           for label, used, total in (("RAM", s.ram_used, s.ram_total), ("Flash", s.flash_used, s.flash_total)) if total]
    if s.max_stack_bytes:
        mem.append(f"en kötü stack {s.max_stack_bytes} B")
    if mem:
        print(f"  Bellek           : {', '.join(mem)}")
    if s.compliance_pct is not None:
        print(f"  Standart kontrol : %{s.compliance_pct} (manuel bekleyen {run.compliance.get('manual_pending', 0)})")
    if s.new_findings is not None:
        print(f"  Karşılaştırma    : {s.new_findings} yeni, {s.fixed_findings} düzeltilmiş (baz {run.baseline_run_id})")
    failed_tools = [t for t in run.tools if t.enabled and (t.error or not t.available)]
    for t in failed_tools:
        print(_c("33", f"  ! {t.name}: {t.error or 'mevcut değil'}"))
    act = sorted(run.active_findings(), key=lambda f: -f.severity.rank)
    if top and act:
        print()
        for f in act[:top]:
            print(f"  {_c(SEV_CODE[f.severity.value], f'{f.severity.value:8}')} {f.location.file}:{f.location.line}  {f.title}  [{f.tool}]")
        if len(act) > top:
            print(_c("90", f"  ... ve {len(act) - top} bulgu daha"))
    if gate is not None:
        print()
        print(_c("1;32" if gate.passed else "1;31", gate.summary()))


# --------------------------------------------------------------------------- commands
def cmd_analyze(args) -> int:
    from .service import AnalysisRequest, analyze

    store = _store(args)
    formats = _parse_formats(args.format)
    last = {"stage": None}

    def progress(stage: str, pct: float, msg: str) -> None:
        if args.quiet:
            return
        if sys.stderr.isatty():
            sys.stderr.write(f"\r\033[K[{pct * 100:5.1f}%] {msg[:110]}")
            sys.stderr.flush()
        elif stage != last["stage"] or "tamamlandı" in msg:
            sys.stderr.write(f"[{pct * 100:5.1f}%] {msg}\n")
        last["stage"] = stage

    baseline = args.baseline
    server = args.server or args.upload
    if server and baseline and baseline.startswith("branch:"):
        # CI containers start with an empty local database: take the baseline from the server
        from .service import load_project, project_id_for

        try:
            proj = load_project(Path(args.path), Path(args.config) if args.config else None)
            pid = project_id_for(store, proj, args.project)
            fetched = _fetch_server_baseline(server, args.token, pid, baseline.split(":", 1)[1],
                                             proj.root / ".esqa" / "baselines")
            if fetched is not None:
                baseline = str(fetched)
        except (FileNotFoundError, ValueError) as exc:
            print(f"uyarı: sunucu baseline'ı alınamadı: {exc}", file=sys.stderr)
    req = AnalysisRequest(
        root=Path(args.path), config_path=Path(args.config) if args.config else None, project_id=args.project,
        trigger=args.trigger, baseline=baseline, only=args.only.split(",") if args.only else None,
        skip=args.skip.split(",") if args.skip else None, run_build=not args.no_build, jobs=args.jobs,
        sarif_files=[Path(s) for s in args.sarif or []],
    )
    try:
        run, gate = analyze(req, store=store, progress=progress)
    except (FileNotFoundError, ValueError) as exc:
        print(f"hata: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if not args.quiet and sys.stderr.isatty():
        sys.stderr.write("\r\033[K")
    if not args.quiet:
        print_summary(run, gate, top=args.top)
    out_dir = Path(args.out) if args.out else Path(args.path) / ".esqa" / "reports"
    if formats:
        for p in write_reports(run, gate, formats, out_dir, args.name):
            print(f"  rapor: {p}")
    if args.json_summary:
        Path(args.json_summary).write_text(json.dumps({
            "run_id": run.run_id, "status": run.status, "summary": run.summary.model_dump(mode="json"),
            "gate": gate.model_dump(mode="json")}, indent=2, ensure_ascii=False), encoding="utf-8")
    if args.upload:
        rc = _upload(run, args.upload, args.token)
        if rc:
            return rc
    if run.status != "completed":
        return EXIT_ERROR
    if args.no_fail:
        return EXIT_OK
    return EXIT_OK if gate.passed else EXIT_GATE


def _http_json(url: str, token: str | None, timeout: int = 60):
    import urllib.request

    req = urllib.request.Request(url, headers={"Accept": "application/json",
                                               **({"Authorization": f"Bearer {token}"} if token else {})})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _fetch_server_baseline(server: str, token: str | None, project_id: str, branch: str, cache_dir: Path) -> Path | None:
    """Download the latest completed run of *branch* from an esqa server and store it as a baseline file."""
    import urllib.error
    import urllib.parse

    base = server.rstrip("/")
    try:
        runs = _http_json(f"{base}/api/projects/{urllib.parse.quote(project_id)}/runs?"
                          + urllib.parse.urlencode({"branch": branch, "limit": 20}), token)
        done = [r for r in runs.get("items", []) if r.get("status") == "completed"]
        if not done:
            print(f"uyarı: sunucuda '{branch}' dalı için tamamlanmış analiz yok; baseline kullanılmayacak", file=sys.stderr)
            return None
        data = _http_json(f"{base}/api/runs/{urllib.parse.quote(done[0]['id'])}?include_findings=true", token, timeout=180)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        print(f"uyarı: sunucudan baseline alınamadı ({exc}); yerel geçmiş kullanılacak", file=sys.stderr)
        return None
    result = data.get("result") if isinstance(data, dict) else None
    if not result:
        return None
    cache_dir.mkdir(parents=True, exist_ok=True)
    path = cache_dir / f"server-{done[0]['id']}.json"
    path.write_text(json.dumps(result, ensure_ascii=False), encoding="utf-8")
    print(f"  baseline sunucudan alındı: {done[0]['id']} ({branch})", file=sys.stderr)
    return path


def _upload(run, url: str, token: str | None) -> int:
    import urllib.error
    import urllib.request

    req = urllib.request.Request(url.rstrip("/") + "/api/runs/import", data=run.model_dump_json().encode("utf-8"),
                                 headers={"Content-Type": "application/json",
                                          **({"Authorization": f"Bearer {token}"} if token else {})})
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            print(f"  sunucuya yüklendi: {resp.status}")
            return 0
    except (urllib.error.URLError, OSError) as exc:
        print(f"uyarı: sonuç sunucuya yüklenemedi: {exc}", file=sys.stderr)
        return 0


def _load_run(spec: str, db: str | None):
    from .models import RunResult

    p = Path(spec)
    if p.is_file():
        return RunResult.model_validate_json(p.read_text(encoding="utf-8")), None
    from .service import refresh_run

    store = _open_store(db)
    if spec == "latest" or spec.endswith(":latest"):
        pid = spec[:-len(":latest")] if spec != "latest" else None
        if pid is None:
            projects = store.list_projects()
            if not projects:
                raise UsageError("veritabanında kayıtlı proje yok; önce 'esqa analyze' çalıştırın")
            if len(projects) > 1:
                names = ", ".join(p.id for p in projects)
                raise UsageError(f"birden fazla proje var; '<proje>:latest' kullanın (projeler: {names})")
            pid = projects[0].id
        row = store.latest_run(pid)
        if row is None:
            raise UsageError(f"'{pid}' projesinin tamamlanmış analizi yok")
        spec = row.id
    run = store.get_run(spec)
    if run is None:
        raise UsageError(f"çalıştırma bulunamadı: {spec}")
    return refresh_run(run, store), store


def cmd_report(args) -> int:
    from .service import gate_for

    run, _ = _load_run(args.run, args.db)
    formats = _parse_formats(args.format or "html")
    for p in write_reports(run, gate_for(run), formats, Path(args.out), args.name):
        print(p)
    return EXIT_OK


def cmd_gate(args) -> int:
    from .service import gate_for

    run, _ = _load_run(args.run, args.db)
    gate = gate_for(run)
    print(gate.summary())
    for c in gate.conditions:
        print(f"  {'OK ' if c.passed else 'FAIL'} {c.message}")
    return EXIT_OK if gate.passed else EXIT_GATE


def cmd_serve(args) -> int:
    import uvicorn

    os.environ["ESQA_DB_URL"] = args.db or os.environ.get("ESQA_DB_URL", "")
    if not os.environ["ESQA_DB_URL"]:
        os.environ.pop("ESQA_DB_URL")
    if args.workspace:
        os.environ["ESQA_WORKSPACE"] = str(Path(args.workspace).resolve())
    from .api.app import build_policy

    try:
        policy = build_policy()
    except RuntimeError as exc:
        raise UsageError(str(exc)) from exc
    if args.host not in ("127.0.0.1", "localhost", "::1") and not os.environ.get("ESQA_API_TOKEN"):
        print(f"UYARI: sunucu {args.host} adresinde ESQA_API_TOKEN olmadan açılıyor; ağdaki herkes proje ekleyebilir,\n"
              f"       analiz başlatabilir ve (ESQA_BUILD_POLICY={policy} ile) build komutu çalıştırabilir.", file=sys.stderr)
    uvicorn.run("esqa.api.app:create_app", factory=True, host=args.host, port=args.port, log_level="info",
                reload=args.reload)
    return EXIT_OK


def cmd_doctor(args) -> int:
    from .analyzers.base import registry, tool_status_for
    from .core.codemodel import clang_resource_include
    from .core.utils import tool_version, which

    ok = True
    print(f"esqa {__version__}  (Python {sys.version.split()[0]})")
    for name, cls in sorted(registry().items()):
        st = tool_status_for(cls, True)
        mark = "OK  " if st.available else "YOK "
        ok = ok and st.available
        print(f"  {mark} {name:17} {cls.executable or '(python)':18} {st.version or st.error or ''}")
    for exe in ("arm-none-eabi-gcc", "git"):
        print(f"  {'OK  ' if which(exe) else 'YOK '} {exe:36} {tool_version(exe) if which(exe) else ''}")
    for line in _toolchain_warnings():
        print(line)
    try:
        import clang.cindex  # noqa: F401

        print(f"  OK   libclang (python)                    builtin headers: {clang_resource_include() or 'bulunamadı'}")
    except ImportError:
        ok = False
        print("  YOK  libclang (python)  -> pip install libclang")
    try:
        import weasyprint  # noqa: F401

        print("  OK   weasyprint (PDF)")
    except ImportError:
        print("  YOK  weasyprint (PDF raporu devre dışı)")
    return EXIT_OK if ok else EXIT_ERROR


def _toolchain_warnings() -> list[str]:
    """Doctor lines for compilers that exist but cannot do what ESQA needs from them."""
    from .core.utils import host_gcc, is_clang_driver, run_cmd, tool_version, which

    lines: list[str] = []
    gcc = host_gcc()
    if gcc is None:
        lines.append(f"  YOK  {'gcc':36} (host projeleri için gcc / -fanalyzer / stack analizi)")
    elif is_clang_driver(gcc):
        lines.append(f"  UYARI gcc = clang ({gcc}): -fanalyzer ve -fcallgraph-info yok; host projelerinde gcc ve stack\n"
                     "        analizörleri çalışmaz. GCC kurun (macOS: brew install gcc → gcc-NN otomatik bulunur).")
    else:
        lines.append(f"  OK   {'gcc (host)':36} {tool_version(gcc) or ''}  {gcc}")
    arm = which("arm-none-eabi-gcc")
    if arm:
        # a bare-metal GCC without newlib (Homebrew's arm-none-eabi-gcc formula) cannot build the firmware:
        # ELF/map-based memory analysis and the stack analysis of a build then have nothing to read
        r = run_cmd([arm, "-print-file-name=nano.specs"], timeout=60)
        spec = r.stdout.strip()
        if r.returncode != 0 or not os.path.isabs(spec):
            r = run_cmd([arm, "-print-file-name=libc.a"], timeout=60)
            if r.returncode != 0 or not os.path.isabs(r.stdout.strip()):
                lines.append("  UYARI arm-none-eabi-gcc C kütüphanesi (newlib) olmadan kurulmuş: proje derlemesi ve ELF/map\n"
                             "        tabanlı bellek analizi başarısız olur. Arm GNU Toolchain'i kurun (bkz. docs/02 §4).")
    return lines


def cmd_init(args) -> int:
    from .initconfig import generate_config

    root = Path(args.path).resolve()
    target = root / "esqa.yml"
    if target.exists() and not args.force:
        print(f"{target} zaten var (üzerine yazmak için --force)", file=sys.stderr)
        return EXIT_ERROR
    target.write_text(generate_config(root), encoding="utf-8")
    print(f"oluşturuldu: {target}")
    return EXIT_OK


HOOK_TEMPLATE = """#!/bin/sh
# esqa {kind} hook – installed by 'esqa install-hook'
# Analyses every commit and stores the result (baseline = previous run of the branch).
{guard}
ESQA_BIN="${{ESQA_BIN:-esqa}}"
command -v "$ESQA_BIN" >/dev/null 2>&1 || {{ echo "esqa bulunamadı, analiz atlandı" >&2; exit 0; }}
{runner}
"""


def cmd_ci(args) -> int:
    """Opinionated CI entry point: detect the provider, pick the baseline, write
    the standard report set, publish the MR/PR comment and return the gate result."""
    from . import ci

    root = Path(args.path).resolve()
    ctx = ci.detect()
    baseline = args.baseline or ci.default_baseline(ctx, root)
    out = Path(args.out)
    print(f"esqa ci · sağlayıcı={ctx.provider} · {'merge request ' + str(ctx.mr_id) if ctx.is_merge_request else 'dal ' + str(ctx.source_branch or '-')}"
          f" · baseline={baseline}", file=sys.stderr)
    argv = (["--db", args.db] if args.db else []) + ["analyze", str(root), "--trigger", "ci", "--baseline", baseline, "--format", args.format, "--out", str(out),
            "--name", args.name, "--json-summary", str(out / f"{args.name}.summary.json"), "--top", str(args.top)]
    for flag, val in (("--config", args.config), ("--project", args.project), ("--only", args.only), ("--skip", args.skip),
                      ("--upload", args.upload or os.environ.get("ESQA_URL")), ("--token", args.token)):
        if val:
            argv += [flag, str(val)]
    if args.no_build:
        argv.append("--no-build")
    for s in args.sarif or []:
        argv += ["--sarif", str(Path(s).resolve())]
    if args.no_store or not (args.db or os.environ.get("ESQA_DB_URL")):
        argv.append("--no-store")  # CI containers are ephemeral; history lives on the server (--upload)
    sub_args = build_parser().parse_args(argv)
    rc = cmd_analyze(sub_args)
    md = out / f"{args.name}.md"
    if rc in (EXIT_OK, EXIT_GATE) and md.is_file():
        text = md.read_text(encoding="utf-8")
        if ci.write_job_summary(text):
            print("  GitHub job summary yazıldı", file=sys.stderr)
        if args.comment and ctx.is_merge_request:
            print(f"  MR/PR yorumu: {ci.post_comment(ctx, text)}", file=sys.stderr)
    if args.no_fail and rc == EXIT_GATE:
        return EXIT_OK
    return rc


def cmd_install_hook(args) -> int:
    root = Path(args.path).resolve()
    git_dir = root / ".git"
    if not git_dir.is_dir():
        print(f"{root} bir git deposu değil", file=sys.stderr)
        return EXIT_ERROR
    hooks = git_dir / "hooks"
    hooks.mkdir(exist_ok=True)
    kind = args.type
    db = f' --db "{args.db}"' if args.db else ""
    analyze = f'"$ESQA_BIN" analyze "{root}" --trigger hook --no-build --quiet --top 0{db}'
    if kind == "post-commit":
        # asynchronous: never slow down the developer's commit
        runner = f'( {analyze} --no-fail > "{root}/.esqa/last-hook.log" 2>&1 & )'
        guard = f'mkdir -p "{root}/.esqa"'
    else:  # pre-push: blocking gate on new critical/high findings
        # compare with the merge base of the upstream branch: only what this push introduces can block it
        runner = (f'{analyze} --baseline "git:@{{u}}" || {{ echo "esqa kalite kapısı başarısız – push engellendi '
                  f'(atlamak için --no-verify)" >&2; exit 1; }}')
        guard = ""
    path = hooks / kind
    if path.exists() and not args.force:
        print(f"{path} zaten var (--force ile üzerine yazın)", file=sys.stderr)
        return EXIT_ERROR
    path.write_text(HOOK_TEMPLATE.format(kind=kind, runner=runner, guard=guard), encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    print(f"kuruldu: {path}")
    return EXIT_OK


def cmd_evaluate(args) -> int:
    from .evaluation import evaluate_accuracy, render_accuracy_markdown
    from .models import RunResult

    root = Path(args.path).resolve()
    expected = Path(args.expected) if args.expected else root / "expected_findings.yaml"
    if args.run:
        run = RunResult.model_validate_json(Path(args.run).read_text(encoding="utf-8"))
    else:
        from .service import AnalysisRequest, analyze

        run, _ = analyze(AnalysisRequest(root=root, baseline="none", run_build=not args.no_build, trigger="evaluate"),
                         store=None)
    result = evaluate_accuracy(run, expected, root)
    md = render_accuracy_markdown(result, run)
    if args.out:
        Path(args.out).write_text(md, encoding="utf-8")
        print(f"yazıldı: {args.out}")
    if args.json:
        Path(args.json).write_text(json.dumps(result, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    m = result["metrics"]
    print(f"Tespit: {m['detected']}/{m['expected']} (%{m['recall_pct']}) · temiz dosyalarda yanlış pozitif: "
          f"{m['clean_file_false_positives']} · tespit edilemeyen: {', '.join(result['missed_ids']) or '-'}")
    if m.get("known_limits"):
        print(f"Statik analiz kapsamı dışındaki bilinen hatalar (orana dahil değil): {m['known_limits']} "
              f"({m['known_limits_detected']} tespit edildi)")
    for c in result.get("lost_extra_true_positives", []):
        print(f"GERİLEME: doğrulanmış ek gerçek hata artık raporlanmıyor: {c['file']}:{c['line']} {c['rule']}")
    return EXIT_OK if m["recall_pct"] >= args.min_recall else EXIT_GATE


def cmd_projects(args) -> int:
    store = _store(args)
    if args.action == "list":
        for p in store.list_projects():
            print(f"{p.id:30} {p.name:30} {p.root_path}  ({store.count_runs(p.id)} analiz)")
    elif args.action == "add":
        from .service import load_project, project_id_for

        proj = load_project(Path(args.target))
        pid = project_id_for(None, proj, args.project)
        store.upsert_project(pid, proj.config.name or proj.root.name, str(proj.root),
                             repo_url=args.repo, default_branch=args.branch)
        print(f"eklendi: {pid}")
    elif args.action == "remove":
        print("silindi" if store.delete_project(args.target) else "bulunamadı")
    return EXIT_OK


def cmd_runs(args) -> int:
    store = _store(args)
    for r in store.list_runs(args.project, limit=args.limit):
        gate = "" if not r.gate else ("gate:OK " if r.gate.get("passed") else "gate:FAIL")
        print(f"{r.id}  {r.status:9} {r.started_at:%Y-%m-%d %H:%M}  {r.git_branch or '-':15} {(r.git_commit or '')[:8]:8} "
              f"skor {r.score if r.score is not None else '-':>5} {r.grade or '':2} {gate} "
              f"bulgu {(r.summary or {}).get('findings_total', '-')}")
    return EXIT_OK


def cmd_triage(args) -> int:
    store = _store(args)
    try:
        res = store.set_triage(args.project, args.fingerprint, args.state, args.comment,
                               args.author or os.environ.get("USER"))
    except ValueError as exc:
        print(f"hata: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(json.dumps(res, ensure_ascii=False))
    return EXIT_OK


def cmd_compare(args) -> int:
    from .core.postprocess import diff_baseline, uncompared_analyzers

    a, _ = _load_run(args.base, args.db)
    b, _ = _load_run(args.head, args.db)
    head_only, base_only = uncompared_analyzers(b.tools, a.tools)
    fixed, diff_stats = diff_baseline(b.findings, a.findings, (head_only, base_only))
    new = [f for f in b.active_findings() if f.baseline_state == "new"]
    print(f"skor: {a.score.overall} -> {b.score.overall}   açık bulgu: {a.summary.findings_total} -> {b.summary.findings_total}")
    print(f"yeni: {len(new)}  düzeltilmiş: {len(fixed)}")
    if head_only or base_only:
        print(f"karşılaştırılmadı (yalnız bir analizde çalışan analizörler: {', '.join(sorted(head_only | base_only))}): "
              f"{diff_stats['uncompared']} bulgu yeni, {diff_stats['not_fixed_uncompared']} bulgu düzeltilmiş sayılmadı")
    for f in sorted(new, key=lambda f: -f.severity.rank)[: args.top]:
        print(f"  + {f.severity.value:8} {f.location.file}:{f.location.line} {f.title}")
    for f in sorted(fixed, key=lambda f: -f.severity.rank)[: args.top]:
        print(f"  - {f.severity.value:8} {f.location.file}:{f.location.line} {f.title}")
    return EXIT_OK


# --------------------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="esqa", formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Embedded Software Quality & Security Analyzer",
        epilog=textwrap.dedent("""\
            örnekler:
              esqa init ./firmware
              esqa analyze ./firmware --format html,pdf,sarif --out reports/
              esqa analyze . --baseline branch:main --format gitlab,junit,md   # CI merge request
              esqa serve --port 8000
            çıkış kodları: 0 = geçti, 1 = kalite kapısı başarısız, 2 = analiz hatası"""))
    p.add_argument("--version", action="version", version=f"esqa {__version__}")
    p.add_argument("--db", help="veritabanı URL'i (varsayılan: $ESQA_DB_URL veya ~/.local/share/esqa/esqa.db)")
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("analyze", help="projeyi analiz et")
    a.add_argument("path", nargs="?", default=".")
    a.add_argument("-c", "--config", help="esqa.yml yolu (varsayılan: proje kökü)")
    a.add_argument("-f", "--format", help=f"rapor biçimleri, virgülle: {','.join(FORMATS)},all")
    a.add_argument("-o", "--out", help="rapor dizini (varsayılan: <proje>/.esqa/reports)")
    a.add_argument("--name", help="rapor dosya adı tabanı")
    a.add_argument("--baseline", default="auto",
                   help="auto | none | <run-id> | <run.json> | branch:<dal> | git:<ref> (ref ile merge-base geçici worktree'de analiz edilir)")
    a.add_argument("--project", help="proje kimliği (varsayılan: yapılandırmadaki ad)")
    a.add_argument("--only", help="yalnızca bu analizörler (virgülle)")
    a.add_argument("--skip", help="bu analizörleri atla (virgülle)")
    a.add_argument("--no-build", action="store_true", help="build.command çalıştırma")
    a.add_argument("--sarif", action="append", metavar="DOSYA",
                   help="harici aracın SARIF sonucunu (CodeQL vb.) bulgulara kat; tekrarlanabilir")
    a.add_argument("-j", "--jobs", type=int)
    a.add_argument("--trigger", default="cli", help=argparse.SUPPRESS)
    a.add_argument("--no-store", action="store_true", help="sonucu veritabanına kaydetme")
    a.add_argument("--no-fail", action="store_true", help="kalite kapısı başarısız olsa da 0 ile çık")
    a.add_argument("--json-summary", help="özet + kapı sonucunu bu dosyaya yaz")
    a.add_argument("--upload", help="sonucu esqa sunucusuna gönder (http://host:port)")
    a.add_argument("--server", help="branch:<dal> baseline'ını bu esqa sunucusundan al (varsayılan: --upload adresi)")
    a.add_argument("--token", default=os.environ.get("ESQA_TOKEN"), help="sunucu API anahtarı")
    a.add_argument("--top", type=int, default=10, help="konsolda gösterilecek bulgu sayısı")
    a.add_argument("-q", "--quiet", action="store_true")
    a.set_defaults(func=cmd_analyze)

    ci_p = sub.add_parser("ci", help="CI/CD hattı için: sağlayıcıyı algıla, baseline seç, raporla, MR yorumu yaz")
    ci_p.add_argument("path", nargs="?", default=".")
    ci_p.add_argument("-c", "--config")
    ci_p.add_argument("--baseline", help="varsayılan: MR'da git:origin/<hedef dal>, dal hattında git:HEAD~1")
    ci_p.add_argument("-f", "--format", default="sarif,gitlab,junit,cyclonedx,html,md,json")
    ci_p.add_argument("-o", "--out", default="esqa-reports")
    ci_p.add_argument("--name", default="esqa", help="rapor dosya adı tabanı (sabit ad CI artefakt yolları için)")
    ci_p.add_argument("--project")
    ci_p.add_argument("--only")
    ci_p.add_argument("--skip")
    ci_p.add_argument("--no-build", action="store_true")
    ci_p.add_argument("--sarif", action="append", metavar="DOSYA", help="harici SARIF sonucu (CodeQL vb.); tekrarlanabilir")
    ci_p.add_argument("--upload", help="sonucu esqa sunucusuna gönder (varsayılan: $ESQA_URL)")
    ci_p.add_argument("--token", default=os.environ.get("ESQA_TOKEN"))
    ci_p.add_argument("--comment", action=argparse.BooleanOptionalAction, default=True,
                      help="MR/PR'a kalıcı özet yorumu yaz (GITHUB_TOKEN / ESQA_GITLAB_TOKEN gerekir)")
    ci_p.add_argument("--no-store", action="store_true")
    ci_p.add_argument("--no-fail", action="store_true", help="kapı başarısız olsa da 0 ile çık (yalnız raporla)")
    ci_p.add_argument("--top", type=int, default=15)
    ci_p.set_defaults(func=cmd_ci)

    r = sub.add_parser("report", help="kayıtlı bir analizden rapor üret")
    r.add_argument("run", help="run kimliği, <proje>:latest, latest veya run JSON dosyası")
    r.add_argument("-f", "--format")
    r.add_argument("-o", "--out", default=".")
    r.add_argument("--name")
    r.set_defaults(func=cmd_report)

    g = sub.add_parser("gate", help="kalite kapısını değerlendir (çıkış kodu ile)")
    g.add_argument("run", help="run kimliği, <proje>:latest, latest veya run JSON dosyası")
    g.set_defaults(func=cmd_gate)

    c = sub.add_parser("compare", help="iki analizi karşılaştır")
    c.add_argument("base", help="run kimliği, <proje>:latest veya run JSON dosyası")
    c.add_argument("head", help="run kimliği, <proje>:latest veya run JSON dosyası")
    c.add_argument("--top", type=int, default=30)
    c.set_defaults(func=cmd_compare)

    s = sub.add_parser("serve", help="web arayüzü ve REST API")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8000)
    s.add_argument("--workspace", help="git depolarının klonlanacağı dizin")
    s.add_argument("--reload", action="store_true")
    s.set_defaults(func=cmd_serve)

    d = sub.add_parser("doctor", help="kurulu araçları kontrol et")
    d.set_defaults(func=cmd_doctor)

    i = sub.add_parser("init", help="esqa.yml oluştur (otomatik algılama)")
    i.add_argument("path", nargs="?", default=".")
    i.add_argument("--force", action="store_true")
    i.set_defaults(func=cmd_init)

    h = sub.add_parser("install-hook", help="git hook kur (her commit'te analiz)")
    h.add_argument("path", nargs="?", default=".")
    h.add_argument("--type", choices=("post-commit", "pre-push"), default="post-commit")
    h.add_argument("--force", action="store_true")
    h.set_defaults(func=cmd_install_hook)

    e = sub.add_parser("evaluate", help="beklenen bulgu listesine göre doğruluk ölçümü")
    e.add_argument("path", nargs="?", default=".")
    e.add_argument("--expected", help="expected_findings.yaml (varsayılan: <path>/expected_findings.yaml)")
    e.add_argument("--run", help="hazır run JSON dosyası (yoksa analiz çalıştırılır)")
    e.add_argument("--out", help="Markdown rapor yolu")
    e.add_argument("--json", help="JSON sonuç yolu")
    e.add_argument("--no-build", action="store_true")
    e.add_argument("--min-recall", type=float, default=0.0)
    e.set_defaults(func=cmd_evaluate)

    pr = sub.add_parser("projects", help="kayıtlı projeler")
    pr.add_argument("action", choices=("list", "add", "remove"))
    pr.add_argument("target", nargs="?")
    pr.add_argument("--project")
    pr.add_argument("--repo")
    pr.add_argument("--branch")
    pr.set_defaults(func=cmd_projects)

    rn = sub.add_parser("runs", help="bir projenin analiz geçmişi")
    rn.add_argument("project")
    rn.add_argument("--limit", type=int, default=20)
    rn.set_defaults(func=cmd_runs)

    t = sub.add_parser("triage", help="bulgu durumunu ayarla (yanlış pozitif, kabul edilen risk ...)")
    t.add_argument("project")
    t.add_argument("fingerprint")
    t.add_argument("state", choices=("open", "confirmed", "false_positive", "accepted_risk", "wont_fix", "fixed"))
    t.add_argument("--comment")
    t.add_argument("--author")
    t.set_defaults(func=cmd_triage)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except UsageError as exc:
        print(f"hata: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        return EXIT_ERROR
    except BrokenPipeError:
        return EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())

