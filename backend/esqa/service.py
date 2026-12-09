"""Application service: glue between pipeline, storage and gate.

Used identically by the CLI (``esqa analyze``), the web API (background jobs)
and the git / CI integrations, so that a run started from any entry point
produces the same record.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from pathlib import Path

from .config import ProjectConfig, find_config_file, load_config
from .core.postprocess import apply_triage
from .core.project import Project
from .gate import GateResult, evaluate_gate
from .models import RunResult, TriageState
from .pipeline import ProgressFn, RunOptions, build_summary, run_analysis, slugify
from .scoring import compute_score
from .standards.compliance import evaluate_compliance
from .storage.db import Store


@dataclass
class AnalysisRequest:
    root: Path
    config_path: Path | None = None
    project_id: str | None = None
    trigger: str = "manual"  # manual | cli | ci | webhook | hook | schedule
    baseline: str | None = "auto"  # auto | none | <run id> | <path/to/run.json> | branch:<name>
    only: list[str] | None = None
    skip: list[str] | None = None
    run_build: bool = True
    jobs: int | None = None
    run_id: str | None = None
    branch: str | None = None  # branch hint for detached checkouts (webhooks / CI)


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
    return slugify(project.config.name or project.root.name)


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


def analyze(req: AnalysisRequest, store: Store | None = None, progress: ProgressFn | None = None,
            cancel_event: threading.Event | None = None) -> tuple[RunResult, GateResult]:
    project = load_project(req.root, req.config_path)
    pid = project_id_for(store, project, req.project_id)
    default_branch = None
    triage = manual = None
    if store is not None:
        existing = store.get_project(pid)
        store.upsert_project(pid, project.config.name or project.root.name, str(project.root),
                             description=project.config.description)
        default_branch = existing.default_branch if existing else None
        triage = store.triage_map(pid)
        manual = store.manual_reviews(pid)
    from .core.git import git_info

    gi = git_info(project.root)
    branch = gi.branch or req.branch or _ci_branch()
    baseline = resolve_baseline(store, pid, req.baseline, branch, default_branch, exclude=req.run_id)
    opts = RunOptions(only=req.only, skip=list(req.skip or []), run_build=req.run_build, baseline=baseline,
                      triage=triage, manual_reviews=manual, project_id=pid, run_id=req.run_id, progress=progress,
                      cancel_event=cancel_event, work_dir=project.root / ".esqa" / "work")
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
