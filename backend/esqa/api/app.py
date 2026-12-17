"""REST API + web UI server.

Environment:
  ESQA_DATA_DIR          data directory (default ~/.local/share/esqa)
  ESQA_DB_URL            SQLAlchemy database URL (default SQLite in the data dir; PostgreSQL:
                         postgresql+psycopg://user:pass@host/db with the 'postgres' extra)
  ESQA_WORKSPACE         directory for managed git clones (default <data dir>/workspace)
  ESQA_API_TOKEN         if set, every API call except /api/health and signed webhooks needs
                         'Authorization: Bearer <token>' (or ?token=<token> for downloads / SSE)
  ESQA_ALLOWED_ROOTS     ':'-separated directories under which local projects may be registered
  ESQA_MAX_PARALLEL_RUNS number of analyses executed in parallel (default 1)
  ESQA_BUILD_POLICY      when the project's build.command (from the analysed checkout's esqa.yml) may run
                         on this server: manual (default; analyses started through the UI/API, not
                         webhook-triggered ones), always, never. A build command is arbitrary code chosen
                         by whoever can push to the repository.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import queue
import threading
from collections import OrderedDict
from contextlib import asynccontextmanager
from datetime import timezone
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse
from pydantic import BaseModel, Field

from .. import __version__, aifix
from ..analyzers.base import registry, tool_status_for
from ..config import ProjectConfig, find_config_file, load_config
from ..core.postprocess import diff_baseline, uncompared_analyzers
from ..core.evidence import explain
from ..core.utils import run_cmd, safe_relpath
from ..gate import evaluate_gate
from ..models import RunResult, TriageState
from ..pipeline import legacy_slugify, slugify
from ..service import AnalysisRequest, refresh_run
from ..standards.compliance import load_catalog
from ..standards.misra import misra_rule_reference
from ..standards.reference import rule_reference
from ..storage.db import Store, default_data_dir
from .jobs import JobManager, checkout_revision, remote_check, valid_ref

WEB_DIR = Path(__file__).resolve().parent.parent / "web"
SOURCE_EXTS = {".c", ".h", ".cpp", ".hpp", ".cc", ".hh", ".cxx", ".hxx", ".s", ".S", ".ld", ".mk", ".txt", ".yml",
               ".yaml", ".md", ".cmake", ".json", ".inc"}
SOURCE_NAMES = {"Makefile", "makefile", "CMakeLists.txt", "esqa.yml", "esqa.yaml"}
MAX_SOURCE_BYTES = 3 * 1024 * 1024


# --------------------------------------------------------------------------- request models
class AiFeedbackIn(BaseModel):
    """A rejected suggestion and the problems verification found in it (sent back to the model)."""
    proposed: str | None = Field(default=None, max_length=200_000)
    problems: list[str] = Field(default_factory=list, max_length=50)


class AiFixIn(BaseModel):
    file: str
    start: int = Field(ge=1)
    end: int = Field(ge=1)
    file_sha: str
    proposed: str = Field(max_length=200_000)


class ProjectIn(BaseModel):
    id: str | None = None
    name: str | None = None
    path: str | None = None
    repo_url: str | None = None
    default_branch: str | None = None
    description: str | None = None
    # clone in the first analysis (its progress is shown) instead of during this request; the
    # repository and branch are still checked with git ls-remote
    defer_clone: bool = False


class ProjectPatch(BaseModel):
    name: str | None = None
    description: str | None = None
    repo_url: str | None = None
    default_branch: str | None = None


class RunIn(BaseModel):
    baseline: str | None = "auto"
    only: list[str] | None = None
    skip: list[str] | None = None
    build: bool = True
    ref: str | None = None  # branch or commit to check out (managed clones only)


class TriageIn(BaseModel):
    fingerprint: str
    state: TriageState
    comment: str | None = Field(default=None, max_length=4000)
    author: str | None = Field(default=None, max_length=200)


class ReviewIn(BaseModel):
    standard_id: str
    check_id: str
    status: str = Field(pattern="^(pass|fail|not_applicable)$")
    reviewer: str = Field(min_length=1, max_length=200)
    comment: str | None = Field(default=None, max_length=8000)
    evidence: str | None = Field(default=None, max_length=2000)


class ConfigIn(BaseModel):
    content: str = Field(max_length=200_000)


BUILD_POLICIES = ("manual", "always", "never")


def build_policy() -> str:
    value = (os.environ.get("ESQA_BUILD_POLICY") or "manual").strip().lower()
    if value not in BUILD_POLICIES:
        raise RuntimeError(f"ESQA_BUILD_POLICY must be one of {', '.join(BUILD_POLICIES)} (got {value!r})")
    return value


# --------------------------------------------------------------------------- app state
class State:
    def __init__(self) -> None:
        self.store = Store(os.environ.get("ESQA_DB_URL") or None)
        stale = self.store.mark_stale_runs()
        self.jobs = JobManager(self.store)
        self.workspace = Path(os.environ.get("ESQA_WORKSPACE") or (default_data_dir() / "workspace")).resolve()
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.token = os.environ.get("ESQA_API_TOKEN") or None
        self.build_policy = build_policy()
        roots = os.environ.get("ESQA_ALLOWED_ROOTS")
        self.allowed_roots = [Path(r).resolve() for r in roots.split(os.pathsep) if r] if roots else None
        self.versions: dict[str, int] = {}  # project -> triage/review version (cache invalidation)
        self._cache: OrderedDict[tuple[str, int], RunResult] = OrderedDict()
        self._lock = threading.Lock()
        self.stale_runs = stale

    def bump(self, project_id: str) -> None:
        with self._lock:
            self.versions[project_id] = self.versions.get(project_id, 0) + 1

    def run(self, run_id: str) -> RunResult:
        row = self.store.get_run_row(run_id)
        if row is None:
            raise HTTPException(404, "run not found")
        key = (run_id, self.versions.get(row.project_id, 0))
        with self._lock:
            if key in self._cache:
                self._cache.move_to_end(key)
                return self._cache[key]
        run = self.store.get_run(run_id)
        if run is None:
            raise HTTPException(409, f"run is {row.status}; no result yet")
        run = refresh_run(run, self.store)
        with self._lock:
            self._cache[key] = run
            while len(self._cache) > 8:
                self._cache.popitem(last=False)
        return run


def create_app() -> FastAPI:
    st = State()

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        st.jobs.shutdown()

    app = FastAPI(title="esqa – Embedded Software Quality & Security Analyzer", version=__version__,
                  docs_url="/api/docs", openapi_url="/api/openapi.json", redoc_url=None, lifespan=lifespan)
    app.add_middleware(GZipMiddleware, minimum_size=2048)
    app.state.esqa = st

    def require_token(authorization: str | None = Header(default=None)) -> None:
        # enforced globally by the middleware below; kept as an explicit marker on mutating routes
        return None

    auth = [Depends(require_token)]

    @app.middleware("http")
    async def token_guard(request: Request, call_next):
        """With ESQA_API_TOKEN set every API call (except health and signed webhooks) needs the token,
        as 'Authorization: Bearer <token>' or '?token=<token>' (EventSource / download links)."""
        path = request.url.path
        if st.token is not None and path.startswith("/api/") and path != "/api/health" \
                and not path.startswith("/api/webhooks/"):
            hdr = request.headers.get("authorization", "")
            given = hdr[7:].strip() if hdr.startswith("Bearer ") else request.query_params.get("token", "")
            if not given or not hmac.compare_digest(given, st.token):
                return JSONResponse({"detail": "missing or invalid API token"}, status_code=401)
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

    # ------------------------------------------------------------------ meta
    @app.get("/api/health")
    def health() -> dict:
        return {"status": "ok", "version": __version__, "auth": st.token is not None, "build_policy": st.build_policy,
                "active_jobs": st.jobs.active()}

    @app.get("/api/tools")
    def tools() -> list[dict]:
        out = []
        for name, cls in sorted(registry().items()):
            s = tool_status_for(cls, True)
            out.append({"name": name, "title": cls.title, "description": cls.description, "category": cls.category.value,
                        "executable": cls.executable, "available": s.available, "version": s.version, "error": s.error})
        return out

    @app.get("/api/standards")
    def standards() -> dict:
        return load_catalog()

    @app.get("/api/misra/rules")
    def misra_rules() -> list[dict]:
        return misra_rule_reference()

    @app.get("/api/rules")
    def rules() -> dict:
        return rule_reference()

    # ------------------------------------------------------------------ projects
    def _project_out(p) -> dict:
        last = st.store.latest_run(p.id)
        runs = st.store.list_runs(p.id, limit=1)
        current = runs[0] if runs else None
        return {
            "id": p.id, "name": p.name, "root_path": p.root_path, "description": p.description, "repo_url": p.repo_url,
            "default_branch": p.default_branch, "created_at": p.created_at, "updated_at": p.updated_at,
            "webhook_path": f"/api/webhooks/{p.id}/{p.webhook_token}",
            "last_run": _run_row_out(last) if last else None,
            "current_run": _run_row_out(current) if current and current.status in ("queued", "running") else None,
            "run_count": st.store.count_runs(p.id),
        }

    def _get_project(pid: str):
        p = st.store.get_project(pid)
        if p is None:
            raise HTTPException(404, "project not found")
        return p

    @app.get("/api/projects")
    def list_projects() -> list[dict]:
        return [_project_out(p) for p in st.store.list_projects()]

    @app.post("/api/projects", dependencies=auth, status_code=201)
    def create_project(body: ProjectIn) -> dict:
        if not body.path and not body.repo_url:
            raise HTTPException(422, "path or repo_url is required")
        if body.repo_url and not body.path:
            if not body.repo_url.startswith(("https://", "ssh://", "git@", "file://", "/")):
                raise HTTPException(422, "unsupported repository URL")
            if body.repo_url.startswith(("file://", "/")):
                local = Path(body.repo_url.removeprefix("file://")).expanduser().resolve()
                if st.allowed_roots is not None and not any(local.is_relative_to(a) for a in st.allowed_roots):
                    raise HTTPException(403, "local repository is outside ESQA_ALLOWED_ROOTS")
            if body.default_branch and not valid_ref(body.default_branch):
                raise HTTPException(422, "invalid branch name")
            pid = slugify(body.id or body.name or Path(body.repo_url.rstrip("/")).stem)
            root = st.workspace / pid
            existing = st.store.get_project(pid)
            if existing is not None and Path(existing.root_path) != root:
                raise HTTPException(409, f"project id '{pid}' already exists")
            if body.defer_clone and not (root / ".git").is_dir():
                try:
                    remote_check(body.repo_url, body.default_branch)
                except RuntimeError as exc:
                    raise HTTPException(422, str(exc)) from exc
                p = st.store.upsert_project(pid, body.name or Path(body.repo_url.rstrip("/")).stem, str(root),
                                            description=body.description, repo_url=body.repo_url,
                                            default_branch=body.default_branch)
                return _project_out(p)
            try:
                checkout_revision(root, body.repo_url, body.default_branch)
            except RuntimeError as exc:
                raise HTTPException(422, str(exc)) from exc
        else:
            root = Path(body.path).expanduser().resolve()
            if not root.is_dir():
                raise HTTPException(422, f"directory not found: {root}")
            if st.allowed_roots is not None and not any(root.is_relative_to(a) for a in st.allowed_roots):
                raise HTTPException(403, "directory is outside ESQA_ALLOWED_ROOTS")
            pid = None
        try:
            cfg = load_config(root)
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(422, f"invalid esqa.yml: {exc}") from exc
        if pid is None:
            name = body.id or body.name or cfg.name or root.name
            pid = slugify(name)
            legacy = st.store.get_project(legacy_slugify(name))
            if pid != legacy_slugify(name) and legacy is not None and Path(legacy.root_path) == root:
                pid = legacy.id  # registered by an older esqa under the id without the non-ASCII letters
        if st.store.get_project(pid) is not None and Path(st.store.get_project(pid).root_path) != root:
            raise HTTPException(409, f"project id '{pid}' already exists")
        p = st.store.upsert_project(pid, body.name or cfg.name or root.name, str(root), description=body.description,
                                    repo_url=body.repo_url, default_branch=body.default_branch)
        return _project_out(p)

    @app.get("/api/projects/{pid}")
    def get_project(pid: str) -> dict:
        return _project_out(_get_project(pid))

    @app.patch("/api/projects/{pid}", dependencies=auth)
    def patch_project(pid: str, body: ProjectPatch) -> dict:
        p = _get_project(pid)
        p = st.store.upsert_project(pid, body.name or p.name, p.root_path, description=body.description,
                                    repo_url=body.repo_url, default_branch=body.default_branch)
        return _project_out(p)

    @app.delete("/api/projects/{pid}", dependencies=auth, status_code=204)
    def delete_project(pid: str) -> Response:
        if not st.store.delete_project(pid):
            raise HTTPException(404, "project not found")
        return Response(status_code=204)

    @app.get("/api/projects/{pid}/config")
    def get_config(pid: str) -> dict:
        p = _get_project(pid)
        root = Path(p.root_path)
        if not root.is_dir():  # a repository project before its first analysis (clone deferred)
            return {"path": None, "content": "", "effective": ProjectConfig().model_dump(mode="json"),
                    "pending_clone": True}
        path = find_config_file(root)
        content = path.read_text(encoding="utf-8") if path else ""
        effective = load_config(root).model_dump(mode="json")
        return {"path": str(path) if path else None, "content": content, "effective": effective}

    @app.put("/api/projects/{pid}/config", dependencies=auth)
    def put_config(pid: str, body: ConfigIn) -> dict:
        import yaml

        p = _get_project(pid)
        root = Path(p.root_path)
        try:
            raw = yaml.safe_load(body.content) or {}
            if not isinstance(raw, dict):
                raise ValueError("top level must be a mapping")
            ProjectConfig.model_validate({k: v for k, v in raw.items() if k != "project"})
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(422, f"invalid configuration: {exc}") from exc
        path = find_config_file(root) or root / "esqa.yml"
        if root.is_relative_to(st.workspace) and (root / ".git").exists():
            tracked = run_cmd(["git", "-C", str(root), "ls-files", "--error-unmatch", "--", path.name])
            if tracked.returncode == 0:
                # a managed clone is reset to the analysed commit before every run: the edit would be lost
                raise HTTPException(409, f"{path.name} bu depoda sürüm kontrolünde; değişikliği depoya commit edin "
                                         "(sunucudaki klon her analizde ilgili commit'e sıfırlanır)")
        path.write_text(body.content, encoding="utf-8")
        return {"path": str(path), "saved": True}

    @app.get("/api/projects/{pid}/trend")
    def trend(pid: str, limit: int = Query(30, ge=1, le=500), branch: str | None = None) -> list[dict]:
        _get_project(pid)
        return st.store.trend(pid, limit=limit, branch=branch)

    # ------------------------------------------------------------------ runs
    def _run_row_out(r) -> dict:
        return {"id": r.id, "project_id": r.project_id, "status": r.status, "trigger": r.trigger,
                "started_at": r.started_at, "finished_at": r.finished_at, "duration_s": r.duration_s,
                "git_commit": r.git_commit, "git_branch": r.git_branch, "git_message": r.git_message,
                "git_author": r.git_author, "baseline_run_id": r.baseline_run_id, "score": r.score, "grade": r.grade,
                "summary": r.summary, "gate": r.gate, "error": r.error, "progress": r.progress, "stage": r.stage,
                "engine_version": r.engine_version}

    @app.get("/api/projects/{pid}/runs")
    def list_runs(pid: str, limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0),
                  branch: str | None = None) -> dict:
        _get_project(pid)
        return {"total": st.store.count_runs(pid),
                "items": [_run_row_out(r) for r in st.store.list_runs(pid, limit=limit, offset=offset, branch=branch)]}

    @app.post("/api/projects/{pid}/runs", dependencies=auth, status_code=202)
    def start_run(pid: str, body: RunIn) -> dict:
        p = _get_project(pid)
        if body.ref is not None and not valid_ref(body.ref):
            raise HTTPException(422, "invalid git ref")
        root = Path(p.root_path)
        managed = root.is_relative_to(st.workspace)
        allowed = st.build_policy != "never"
        req = AnalysisRequest(root=root, project_id=pid, trigger="manual", baseline=body.baseline, only=body.only,
                              skip=body.skip, run_build=body.build and allowed, branch=body.ref,
                              build_skip_reason=None if allowed else "build.command disabled by server policy (ESQA_BUILD_POLICY=never)")
        prepare = None
        if managed and (body.ref or p.repo_url):
            ref = body.ref or p.default_branch

            def prepare(job, root=root, url=p.repo_url, ref=ref):  # noqa: ANN001
                checkout_revision(root, url, ref, job)
        job = st.jobs.submit(pid, req, prepare=prepare)
        return job.snapshot()

    @app.get("/api/runs/active")
    def active_runs() -> list[dict]:
        return st.jobs.active()

    @app.get("/api/runs/{run_id}")
    def get_run(run_id: str, include_findings: bool = False) -> dict:
        row = st.store.get_run_row(run_id)
        if row is None:
            raise HTTPException(404, "run not found")
        if row.status in ("queued", "running") or st.store.get_run(run_id) is None:
            return {"row": _run_row_out(row), "result": None}
        run = st.run(run_id)
        data = run.model_dump(mode="json", exclude=None if include_findings else {"findings", "fixed_findings"})
        data["findings_count"] = len(run.findings)
        data["fixed_count"] = len(run.fixed_findings)
        cfg = ProjectConfig.model_validate(run.config_snapshot) if run.config_snapshot else ProjectConfig()
        data["gate"] = evaluate_gate(run, cfg.quality_gate).model_dump(mode="json")
        return {"row": _run_row_out(row), "result": data}

    @app.delete("/api/runs/{run_id}", dependencies=auth, status_code=204)
    def delete_run(run_id: str) -> Response:
        st.jobs.cancel(run_id)
        if not st.store.delete_run(run_id):
            raise HTTPException(404, "run not found")
        return Response(status_code=204)

    @app.post("/api/runs/{run_id}/cancel", dependencies=auth)
    def cancel_run(run_id: str) -> dict:
        return {"cancelled": st.jobs.cancel(run_id)}

    @app.get("/api/runs/{run_id}/events")
    def run_events(run_id: str, request: Request) -> StreamingResponse:
        row = st.store.get_run_row(run_id)
        if row is None:
            raise HTTPException(404, "run not found")
        job, q = st.jobs.subscribe(run_id)

        def gen():
            try:
                if job is None:
                    yield f"data: {json.dumps({'type': 'done', 'run_id': run_id, 'status': row.status, 'progress': 1.0})}\n\n"
                    return
                while True:
                    try:
                        ev = q.get(timeout=15)
                    except queue.Empty:
                        yield ": keep-alive\n\n"
                        continue
                    yield f"data: {json.dumps(ev, default=str)}\n\n"
                    if ev.get("type") == "done":
                        return
            finally:
                st.jobs.unsubscribe(job, q)

        return StreamingResponse(gen(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    @app.post("/api/runs/import", dependencies=auth, status_code=201)
    async def import_run(request: Request) -> dict:
        body = await request.body()
        if len(body) > 200 * 1024 * 1024:
            raise HTTPException(413, "result too large")
        try:
            run = RunResult.model_validate_json(body)
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(422, f"invalid run result: {exc}") from exc
        if st.store.get_project(run.project_id) is None:
            # results exported by an older esqa carry the id it derived (non-ASCII letters dropped) and newer ones
            # the transliterated id: keep one history per project
            old = legacy_slugify(run.project_name or "")
            if run.project_name and old != run.project_id and st.store.get_project(old) is not None:
                run.project_id = old
            else:
                st.store.upsert_project(run.project_id, run.project_name, run.project_root)
        cfg = ProjectConfig.model_validate(run.config_snapshot) if run.config_snapshot else ProjectConfig()
        gate = evaluate_gate(run, cfg.quality_gate)
        st.store.save_run(run, trigger="ci", gate=gate.model_dump(mode="json"))
        st.bump(run.project_id)
        return {"run_id": run.run_id, "gate": gate.model_dump(mode="json")}

    # ------------------------------------------------------------------ findings
    def _csv(v: str | None) -> list[str] | None:
        return [x for x in v.split(",") if x] if v else None

    @app.get("/api/runs/{run_id}/findings")
    def findings(run_id: str, severity: str | None = None, category: str | None = None, tool: str | None = None,
                 kind: str | None = None, file: str | None = None, q: str | None = None, state: str = "active",
                 baseline: str | None = None, triage: str | None = None, cwe: int | None = None,
                 standard: str | None = None, misra: str | None = None, cert: str | None = None, fp: str | None = None, sort: str = "severity",
                 limit: int = Query(100, ge=1, le=5000), offset: int = Query(0, ge=0), facets: bool = True) -> dict:
        if st.store.get_run_row(run_id) is None:
            raise HTTPException(404, "run not found")
        total, items = st.store.query_findings(
            run_id, severity=_csv(severity), category=_csv(category), tool=_csv(tool), kind=_csv(kind), file=file,
            search=q, state=state, baseline=baseline, triage=_csv(triage), cwe=cwe, standard=standard, misra=misra, cert=cert,
            fingerprints=_csv(fp), sort=sort, limit=limit, offset=offset)
        out: dict[str, Any] = {"total": total, "items": items}
        if facets:
            out["facets"] = st.store.finding_facets(run_id)
        return out

    @app.get("/api/runs/{run_id}/fixed")
    def fixed(run_id: str) -> list[dict]:
        run = st.run(run_id)
        return [f.model_dump(mode="json") for f in run.fixed_findings]

    @app.get("/api/findings/{fid}")
    def finding(fid: int) -> dict:
        f = st.store.get_finding(fid)
        if f is None:
            raise HTTPException(404, "finding not found")
        return f

    @app.get("/api/findings/{fid}/evidence")
    def finding_evidence(fid: int) -> dict:
        f = st.store.get_finding(fid)
        if f is None:
            raise HTTPException(404, "finding not found")
        rid = st.store.finding_run_id(fid)
        try:
            commands = (st.run(rid).metrics.get("evidence") or {}).get("commands") if rid else None
        except HTTPException:
            commands = None
        return explain(f, commands)

    # ------------------------------------------------------------------ local AI fix suggestions
    def _finding_ctx(fid: int):
        f = st.store.get_finding(fid)
        if f is None:
            raise HTTPException(404, "finding not found")
        rid = st.store.finding_run_id(fid)
        row = st.store.get_run_row(rid) if rid else None
        if row is None:
            raise HTTPException(404, "run not found")
        p = st.store.get_project(row.project_id)
        if p is None:
            raise HTTPException(404, "project not found")
        return f, rid, row, Path(p.root_path).resolve()

    @app.get("/api/ai/status")
    def ai_status() -> dict:
        return aifix.status()

    @app.post("/api/findings/{fid}/ai-fix", dependencies=auth)
    def ai_fix_propose(fid: int, body: AiFeedbackIn | None = None) -> dict:
        f, rid, row, root = _finding_ctx(fid)
        latest = st.store.latest_run(row.project_id)
        if latest is not None and latest.id != rid:
            raise HTTPException(409, "Bu bulgu eski bir analize ait; en son analizdeki bulgudan isteyin.")
        rel = (f.get("location") or {}).get("file")
        target = safe_relpath(root, rel) if rel else None
        done = row.finished_at
        if done is not None and done.tzinfo is None:
            done = done.replace(tzinfo=timezone.utc)
        if target is not None and target.is_file() and done is not None \
                and target.stat().st_mtime > done.timestamp() + 1:
            raise HTTPException(409, "Dosya bu analizden sonra değişmiş; önce analizi yeniden çalıştırın.")
        try:
            return aifix.propose(root, f, body.model_dump() if body and body.proposed else None)
        except aifix.AiFixError as exc:
            raise HTTPException(422, str(exc)) from exc

    @app.post("/api/findings/{fid}/ai-fix/verify", dependencies=auth)
    def ai_fix_verify(fid: int, body: AiFixIn) -> dict:
        f, rid, _row, root = _finding_ctx(fid)
        run = st.run(rid)
        before = [x for x in run.findings if x.location.file == body.file and x.is_active]
        try:
            return aifix.verify(root, f, before, body.file, body.start, body.end, body.file_sha, body.proposed)
        except aifix.AiFixError as exc:
            raise HTTPException(422, str(exc)) from exc

    @app.post("/api/findings/{fid}/ai-fix/apply", dependencies=auth)
    def ai_fix_apply(fid: int, body: AiFixIn) -> dict:
        _f, _rid, _row, root = _finding_ctx(fid)
        try:
            return aifix.apply(root, body.file, body.start, body.end, body.file_sha, body.proposed)
        except aifix.AiFixError as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.post("/api/projects/{pid}/triage", dependencies=auth)
    def set_triage(pid: str, body: TriageIn) -> dict:
        _get_project(pid)
        try:
            res = st.store.set_triage(pid, body.fingerprint, body.state.value, body.comment, body.author)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        st.bump(pid)
        return res

    @app.get("/api/projects/{pid}/triage")
    def triage_history(pid: str, fingerprint: str | None = None) -> dict:
        _get_project(pid)
        return {"current": st.store.triage_map(pid), "history": st.store.triage_history(pid, fingerprint)}

    # ------------------------------------------------------------------ source viewer
    @app.get("/api/runs/{run_id}/files")
    def files(run_id: str) -> list[dict]:
        row = st.store.get_run_row(run_id)
        if row is None:
            raise HTTPException(404, "run not found")
        run = st.run(run_id)
        counts: dict[str, dict[str, int]] = {}
        for f in run.findings:
            if not f.location.file or not f.is_active:
                continue
            c = counts.setdefault(f.location.file, {})
            c[f.severity.value] = c.get(f.severity.value, 0) + 1
        files_metric = (run.metrics.get("complexity") or {}).get("files") or []
        known = {x["file"]: x for x in files_metric}
        names = sorted(set(known) | set(counts))
        return [{"file": n, "findings": counts.get(n, {}), "code": known.get(n, {}).get("code"),
                 "module": known.get(n, {}).get("module")} for n in names]

    @app.get("/api/runs/{run_id}/source")
    def source(run_id: str, path: str) -> dict:
        row = st.store.get_run_row(run_id)
        if row is None:
            raise HTTPException(404, "run not found")
        p = st.store.get_project(row.project_id)
        root = Path(p.root_path if p else st.run(run_id).project_root).resolve()
        target = safe_relpath(root, path)
        if target is None or not target.is_file():
            raise HTTPException(404, "file not found")
        if target.suffix not in SOURCE_EXTS and target.name not in SOURCE_NAMES:
            raise HTTPException(403, "file type not viewable")
        if target.stat().st_size > MAX_SOURCE_BYTES:
            raise HTTPException(413, "file too large")
        text = target.read_text(encoding="utf-8", errors="replace")
        run = st.run(run_id)
        rel = target.relative_to(root).as_posix()
        items = [f.model_dump(mode="json")
                 for f in run.findings if f.location.file == rel]
        stale = row.git_commit is not None and _head_commit(root) not in (None, row.git_commit)
        return {"path": rel, "content": text, "findings": items, "stale": stale}

    # ------------------------------------------------------------------ compliance / reviews
    @app.get("/api/runs/{run_id}/compliance")
    def compliance(run_id: str) -> dict:
        return st.run(run_id).compliance

    @app.post("/api/projects/{pid}/reviews", dependencies=auth)
    def set_review(pid: str, body: ReviewIn) -> dict:
        _get_project(pid)
        res = st.store.set_manual_review(pid, body.standard_id, body.check_id, body.status, body.reviewer,
                                         body.comment, body.evidence)
        st.bump(pid)
        return res

    @app.delete("/api/projects/{pid}/reviews/{standard_id}/{check_id}", dependencies=auth)
    def delete_review(pid: str, standard_id: str, check_id: str) -> dict:
        ok = st.store.delete_manual_review(pid, standard_id, check_id)
        st.bump(pid)
        return {"deleted": ok}

    @app.get("/api/projects/{pid}/reviews")
    def reviews(pid: str) -> dict:
        _get_project(pid)
        return st.store.manual_reviews(pid)

    # ------------------------------------------------------------------ compare / reports
    @app.get("/api/compare")
    def compare(base: str, head: str, limit: int = Query(500, ge=1, le=10000)) -> dict:
        a, b = st.run(base), st.run(head)
        bf = [f.model_copy(deep=True) for f in b.findings]
        fixed_f, diff_stats = diff_baseline(bf, a.findings, uncompared_analyzers(b.tools, a.tools))
        new_f = [f for f in bf if f.baseline_state == "new" and f.is_active]
        keys = ("score", "findings_total", "security_vulnerabilities", "critical_security", "misra_violations",
                "compiler_warnings", "dead_code", "duplication_pct", "avg_complexity", "max_complexity", "ram_used",
                "flash_used", "max_stack_bytes", "compliance_pct", "loc", "functions")
        sa, sb = a.summary.model_dump(), b.summary.model_dump()
        delta = {k: {"base": sa.get(k), "head": sb.get(k),
                     "delta": (sb[k] - sa[k]) if isinstance(sa.get(k), (int, float)) and isinstance(sb.get(k), (int, float)) else None}
                 for k in keys}
        sev = {s: {"base": a.summary.by_severity.get(s, 0), "head": b.summary.by_severity.get(s, 0)}
               for s in ("critical", "high", "medium", "low", "info")}
        return {"base": {"id": a.run_id, "git": a.git.model_dump(), "started_at": a.started_at},
                "head": {"id": b.run_id, "git": b.git.model_dump(), "started_at": b.started_at},
                "delta": delta, "by_severity": sev,
                "new": [f.model_dump(mode="json") for f in sorted(new_f, key=lambda f: -f.severity.rank)[:limit]],
                "fixed": [f.model_dump(mode="json") for f in sorted(fixed_f, key=lambda f: -f.severity.rank)[:limit]],
                "new_count": len(new_f), "fixed_count": len(fixed_f),
                "uncompared_count": diff_stats["uncompared"], "not_fixed_uncompared": diff_stats["not_fixed_uncompared"]}

    @app.get("/api/runs/{run_id}/report.{fmt}")
    def report(run_id: str, fmt: str) -> Response:
        from ..reporting import exporters as ex
        from ..reporting.html import render_html, render_pdf

        run = st.run(run_id)
        cfg = ProjectConfig.model_validate(run.config_snapshot) if run.config_snapshot else ProjectConfig()
        gate = evaluate_gate(run, cfg.quality_gate)
        base = f"esqa-{run.project_id}-{run.git.short_commit or run.run_id}"
        disp = lambda ext: {"Content-Disposition": f'attachment; filename="{base}.{ext}"'}  # noqa: E731
        if fmt == "html":
            return Response(render_html(run, gate), media_type="text/html; charset=utf-8")
        if fmt == "pdf":
            try:
                return Response(render_pdf(run, gate), media_type="application/pdf", headers=disp("pdf"))
            except RuntimeError as exc:
                raise HTTPException(501, str(exc)) from exc
        if fmt == "json":
            return Response(ex.to_json(run), media_type="application/json", headers=disp("esqa.json"))
        if fmt == "sarif":
            return Response(ex.dumps(ex.to_sarif(run)), media_type="application/sarif+json", headers=disp("sarif"))
        if fmt == "gitlab":
            return Response(ex.dumps(ex.to_gitlab_codequality(run)), media_type="application/json",
                            headers=disp("gl-code-quality.json"))
        if fmt == "junit":
            return Response(ex.to_junit(run, gate), media_type="application/xml", headers=disp("junit.xml"))
        if fmt == "cyclonedx":
            return Response(ex.dumps(ex.to_cyclonedx(run)), media_type="application/vnd.cyclonedx+json",
                            headers=disp("cdx.json"))
        if fmt == "csv":
            return Response("﻿" + ex.to_csv(run), media_type="text/csv; charset=utf-8", headers=disp("csv"))
        if fmt == "md":
            return PlainTextResponse(ex.to_markdown(run, gate))
        raise HTTPException(404, "unknown report format")

    # ------------------------------------------------------------------ webhooks (GitHub / GitLab / generic)
    @app.post("/api/webhooks/{pid}/{token}", status_code=202)
    async def webhook(pid: str, token: str, request: Request) -> JSONResponse:
        p = _get_project(pid)
        body = await request.body()
        if len(body) > 25 * 1024 * 1024:
            raise HTTPException(413, "payload too large")
        sig = request.headers.get("x-hub-signature-256")
        gl_token = request.headers.get("x-gitlab-token")
        if not hmac.compare_digest(token, p.webhook_token):
            raise HTTPException(403, "invalid webhook token")
        if sig is not None:
            expected = "sha256=" + hmac.new(p.webhook_token.encode(), body, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(sig, expected):
                raise HTTPException(403, "invalid GitHub signature")
        if gl_token is not None and not hmac.compare_digest(gl_token, p.webhook_token):
            raise HTTPException(403, "invalid GitLab token")
        try:
            payload = json.loads(body or b"{}")
        except ValueError as exc:
            raise HTTPException(400, "invalid JSON") from exc
        info = parse_webhook(request.headers, payload)
        if info is None:
            return JSONResponse({"ignored": True, "reason": "event not relevant"}, status_code=200)
        if info.get("deleted"):
            return JSONResponse({"ignored": True, "reason": "branch deleted"}, status_code=200)
        if any(info.get(k) and not valid_ref(str(info[k])) for k in ("branch", "commit", "target")):
            raise HTTPException(422, "invalid branch or commit name in webhook payload")
        root = Path(p.root_path)
        managed = root.is_relative_to(st.workspace)
        if info.get("target"):
            # managed clones have the remote refs: compare with the merge base of the target branch
            baseline = f"git:origin/{info['target']}" if managed else f"branch:{info['target']}"
        else:
            baseline = "auto"
        allowed = st.build_policy == "always"
        req = AnalysisRequest(root=root, project_id=pid, trigger="webhook", baseline=baseline, branch=info.get("branch"),
                              run_build=allowed, build_skip_reason=None if allowed else
                              f"build.command not run for webhook-triggered analyses (ESQA_BUILD_POLICY={st.build_policy})")
        prepare = None
        if managed:
            def prepare(job, root=root, url=p.repo_url, ref=info.get("commit") or info.get("branch")):  # noqa: ANN001
                checkout_revision(root, url, ref, job)
        job = st.jobs.submit(pid, req, git={"git_commit": info.get("commit"), "git_branch": info.get("branch")},
                             prepare=prepare)
        return JSONResponse({"run_id": job.run_id, "event": info}, status_code=202)

    # ------------------------------------------------------------------ static web UI
    if WEB_DIR.is_dir() and (WEB_DIR / "index.html").is_file():
        index = WEB_DIR / "index.html"

        @app.get("/{full_path:path}", include_in_schema=False)
        def spa(full_path: str) -> Response:
            if full_path.startswith("api/"):
                raise HTTPException(404, "not found")
            target = safe_relpath(WEB_DIR, full_path) if full_path else None
            if target is not None and target.is_file():
                headers = {"Cache-Control": "public, max-age=31536000, immutable"} if "/assets/" in f"/{full_path}" else {}
                return FileResponse(target, headers=headers)
            return FileResponse(index, headers={"Cache-Control": "no-cache"})
    else:
        @app.get("/", include_in_schema=False)
        def no_ui() -> PlainTextResponse:
            return PlainTextResponse("esqa API çalışıyor. Web arayüzü derlenmemiş: 'cd frontend && npm run build'. "
                                     "API belgeleri: /api/docs")

    return app


def _head_commit(root: Path) -> str | None:
    r = run_cmd(["git", "-C", str(root), "rev-parse", "HEAD"], timeout=10)
    return r.stdout.strip() if r.returncode == 0 else None


def parse_webhook(headers, payload: dict) -> dict | None:
    """Normalise GitHub / GitLab / generic push and merge-request events."""
    gh = headers.get("x-github-event")
    gl = headers.get("x-gitlab-event")
    if gh:
        if gh == "ping":
            return None
        if gh == "push":
            ref = payload.get("ref", "")
            if not ref.startswith("refs/heads/"):
                return None
            return {"kind": "push", "branch": ref[len("refs/heads/"):], "commit": payload.get("after"),
                    "deleted": bool(payload.get("deleted"))}
        if gh == "pull_request":
            if payload.get("action") not in ("opened", "synchronize", "reopened", "ready_for_review"):
                return None
            pr = payload.get("pull_request") or {}
            return {"kind": "pull_request", "branch": (pr.get("head") or {}).get("ref"),
                    "commit": (pr.get("head") or {}).get("sha"), "target": (pr.get("base") or {}).get("ref"),
                    "number": pr.get("number")}
        return None
    if gl:
        kind = payload.get("object_kind")
        if kind == "push":
            ref = payload.get("ref", "")
            after = payload.get("checkout_sha") or payload.get("after")
            return {"kind": "push", "branch": ref.replace("refs/heads/", ""), "commit": after,
                    "deleted": after in (None, "0" * 40)}
        if kind == "merge_request":
            a = payload.get("object_attributes") or {}
            if a.get("action") not in ("open", "update", "reopen"):
                return None
            return {"kind": "merge_request", "branch": a.get("source_branch"),
                    "commit": (a.get("last_commit") or {}).get("id"), "target": a.get("target_branch"),
                    "number": a.get("iid")}
        return None
    # generic: {"branch": "...", "commit": "...", "target": "..."}
    if payload.get("branch") or payload.get("commit") or payload.get("ref"):
        ref = payload.get("branch") or str(payload.get("ref", "")).replace("refs/heads/", "")
        return {"kind": "generic", "branch": ref or None, "commit": payload.get("commit"), "target": payload.get("target")}
    return None
