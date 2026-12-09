"""Background analysis jobs with progress streaming.

A small in-process job manager is enough for a team server (analyses are CPU
bound and run in worker threads that call external tools). Progress is kept in
memory for Server-Sent Events and mirrored into the database (throttled) so
that the UI shows the right state after a reload or from another browser.
"""

from __future__ import annotations

import os
import queue
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from ..core.utils import log, run_cmd
from ..pipeline import new_run_id
from ..service import AnalysisRequest, analyze
from ..storage.db import Store


@dataclass
class Job:
    run_id: str
    project_id: str
    request: AnalysisRequest
    cancel: threading.Event = field(default_factory=threading.Event)
    progress: float = 0.0
    stage: str = "queued"
    message: str = "kuyrukta"
    status: str = "queued"
    events: list[dict] = field(default_factory=list)
    subscribers: list[queue.Queue] = field(default_factory=list)
    started: float = field(default_factory=time.time)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def snapshot(self) -> dict:
        return {"run_id": self.run_id, "project_id": self.project_id, "status": self.status,
                "progress": round(self.progress, 4), "stage": self.stage, "message": self.message}


class JobManager:
    def __init__(self, store: Store, max_parallel: int | None = None):
        self.store = store
        n = max_parallel or int(os.environ.get("ESQA_MAX_PARALLEL_RUNS", "1"))
        self.pool = ThreadPoolExecutor(max_workers=max(1, n), thread_name_prefix="esqa-job")
        self.jobs: dict[str, Job] = {}
        self._project_locks: dict[str, threading.Lock] = {}
        self._lock = threading.Lock()
        self.prepare_hooks: list[Callable[[Job], None]] = []

    # ------------------------------------------------------------------ submit
    def submit(self, project_id: str, request: AnalysisRequest, git: dict | None = None,
               prepare: Callable[[Job], None] | None = None) -> Job:
        run_id = request.run_id or new_run_id()
        request.run_id = run_id
        request.project_id = project_id
        job = Job(run_id=run_id, project_id=project_id, request=request)
        self.store.create_run(run_id, project_id, trigger=request.trigger, **(git or {}))
        with self._lock:
            self.jobs[run_id] = job
            plock = self._project_locks.setdefault(project_id, threading.Lock())
        self.pool.submit(self._execute, job, plock, prepare)
        return job

    def _execute(self, job: Job, plock: threading.Lock, prepare) -> None:
        with plock:  # one analysis per project at a time (shared work dir / checkout)
            if job.cancel.is_set():
                self._finish(job, "cancelled", "iptal edildi")
                self.store.update_run_progress(job.run_id, 1.0, "cancelled", status="cancelled")
                return
            job.status = "running"
            self._emit(job, "init", 0.0, "analiz başlatılıyor")
            try:
                if prepare is not None:
                    prepare(job)
                run, gate = analyze(job.request, store=self.store, progress=lambda s, p, m: self._emit(job, s, p, m),
                                    cancel_event=job.cancel)
                self._finish(job, run.status, gate.summary() if run.status == "completed" else (run.error or run.status),
                             extra={"score": run.score.overall, "grade": run.score.grade, "gate": gate.passed})
            except Exception as exc:  # noqa: BLE001
                log.exception("job %s failed", job.run_id)
                self.store.update_run_progress(job.run_id, 1.0, f"hata: {exc}"[:200], status="failed")
                with self.store.Session.begin() as s:
                    from ..storage.db import RunRow

                    row = s.get(RunRow, job.run_id)
                    if row is not None:
                        row.error = f"{type(exc).__name__}: {exc}"
                self._finish(job, "failed", str(exc))

    # ------------------------------------------------------------------ progress
    def _emit(self, job: Job, stage: str, pct: float, msg: str) -> None:
        with job.lock:
            job.progress = max(job.progress, pct)
            job.stage, job.message = stage, msg
            ev = {"type": "progress", **job.snapshot(), "t": round(time.time() - job.started, 2)}
            job.events.append(ev)
            if len(job.events) > 500:
                job.events = job.events[-300:]
            subs = list(job.subscribers)
        for q in subs:
            q.put(ev)
        now = time.time()
        last = getattr(job, "_last_db", 0.0)
        if now - last > 1.0 or pct >= 1.0:
            job._last_db = now  # type: ignore[attr-defined]
            try:
                self.store.update_run_progress(job.run_id, job.progress, msg)
            except Exception:  # noqa: BLE001 - progress persistence is best effort
                pass

    def _finish(self, job: Job, status: str, msg: str, extra: dict | None = None) -> None:
        with job.lock:
            job.status = status
            job.progress = 1.0
            job.message = msg
            ev = {"type": "done", **job.snapshot(), **(extra or {})}
            job.events.append(ev)
            subs = list(job.subscribers)
        for q in subs:
            q.put(ev)

    def subscribe(self, run_id: str) -> tuple[Job | None, queue.Queue]:
        q: queue.Queue = queue.Queue()
        job = self.jobs.get(run_id)
        if job is not None:
            with job.lock:
                for ev in job.events[-1:]:
                    q.put(ev)
                if job.status in ("completed", "failed", "cancelled"):
                    q.put({"type": "done", **job.snapshot()})
                else:
                    job.subscribers.append(q)
        return job, q

    def unsubscribe(self, job: Job | None, q: queue.Queue) -> None:
        if job is None:
            return
        with job.lock:
            if q in job.subscribers:
                job.subscribers.remove(q)

    def cancel(self, run_id: str) -> bool:
        job = self.jobs.get(run_id)
        if job is None or job.status in ("completed", "failed", "cancelled"):
            return False
        job.cancel.set()
        self._emit(job, "cancel", job.progress, "iptal isteniyor")
        return True

    def active(self) -> list[dict]:
        return [j.snapshot() for j in self.jobs.values() if j.status in ("queued", "running")]

    def shutdown(self) -> None:
        for j in self.jobs.values():
            j.cancel.set()
        self.pool.shutdown(wait=False, cancel_futures=True)


# --------------------------------------------------------------------------- git workspace
_REF_RE = re.compile(r"^(?!-)(?!.*\.\.)[A-Za-z0-9._/@+~^-]{1,250}$")


def valid_ref(ref: str) -> bool:
    """A branch, tag or commit name that cannot be mistaken for a git option."""
    return bool(_REF_RE.match(ref)) and not ref.endswith((".lock", "/", "."))


def checkout_revision(repo_dir: Path, repo_url: str | None, ref: str | None, job: Job | None = None) -> dict:
    """Clone (first time) or fetch the repository and check out ``ref`` (commit or branch)."""
    if ref is not None and not valid_ref(ref):
        raise RuntimeError(f"geçersiz git referansı: {ref!r}")
    def step(msg: str) -> None:
        if job is not None:
            job.message = msg

    repo_dir.parent.mkdir(parents=True, exist_ok=True)
    if not (repo_dir / ".git").is_dir():
        if not repo_url:
            raise RuntimeError("proje bir git deposu değil ve repo_url tanımlı değil")
        step(f"klonlanıyor: {repo_url}")
        r = run_cmd(["git", "clone", "--no-tags", "--", repo_url, str(repo_dir)], timeout=1800)
        if r.returncode != 0:
            raise RuntimeError(f"git clone başarısız: {r.stderr.strip()[-500:]}")
    if repo_url:
        step("git fetch")
        r = run_cmd(["git", "-C", str(repo_dir), "fetch", "--prune", "origin"], timeout=900)
        if r.returncode != 0:
            raise RuntimeError(f"git fetch başarısız: {r.stderr.strip()[-500:]}")
    if ref:
        target = ref
        if run_cmd(["git", "-C", str(repo_dir), "rev-parse", "--verify", "--quiet", f"origin/{ref}"]).returncode == 0:
            target = f"origin/{ref}"
        step(f"checkout {ref}")
        r = run_cmd(["git", "-C", str(repo_dir), "checkout", "--force", "--detach", target, "--"], timeout=300)
        if r.returncode != 0:
            raise RuntimeError(f"git checkout {ref} başarısız: {r.stderr.strip()[-500:]}")
        run_cmd(["git", "-C", str(repo_dir), "submodule", "update", "--init", "--recursive"], timeout=900)
    return {}

