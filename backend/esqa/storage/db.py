"""Persistence (SQLAlchemy 2; SQLite by default, PostgreSQL via URL).

* ``projects``        registered projects (path, repository, settings)
* ``runs``            one row per analysis run with summary columns for trends
* ``run_blobs``       the complete RunResult (zlib-compressed JSON) for exact reports
* ``findings``        queryable copy of the findings of every run
* ``triage``          current triage decision per (project, fingerprint)
* ``triage_events``   audit trail of triage changes (who / when / what)
* ``manual_reviews``  human review records for standards checks
* ``esqa_meta``       key/value metadata (schema version)

Schema evolution is additive: :func:`upgrade_schema` adds tables, columns and
indexes that a newer esqa version introduced to an existing database. A database
written by a *newer* schema version is refused instead of being silently misread.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import threading
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from sqlalchemy import (JSON, Boolean, DateTime, Float, ForeignKey, Index, Integer, LargeBinary, String, Text,
                        UniqueConstraint, create_engine, delete, event, func, inspect, literal, select, text, update)
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

from ..models import Finding, RunResult, Severity, TriageState

log = logging.getLogger(__name__)

#: incremented whenever tables / columns are added; see upgrade_schema()
SCHEMA_VERSION = 1


def _now() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class ProjectRow(Base):
    __tablename__ = "projects"
    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    root_path: Mapped[str] = mapped_column(Text)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    repo_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    default_branch: Mapped[str | None] = mapped_column(String(200), nullable=True)
    webhook_token: Mapped[str] = mapped_column(String(80), default=lambda: secrets.token_urlsafe(24))
    settings: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)


class RunRow(Base):
    __tablename__ = "runs"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    status: Mapped[str] = mapped_column(String(20), default="queued")
    trigger: Mapped[str] = mapped_column(String(30), default="manual")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_s: Mapped[float] = mapped_column(Float, default=0.0)
    git_commit: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    git_branch: Mapped[str | None] = mapped_column(String(200), nullable=True)
    git_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    git_author: Mapped[str | None] = mapped_column(String(200), nullable=True)
    baseline_run_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    score: Mapped[float | None] = mapped_column(Float, nullable=True)
    grade: Mapped[str | None] = mapped_column(String(4), nullable=True)
    summary: Mapped[dict] = mapped_column(JSON, default=dict)
    gate: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    engine_version: Mapped[str | None] = mapped_column(String(20), nullable=True)
    progress: Mapped[float] = mapped_column(Float, default=0.0)
    stage: Mapped[str | None] = mapped_column(String(200), nullable=True)
    __table_args__ = (Index("ix_runs_project_started", "project_id", "started_at"),)


class RunBlobRow(Base):
    __tablename__ = "run_blobs"
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id", ondelete="CASCADE"), primary_key=True)
    data: Mapped[bytes] = mapped_column(LargeBinary)


class FindingRow(Base):
    __tablename__ = "findings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id", ondelete="CASCADE"), index=True)
    project_id: Mapped[str] = mapped_column(String(80), index=True)
    fingerprint: Mapped[str] = mapped_column(String(40), index=True)
    tool: Mapped[str] = mapped_column(String(40))
    rule_id: Mapped[str] = mapped_column(String(200))
    kind: Mapped[str] = mapped_column(String(60))
    category: Mapped[str] = mapped_column(String(20))
    severity: Mapped[str] = mapped_column(String(10))
    severity_rank: Mapped[int] = mapped_column(Integer)
    confidence: Mapped[str] = mapped_column(String(10))
    file: Mapped[str] = mapped_column(Text)
    line: Mapped[int] = mapped_column(Integer, default=0)
    function: Mapped[str | None] = mapped_column(String(300), nullable=True)
    title: Mapped[str] = mapped_column(Text)
    third_party: Mapped[bool] = mapped_column(Boolean, default=False)
    suppressed: Mapped[bool] = mapped_column(Boolean, default=False)
    triage: Mapped[str] = mapped_column(String(20), default="open")
    baseline_state: Mapped[str | None] = mapped_column(String(10), nullable=True)
    cwe: Mapped[list] = mapped_column(JSON, default=list)
    data: Mapped[dict] = mapped_column(JSON)  # full Finding
    __table_args__ = (Index("ix_findings_run_sev", "run_id", "severity_rank"),
                      Index("ix_findings_run_file", "run_id", "file"))


class TriageRow(Base):
    __tablename__ = "triage"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"))
    fingerprint: Mapped[str] = mapped_column(String(40))
    state: Mapped[str] = mapped_column(String(20))
    comment: Mapped[str | None] = mapped_column(Text, nullable=True)
    author: Mapped[str | None] = mapped_column(String(200), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)
    __table_args__ = (UniqueConstraint("project_id", "fingerprint"),)


class TriageEventRow(Base):
    __tablename__ = "triage_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    project_id: Mapped[str] = mapped_column(String(80), index=True)
    fingerprint: Mapped[str] = mapped_column(String(40), index=True)
    old_state: Mapped[str | None] = mapped_column(String(20), nullable=True)
    new_state: Mapped[str] = mapped_column(String(20))
    comment: Mapped[str | None] = mapped_column(Text, nullable=True)
    author: Mapped[str | None] = mapped_column(String(200), nullable=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class MetaRow(Base):
    __tablename__ = "esqa_meta"
    key: Mapped[str] = mapped_column(String(60), primary_key=True)
    value: Mapped[str] = mapped_column(Text)


class SchemaTooNewError(RuntimeError):
    pass


def upgrade_schema(engine: Engine) -> list[str]:
    """Create missing tables, add missing columns and indexes; returns the applied changes."""
    changes: list[str] = []
    insp = inspect(engine)
    existing_tables = set(insp.get_table_names())
    if "esqa_meta" in existing_tables:
        with engine.connect() as conn:
            row = conn.execute(select(MetaRow.value).where(MetaRow.key == "schema_version")).first()
        if row is not None and int(row[0]) > SCHEMA_VERSION:
            raise SchemaTooNewError(
                f"database schema version {row[0]} is newer than this esqa version supports ({SCHEMA_VERSION}); "
                "upgrade esqa or use another database")
    Base.metadata.create_all(engine)
    changes += [f"create table {t}" for t in Base.metadata.tables if t not in existing_tables]
    prep = engine.dialect.identifier_preparer
    with engine.begin() as conn:
        for table in Base.metadata.sorted_tables:
            if table.name not in existing_tables:
                continue
            have = {c["name"] for c in insp.get_columns(table.name)}
            for col in table.columns:
                if col.name in have:
                    continue
                ddl = f"ALTER TABLE {prep.quote(table.name)} ADD COLUMN {prep.quote(col.name)} " \
                      f"{col.type.compile(dialect=engine.dialect)}"
                default = col.default.arg if col.default is not None and not callable(col.default.arg) else None
                if default is not None:
                    lit = literal(default, col.type).compile(dialect=engine.dialect, compile_kwargs={"literal_binds": True})
                    ddl += f" DEFAULT {lit}"
                conn.execute(text(ddl))
                changes.append(f"add column {table.name}.{col.name}")
            have_idx = {i["name"] for i in insp.get_indexes(table.name)}
            for idx in table.indexes:
                if idx.name not in have_idx:
                    idx.create(conn, checkfirst=True)
                    changes.append(f"create index {idx.name}")
        cur = conn.execute(select(MetaRow.value).where(MetaRow.key == "schema_version")).first()
        if cur is None:
            conn.execute(MetaRow.__table__.insert().values(key="schema_version", value=str(SCHEMA_VERSION)))
        elif int(cur[0]) != SCHEMA_VERSION:
            conn.execute(MetaRow.__table__.update().where(MetaRow.key == "schema_version")
                         .values(value=str(SCHEMA_VERSION)))
    if changes and existing_tables:
        log.info("database schema upgraded: %s", "; ".join(changes))
    return changes


class ManualReviewRow(Base):
    __tablename__ = "manual_reviews"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"))
    standard_id: Mapped[str] = mapped_column(String(60))
    check_id: Mapped[str] = mapped_column(String(120))
    status: Mapped[str] = mapped_column(String(20))  # pass | fail | not_applicable
    reviewer: Mapped[str] = mapped_column(String(200))
    comment: Mapped[str | None] = mapped_column(Text, nullable=True)
    evidence: Mapped[str | None] = mapped_column(Text, nullable=True)
    date: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    __table_args__ = (UniqueConstraint("project_id", "standard_id", "check_id"),)


def default_data_dir() -> Path:
    env = os.environ.get("ESQA_DATA_DIR")
    if env:
        return Path(env).expanduser()
    xdg = os.environ.get("XDG_DATA_HOME")
    return (Path(xdg) if xdg else Path.home() / ".local" / "share") / "esqa"


def default_db_url() -> str:
    url = os.environ.get("ESQA_DB_URL")
    if url:
        return url
    d = default_data_dir()
    d.mkdir(parents=True, exist_ok=True)
    return f"sqlite:///{d / 'esqa.db'}"


def _pack(run: RunResult) -> bytes:
    return zlib.compress(run.model_dump_json().encode("utf-8"), 6)


def _unpack(data: bytes) -> RunResult:
    return RunResult.model_validate_json(zlib.decompress(data))


class Store:
    """Thread-safe repository facade used by the CLI, API and CI integrations."""

    def __init__(self, url: str | None = None):
        self.url = url or default_db_url()
        kw: dict[str, Any] = {"future": True}
        if self.url.startswith("sqlite"):
            kw["connect_args"] = {"check_same_thread": False, "timeout": 30}
        self.engine = create_engine(self.url, **kw)
        if self.url.startswith("sqlite"):
            @event.listens_for(self.engine, "connect")
            def _pragmas(dbapi_conn, _rec):  # pragma: no cover - driver specific
                cur = dbapi_conn.cursor()
                cur.execute("PRAGMA journal_mode=WAL")
                cur.execute("PRAGMA foreign_keys=ON")
                cur.execute("PRAGMA synchronous=NORMAL")
                cur.close()
        self.schema_changes = upgrade_schema(self.engine)
        self.Session = sessionmaker(self.engine, expire_on_commit=False)
        self._lock = threading.RLock()

    # ------------------------------------------------------------------ projects
    def upsert_project(self, project_id: str, name: str, root_path: str, **fields) -> ProjectRow:
        with self._lock, self.Session.begin() as s:
            row = s.get(ProjectRow, project_id)
            if row is None:
                row = ProjectRow(id=project_id, name=name, root_path=root_path, settings={})
                s.add(row)
            else:
                row.name, row.root_path = name, root_path
            for k, v in fields.items():
                if v is not None and hasattr(row, k):
                    setattr(row, k, v)
            s.flush()
            return row

    def get_project(self, project_id: str) -> ProjectRow | None:
        with self.Session() as s:
            return s.get(ProjectRow, project_id)

    def list_projects(self) -> list[ProjectRow]:
        with self.Session() as s:
            return list(s.scalars(select(ProjectRow).order_by(ProjectRow.name)))

    def delete_project(self, project_id: str) -> bool:
        with self._lock, self.Session.begin() as s:
            row = s.get(ProjectRow, project_id)
            if row is None:
                return False
            run_ids = list(s.scalars(select(RunRow.id).where(RunRow.project_id == project_id)))
            if run_ids:
                s.execute(delete(FindingRow).where(FindingRow.run_id.in_(run_ids)))
                s.execute(delete(RunBlobRow).where(RunBlobRow.run_id.in_(run_ids)))
                s.execute(delete(RunRow).where(RunRow.id.in_(run_ids)))
            s.execute(delete(TriageRow).where(TriageRow.project_id == project_id))
            s.execute(delete(TriageEventRow).where(TriageEventRow.project_id == project_id))
            s.execute(delete(ManualReviewRow).where(ManualReviewRow.project_id == project_id))
            s.delete(row)
            return True

    # ------------------------------------------------------------------ runs
    def create_run(self, run_id: str, project_id: str, trigger: str = "manual", **git) -> RunRow:
        with self._lock, self.Session.begin() as s:
            row = RunRow(id=run_id, project_id=project_id, status="queued", trigger=trigger, summary={},
                         **{k: v for k, v in git.items() if hasattr(RunRow, k)})
            s.add(row)
            return row

    def update_run_progress(self, run_id: str, progress: float, stage: str, status: str = "running") -> None:
        with self._lock, self.Session.begin() as s:
            s.execute(update(RunRow).where(RunRow.id == run_id).values(progress=progress, stage=stage[:200], status=status))

    def save_run(self, run: RunResult, trigger: str = "manual", gate: dict | None = None) -> None:
        with self._lock, self.Session.begin() as s:
            row = s.get(RunRow, run.run_id)
            if row is None:
                row = RunRow(id=run.run_id, project_id=run.project_id, trigger=trigger)
                s.add(row)
            row.status = run.status
            row.started_at = run.started_at
            row.finished_at = run.finished_at
            row.duration_s = run.duration_s
            row.git_commit = run.git.commit
            row.git_branch = run.git.branch
            row.git_message = run.git.message
            row.git_author = run.git.author
            row.baseline_run_id = run.baseline_run_id
            row.score = run.score.overall if run.status == "completed" else None
            row.grade = run.score.grade if run.status == "completed" else None
            row.summary = run.summary.model_dump(mode="json")
            row.gate = gate
            row.error = run.error
            row.engine_version = run.engine_version
            row.progress = 1.0
            row.stage = run.status
            s.execute(delete(FindingRow).where(FindingRow.run_id == run.run_id))
            blob = s.get(RunBlobRow, run.run_id)
            if blob is None:
                s.add(RunBlobRow(run_id=run.run_id, data=_pack(run)))
            else:
                blob.data = _pack(run)
            s.flush()
            s.bulk_insert_mappings(FindingRow, [self._finding_row(run, f) for f in run.findings])

    @staticmethod
    def _finding_row(run: RunResult, f: Finding) -> dict:
        return {
            "run_id": run.run_id, "project_id": run.project_id, "fingerprint": f.fingerprint, "tool": f.tool,
            "rule_id": f.rule_id, "kind": f.kind, "category": f.category.value, "severity": f.severity.value,
            "severity_rank": f.severity.rank, "confidence": f.confidence.value, "file": f.location.file,
            "line": f.location.line, "function": f.function, "title": f.title[:1000], "third_party": f.third_party,
            "suppressed": f.suppressed, "triage": f.triage.value, "baseline_state": f.baseline_state, "cwe": f.cwe,
            "data": f.model_dump(mode="json"),
        }

    def get_run_row(self, run_id: str) -> RunRow | None:
        with self.Session() as s:
            return s.get(RunRow, run_id)

    def get_run(self, run_id: str) -> RunResult | None:
        with self.Session() as s:
            blob = s.get(RunBlobRow, run_id)
            return _unpack(blob.data) if blob else None

    def list_runs(self, project_id: str, limit: int = 50, offset: int = 0, branch: str | None = None,
                  status: str | None = None) -> list[RunRow]:
        with self.Session() as s:
            q = select(RunRow).where(RunRow.project_id == project_id)
            if branch:
                q = q.where(RunRow.git_branch == branch)
            if status:
                q = q.where(RunRow.status == status)
            q = q.order_by(RunRow.started_at.desc()).offset(offset).limit(limit)
            return list(s.scalars(q))

    def count_runs(self, project_id: str) -> int:
        with self.Session() as s:
            return s.scalar(select(func.count()).select_from(RunRow).where(RunRow.project_id == project_id)) or 0

    def latest_run(self, project_id: str, branch: str | None = None, before: datetime | None = None,
                   exclude: str | None = None) -> RunRow | None:
        with self.Session() as s:
            q = select(RunRow).where(RunRow.project_id == project_id, RunRow.status == "completed")
            if branch:
                q = q.where(RunRow.git_branch == branch)
            if before:
                q = q.where(RunRow.started_at < before)
            if exclude:
                q = q.where(RunRow.id != exclude)
            return s.scalars(q.order_by(RunRow.started_at.desc()).limit(1)).first()

    def delete_run(self, run_id: str) -> bool:
        with self._lock, self.Session.begin() as s:
            row = s.get(RunRow, run_id)
            if row is None:
                return False
            s.execute(delete(FindingRow).where(FindingRow.run_id == run_id))
            s.execute(delete(RunBlobRow).where(RunBlobRow.run_id == run_id))
            s.delete(row)
            return True

    def mark_stale_runs(self) -> int:
        """Runs left 'running' by a crashed server are marked failed at start-up."""
        with self._lock, self.Session.begin() as s:
            res = s.execute(update(RunRow).where(RunRow.status.in_(("running", "queued")))
                            .values(status="failed", error="interrupted (server restart)"))
            return res.rowcount or 0

    def trend(self, project_id: str, limit: int = 30, branch: str | None = None) -> list[dict]:
        rows = self.list_runs(project_id, limit=limit, branch=branch, status="completed")
        return [{"run_id": r.id, "started_at": r.started_at.isoformat() if r.started_at else None, "score": r.score,
                 "grade": r.grade, "commit": r.git_commit, "branch": r.git_branch, **(r.summary or {})}
                for r in reversed(rows)]

    # ------------------------------------------------------------------ findings
    def query_findings(self, run_id: str, *, severity: Iterable[str] | None = None, category: Iterable[str] | None = None,
                       tool: Iterable[str] | None = None, kind: Iterable[str] | None = None, file: str | None = None,
                       search: str | None = None, state: str = "active", baseline: str | None = None,
                       triage: Iterable[str] | None = None, cwe: int | None = None, standard: str | None = None,
                       misra: str | None = None, cert: str | None = None, fingerprints: Iterable[str] | None = None, sort: str = "severity", limit: int = 100,
                       offset: int = 0) -> tuple[int, list[dict]]:
        with self.Session() as s:
            q = select(FindingRow).where(FindingRow.run_id == run_id)
            if state == "active":
                q = q.where(FindingRow.suppressed.is_(False), FindingRow.third_party.is_(False),
                            FindingRow.triage.notin_([t.value for t in TriageState if t.is_dismissed]))
            elif state == "suppressed":
                q = q.where(FindingRow.suppressed.is_(True))
            elif state == "dismissed":
                q = q.where(FindingRow.triage.in_([t.value for t in TriageState if t.is_dismissed]))
            elif state == "third_party":
                q = q.where(FindingRow.third_party.is_(True))
            if severity:
                q = q.where(FindingRow.severity.in_(list(severity)))
            if category:
                q = q.where(FindingRow.category.in_(list(category)))
            if tool:
                q = q.where(FindingRow.tool.in_(list(tool)))
            if kind:
                q = q.where(FindingRow.kind.in_(list(kind)))
            if triage:
                q = q.where(FindingRow.triage.in_(list(triage)))
            if fingerprints:
                q = q.where(FindingRow.fingerprint.in_(list(fingerprints)))
            if baseline:
                q = q.where(FindingRow.baseline_state == baseline)
            if file:
                q = q.where(FindingRow.file.like(file.replace("*", "%") + ("" if "*" in file else "%")))
            if search:
                like = f"%{search}%"
                q = q.where(FindingRow.title.ilike(like) | FindingRow.rule_id.ilike(like) | FindingRow.file.ilike(like)
                            | FindingRow.function.ilike(like))
            rows = list(s.scalars(q))
        if cwe is not None:
            rows = [r for r in rows if cwe in (r.cwe or [])]
        if standard:
            rows = [r for r in rows if standard in (r.data.get("standards") or {})]
        if cert:
            want_c = cert.strip().upper()
            rows = [r for r in rows if want_c in {x.upper() for x in (r.data.get("standards") or {}).get("CERT C", [])}]
        if misra:
            from ..standards.misra import normalize_misra_id
            want = normalize_misra_id(misra)
            rows = [r for r in rows if want in {normalize_misra_id(x) for x in
                                                 (r.data.get("standards") or {}).get("MISRA C:2012", [])}]
        keyfn = {
            "severity": lambda r: (-r.severity_rank, r.file, r.line),
            "file": lambda r: (r.file, r.line),
            "tool": lambda r: (r.tool, -r.severity_rank),
            "rule": lambda r: (r.rule_id, r.file, r.line),
            "category": lambda r: (r.category, -r.severity_rank),
        }.get(sort, lambda r: (-r.severity_rank, r.file, r.line))
        rows.sort(key=keyfn)
        total = len(rows)
        return total, [self._row_out(r) for r in rows[offset:offset + limit]]

    @staticmethod
    def _row_out(r: FindingRow) -> dict:
        d = dict(r.data)
        d["id"] = r.id
        d["triage"] = r.triage
        return d

    def finding_run_id(self, finding_id: int) -> str | None:
        with self.Session() as s:
            r = s.get(FindingRow, finding_id)
            return r.run_id if r else None

    def get_finding(self, finding_id: int) -> dict | None:
        with self.Session() as s:
            r = s.get(FindingRow, finding_id)
            return self._row_out(r) if r else None

    def finding_facets(self, run_id: str) -> dict:
        with self.Session() as s:
            out: dict[str, dict[str, int]] = {}
            base = [FindingRow.run_id == run_id, FindingRow.suppressed.is_(False), FindingRow.third_party.is_(False),
                    FindingRow.triage.notin_([t.value for t in TriageState if t.is_dismissed])]
            for col in ("severity", "category", "tool", "kind"):
                c = getattr(FindingRow, col)
                out[col] = {k: v for k, v in s.execute(select(c, func.count()).where(*base).group_by(c))}
            files = s.execute(select(FindingRow.file, func.count()).where(*base).group_by(FindingRow.file)
                              .order_by(func.count().desc()).limit(50))
            out["file"] = {k: v for k, v in files}
            return out

    # ------------------------------------------------------------------ triage
    def set_triage(self, project_id: str, fingerprint: str, state: str, comment: str | None = None,
                   author: str | None = None) -> dict:
        st = TriageState(state)
        comment = (comment or "").strip() or None
        if st.is_dismissed and not comment:
            raise ValueError(f"'{st.value}' kararı için gerekçe (yorum) zorunludur")
        with self._lock, self.Session.begin() as s:
            row = s.scalars(select(TriageRow).where(TriageRow.project_id == project_id,
                                                    TriageRow.fingerprint == fingerprint)).first()
            old = row.state if row else None
            if row is None:
                row = TriageRow(project_id=project_id, fingerprint=fingerprint, state=st.value, comment=comment, author=author)
                s.add(row)
            else:
                row.state, row.comment, row.author = st.value, comment, author
            s.add(TriageEventRow(project_id=project_id, fingerprint=fingerprint, old_state=old, new_state=st.value,
                                 comment=comment, author=author))
            s.execute(update(FindingRow).where(FindingRow.project_id == project_id, FindingRow.fingerprint == fingerprint)
                      .values(triage=st.value))
            return {"fingerprint": fingerprint, "state": st.value, "comment": comment, "author": author, "previous": old}

    def triage_map(self, project_id: str) -> dict[str, dict]:
        with self.Session() as s:
            return {r.fingerprint: {"state": r.state, "comment": r.comment, "author": r.author,
                                    "updated_at": r.updated_at.isoformat() if r.updated_at else None}
                    for r in s.scalars(select(TriageRow).where(TriageRow.project_id == project_id))}

    def triage_history(self, project_id: str, fingerprint: str | None = None, limit: int = 200) -> list[dict]:
        with self.Session() as s:
            q = select(TriageEventRow).where(TriageEventRow.project_id == project_id)
            if fingerprint:
                q = q.where(TriageEventRow.fingerprint == fingerprint)
            q = q.order_by(TriageEventRow.at.desc()).limit(limit)
            return [{"fingerprint": e.fingerprint, "old": e.old_state, "new": e.new_state, "comment": e.comment,
                     "author": e.author, "at": e.at.isoformat() if e.at else None} for e in s.scalars(q)]

    # ------------------------------------------------------------------ manual reviews
    def set_manual_review(self, project_id: str, standard_id: str, check_id: str, status: str, reviewer: str,
                          comment: str | None = None, evidence: str | None = None) -> dict:
        if status not in ("pass", "fail", "not_applicable"):
            raise ValueError("status must be pass, fail or not_applicable")
        with self._lock, self.Session.begin() as s:
            row = s.scalars(select(ManualReviewRow).where(
                ManualReviewRow.project_id == project_id, ManualReviewRow.standard_id == standard_id,
                ManualReviewRow.check_id == check_id)).first()
            if row is None:
                row = ManualReviewRow(project_id=project_id, standard_id=standard_id, check_id=check_id, status=status,
                                      reviewer=reviewer, comment=comment, evidence=evidence)
                s.add(row)
            else:
                row.status, row.reviewer, row.comment, row.evidence, row.date = status, reviewer, comment, evidence, _now()
            return self._review_out(row)

    def delete_manual_review(self, project_id: str, standard_id: str, check_id: str) -> bool:
        with self._lock, self.Session.begin() as s:
            res = s.execute(delete(ManualReviewRow).where(
                ManualReviewRow.project_id == project_id, ManualReviewRow.standard_id == standard_id,
                ManualReviewRow.check_id == check_id))
            return bool(res.rowcount)

    @staticmethod
    def _review_out(r: ManualReviewRow) -> dict:
        return {"standard_id": r.standard_id, "check_id": r.check_id, "status": r.status, "reviewer": r.reviewer,
                "comment": r.comment, "evidence": r.evidence, "date": (r.date or _now()).isoformat()}

    def manual_reviews(self, project_id: str) -> dict[str, dict]:
        with self.Session() as s:
            rows = s.scalars(select(ManualReviewRow).where(ManualReviewRow.project_id == project_id))
            return {f"{r.standard_id}/{r.check_id}": self._review_out(r) for r in rows}


def severity_counts(findings: list[dict]) -> dict[str, int]:
    out = {s.value: 0 for s in Severity}
    for f in findings:
        out[f["severity"]] = out.get(f["severity"], 0) + 1
    return out


def dumps(obj: Any) -> str:
    return json.dumps(obj, default=str)
