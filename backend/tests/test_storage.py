"""Storage: additive schema upgrades and the schema version guard."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from esqa.models import RunResult
from esqa.storage.db import SCHEMA_VERSION, SchemaTooNewError, Store

# the 'runs' table as written by an older esqa version (no progress / stage columns, no esqa_meta table)
OLD_SCHEMA = """
CREATE TABLE projects (id VARCHAR(80) PRIMARY KEY, name VARCHAR(200) NOT NULL, root_path TEXT NOT NULL,
  description TEXT, repo_url TEXT, default_branch VARCHAR(200), webhook_token VARCHAR(80) NOT NULL,
  settings JSON NOT NULL, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL);
CREATE TABLE runs (id VARCHAR(64) PRIMARY KEY, project_id VARCHAR(80) NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  status VARCHAR(20) NOT NULL, "trigger" VARCHAR(30) NOT NULL, started_at DATETIME NOT NULL, finished_at DATETIME,
  duration_s FLOAT NOT NULL, git_commit VARCHAR(64), git_branch VARCHAR(200), git_message TEXT, git_author VARCHAR(200),
  baseline_run_id VARCHAR(64), score FLOAT, grade VARCHAR(4), summary JSON NOT NULL, gate JSON, error TEXT,
  engine_version VARCHAR(20));
INSERT INTO projects VALUES ('p', 'P', '/tmp/p', NULL, NULL, NULL, 'tok', '{}', '2025-01-01', '2025-01-01');
INSERT INTO runs (id, project_id, status, "trigger", started_at, duration_s, summary)
  VALUES ('old-run', 'p', 'completed', 'cli', '2025-01-01 00:00:00', 1.0, '{}');
"""


def _old_db(path: Path) -> str:
    con = sqlite3.connect(path)
    con.executescript(OLD_SCHEMA)
    con.commit()
    con.close()
    return f"sqlite:///{path}"


def test_upgrade_adds_missing_columns_and_tables(tmp_path: Path) -> None:
    url = _old_db(tmp_path / "old.db")
    store = Store(url)
    assert "add column runs.progress" in store.schema_changes
    assert "add column runs.stage" in store.schema_changes
    assert "create table esqa_meta" in store.schema_changes
    assert "create table findings" in store.schema_changes
    # old rows stay readable, the new column got its default
    old = store.get_run_row("old-run")
    assert old is not None and old.progress == 0.0 and old.stage is None
    # and the upgraded database is fully usable
    run = RunResult(run_id="new-run", project_id="p", project_name="P", project_root="/tmp/p", status="completed")
    store.save_run(run, trigger="cli")
    assert {r.id for r in store.list_runs("p")} == {"old-run", "new-run"}
    store.engine.dispose()
    # idempotent
    again = Store(url)
    assert again.schema_changes == []
    again.engine.dispose()


def test_fresh_database_records_schema_version(tmp_path: Path) -> None:
    url = f"sqlite:///{tmp_path / 'new.db'}"
    Store(url).engine.dispose()
    con = sqlite3.connect(tmp_path / "new.db")
    assert con.execute("SELECT value FROM esqa_meta WHERE key='schema_version'").fetchone() == (str(SCHEMA_VERSION),)
    con.close()


def test_newer_schema_is_refused(tmp_path: Path) -> None:
    url = f"sqlite:///{tmp_path / 'future.db'}"
    Store(url).engine.dispose()
    con = sqlite3.connect(tmp_path / "future.db")
    con.execute("UPDATE esqa_meta SET value='999' WHERE key='schema_version'")
    con.commit()
    con.close()
    with pytest.raises(SchemaTooNewError, match="newer"):
        Store(url)
