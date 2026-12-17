"""REST API: projects, analysis jobs, findings, triage, source viewer, reports, compare, auth and webhooks."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from esqa.api.app import create_app

from conftest import FAST_ANALYZERS, FAST_CONFIG, UTIL_C, UTIL_H, write_tree


def _wait(client: TestClient, run_id: str, timeout: float = 60.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        r = client.get(f"/api/runs/{run_id}")
        assert r.status_code == 200, r.text
        body = r.json()
        if body["row"]["status"] not in ("queued", "running"):
            return body
        time.sleep(0.1)
    raise AssertionError(f"run {run_id} did not finish in {timeout}s")


POSTGRES_URL = os.environ.get("ESQA_TEST_POSTGRES_URL")  # e.g. postgresql+psycopg://esqa:esqa@localhost/esqa_test


@pytest.fixture(params=["sqlite", "postgresql"])
def db_url(request: pytest.FixtureRequest, tmp_path: Path):
    """Every API test runs on SQLite and - when ESQA_TEST_POSTGRES_URL is set - on PostgreSQL."""
    if request.param == "sqlite":
        yield f"sqlite:///{tmp_path / 'esqa.db'}"
        return
    if not POSTGRES_URL:
        pytest.skip("set ESQA_TEST_POSTGRES_URL to run the API tests on PostgreSQL")
    from sqlalchemy import create_engine

    from esqa.storage.db import Base

    engine = create_engine(POSTGRES_URL)
    Base.metadata.drop_all(engine)
    engine.dispose()
    yield POSTGRES_URL


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch, db_url: str):
    monkeypatch.setenv("ESQA_DB_URL", db_url)
    with TestClient(create_app()) as c:
        yield c
        c.app.state.esqa.store.engine.dispose()


@pytest.fixture
def project(client: TestClient, tiny_project: Path) -> dict:
    r = client.post("/api/projects", json={"path": str(tiny_project), "name": "Tiny FW"})
    assert r.status_code == 201, r.text
    return r.json()


def _analyse(client: TestClient, pid: str, **body) -> dict:
    payload = {"baseline": "auto", "only": FAST_ANALYZERS, "build": False, **body}
    r = client.post(f"/api/projects/{pid}/runs", json=payload)
    assert r.status_code == 202, r.text
    done = _wait(client, r.json()["run_id"])
    assert done["row"]["status"] == "completed", done["row"]["error"]
    return done


def test_health_and_meta(client: TestClient) -> None:
    h = client.get("/api/health").json()
    assert h["status"] == "ok" and h["auth"] is False
    tools = client.get("/api/tools").json()
    assert {"cppcheck", "insecure_api", "sbom"} <= {t["name"] for t in tools}
    std = client.get("/api/standards").json()
    assert "MISRA-C:2012" in json.dumps(std)


def test_project_crud_and_validation(client: TestClient, project: dict, tmp_path: Path) -> None:
    pid = project["id"]
    assert pid == "tiny-fw"
    assert client.get(f"/api/projects/{pid}").json()["name"] == "Tiny FW"
    assert client.patch(f"/api/projects/{pid}", json={"description": "d"}).json()["description"] == "d"
    assert client.post("/api/projects", json={}).status_code == 422
    assert client.post("/api/projects", json={"path": str(tmp_path / "missing")}).status_code == 422
    assert client.post("/api/projects", json={"repo_url": "ftp://x/y.git"}).status_code == 422
    other = tmp_path / "other"
    other.mkdir()
    assert client.post("/api/projects", json={"path": str(other), "id": pid}).status_code == 409
    assert client.get("/api/projects/nope").status_code == 404
    assert client.delete(f"/api/projects/{pid}").status_code == 204
    assert client.get(f"/api/projects/{pid}").status_code == 404


def test_allowed_roots(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, tiny_project: Path) -> None:
    monkeypatch.setenv("ESQA_DB_URL", f"sqlite:///{tmp_path / 'r.db'}")
    monkeypatch.setenv("ESQA_ALLOWED_ROOTS", str(tmp_path / "allowed"))
    with TestClient(create_app()) as c:
        assert c.post("/api/projects", json={"path": str(tiny_project)}).status_code == 403


def test_config_roundtrip(client: TestClient, project: dict, tiny_project: Path) -> None:
    pid = project["id"]
    cfg = client.get(f"/api/projects/{pid}/config").json()
    assert cfg["path"].endswith("esqa.yml") and cfg["effective"]["analyzers"]["cppcheck"]["enabled"] is False
    assert client.put(f"/api/projects/{pid}/config", json={"content": "- not a mapping"}).status_code == 422
    assert client.put(f"/api/projects/{pid}/config", json={"content": "thresholds: {ccn_error: 'x'}"}).status_code == 422
    new = cfg["content"] + "thresholds:\n  ccn_error: 15\n"
    assert client.put(f"/api/projects/{pid}/config", json={"content": new}).json()["saved"]
    assert "ccn_error: 15" in (tiny_project / "esqa.yml").read_text()


def test_analysis_findings_triage_and_baseline(client: TestClient, project: dict) -> None:
    pid = project["id"]
    first = _analyse(client, pid)
    rid = first["row"]["id"]
    res = first["result"]
    assert res["findings_count"] >= 2 and "findings" not in res
    assert res["gate"]["passed"] is False and res["gate"]["mode"] == "total"
    assert client.get(f"/api/projects/{pid}/runs").json()["total"] == 1
    assert len(client.get(f"/api/projects/{pid}/trend").json()) == 1

    page = client.get(f"/api/runs/{rid}/findings", params={"severity": "critical,high"}).json()
    rules = sorted(i["rule_id"] for i in page["items"])
    assert rules == ["esqa:api.gets", "esqa:api.strcpy"] and page["facets"]
    gets = next(i for i in page["items"] if i["rule_id"] == "esqa:api.gets")
    detail = client.get(f"/api/findings/{gets['id']}").json()
    assert detail["fingerprint"] == gets["fingerprint"]
    ev = client.get(f"/api/findings/{gets['id']}/evidence").json()
    assert ev["method"]["title"] == "esqa güvensiz API taraması" and ev["why"]
    assert ev["reproduce"][0]["command"].startswith("esqa analyze . --only insecure_api")
    assert client.get("/api/findings/999999/evidence").status_code == 404
    one = client.get(f"/api/runs/{rid}/findings", params={"fp": gets["fingerprint"]}).json()
    assert one["total"] == 1
    assert client.get(f"/api/runs/{rid}/findings", params={"q": "gets"}).json()["total"] >= 1

    # dismissing without a justification is refused (audit trail)
    no_reason = client.post(f"/api/projects/{pid}/triage", json={"fingerprint": gets["fingerprint"],
                                                                 "state": "false_positive", "comment": "  "})
    assert no_reason.status_code == 422 and "gerekçe" in no_reason.json()["detail"]

    # triage: dismissing a finding removes it from the active list and from the gate
    t = client.post(f"/api/projects/{pid}/triage", json={"fingerprint": gets["fingerprint"],
                                                         "state": "accepted_risk", "comment": "bootloader only"})
    assert t.status_code == 200
    active = client.get(f"/api/runs/{rid}/findings", params={"severity": "critical"}).json()
    assert active["total"] == 0
    hist = client.get(f"/api/projects/{pid}/triage", params={"fingerprint": gets["fingerprint"]}).json()
    assert hist["current"][gets["fingerprint"]]["state"] == "accepted_risk" and hist["history"]
    assert client.post(f"/api/projects/{pid}/triage", json={"fingerprint": "x", "state": "bogus"}).status_code == 422

    # second run: compared with the first one, nothing new
    second = _analyse(client, pid)
    assert second["row"]["baseline_run_id"] == rid
    assert second["result"]["summary"]["new_findings"] == 0
    assert second["result"]["gate"]["mode"] == "new" and second["result"]["gate"]["passed"]
    cmp = client.get("/api/compare", params={"base": rid, "head": second["row"]["id"]}).json()
    assert cmp["new_count"] == 0 and cmp["fixed_count"] == 0


def test_source_viewer_is_confined_to_project(client: TestClient, project: dict) -> None:
    rid = _analyse(client, project["id"], baseline="none")["row"]["id"]
    files = client.get(f"/api/runs/{rid}/files").json()
    assert any(f["file"] == "src/main.c" and f["findings"] for f in files)
    src = client.get(f"/api/runs/{rid}/source", params={"path": "src/main.c"}).json()
    assert "gets(line);" in src["content"] and {f["rule_id"] for f in src["findings"]} >= {"esqa:api.gets"}
    for bad in ("../../../etc/passwd", "/etc/passwd", "src/../../x.c", "missing.c"):
        assert client.get(f"/api/runs/{rid}/source", params={"path": bad}).status_code == 404, bad
    (Path(project["root_path"]) / "secret.key").write_text("k")
    assert client.get(f"/api/runs/{rid}/source", params={"path": "secret.key"}).status_code == 403


def test_reports(client: TestClient, project: dict) -> None:
    rid = _analyse(client, project["id"], baseline="none")["row"]["id"]
    for fmt in ("json", "sarif", "gitlab", "cyclonedx"):
        r = client.get(f"/api/runs/{rid}/report.{fmt}")
        assert r.status_code == 200, fmt
        json.loads(r.text)
        assert "attachment" in r.headers["content-disposition"]
    ET.fromstring(client.get(f"/api/runs/{rid}/report.junit").text)
    assert client.get(f"/api/runs/{rid}/report.csv").text.lstrip("﻿").startswith("fingerprint,")
    assert "Kalite kapısı" in client.get(f"/api/runs/{rid}/report.md").text
    assert "<html" in client.get(f"/api/runs/{rid}/report.html").text.lower()
    assert client.get(f"/api/runs/{rid}/report.exe").status_code == 404
    assert client.get("/api/runs/nope/report.json").status_code == 404


def test_import_ci_result(client: TestClient, project: dict) -> None:
    rid = _analyse(client, project["id"], baseline="none")["row"]["id"]
    data = client.get(f"/api/runs/{rid}/report.json").json()
    data["run_id"] = "imported-1"
    data["project_id"] = "from-ci"
    r = client.post("/api/runs/import", content=json.dumps(data))
    assert r.status_code == 201 and r.json()["gate"]["passed"] is False
    assert client.get("/api/projects/from-ci").status_code == 200
    assert client.get("/api/runs/imported-1").json()["row"]["status"] == "completed"
    assert client.post("/api/runs/import", content=b"{not json").status_code == 422


def test_delete_run(client: TestClient, project: dict) -> None:
    rid = _analyse(client, project["id"], baseline="none")["row"]["id"]
    assert client.delete(f"/api/runs/{rid}").status_code == 204
    assert client.get(f"/api/runs/{rid}").status_code == 404


def test_manual_reviews(client: TestClient, project: dict) -> None:
    pid = project["id"]
    body = {"standard_id": "MISRA-C:2012", "check_id": "misra.gep", "status": "pass", "reviewer": "QA",
            "comment": "GEP approved"}
    assert client.post(f"/api/projects/{pid}/reviews", json=body).status_code == 200
    assert client.post(f"/api/projects/{pid}/reviews", json={**body, "status": "maybe"}).status_code == 422
    rid = _analyse(client, pid, baseline="none")["row"]["id"]
    comp = client.get(f"/api/runs/{rid}/compliance").json()
    misra = next(s for s in comp["standards"] if s["id"] == "MISRA-C:2012")
    assert next(c for c in misra["checks"] if c["id"] == "misra.gep")["status"] == "pass"
    assert client.delete(f"/api/projects/{pid}/reviews/MISRA-C:2012/misra.gep").json()["deleted"]


# --------------------------------------------------------------------------- authentication
def test_token_required_when_configured(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("ESQA_DB_URL", f"sqlite:///{tmp_path / 'a.db'}")
    monkeypatch.setenv("ESQA_API_TOKEN", "s3cret")
    with TestClient(create_app()) as c:
        assert c.get("/api/health").status_code == 200
        assert c.get("/api/projects").status_code == 401
        assert c.get("/api/projects", headers={"Authorization": "Bearer wrong"}).status_code == 401
        assert c.get("/api/projects", headers={"Authorization": "Bearer s3cret"}).status_code == 200
        assert c.get("/api/projects", params={"token": "s3cret"}).status_code == 200
        r = c.get("/api/health")
        assert r.headers["x-content-type-options"] == "nosniff"


# --------------------------------------------------------------------------- webhooks
def test_webhooks(client: TestClient, project: dict) -> None:
    pid = project["id"]
    url = client.get(f"/api/projects/{pid}").json()["webhook_path"]
    token = url.rsplit("/", 1)[1]
    assert client.post(f"/api/webhooks/{pid}/wrong", json={}).status_code == 403

    ping = json.dumps({"zen": "hi"}).encode()
    sig = "sha256=" + hmac.new(token.encode(), ping, hashlib.sha256).hexdigest()
    r = client.post(url, content=ping, headers={"X-GitHub-Event": "ping", "X-Hub-Signature-256": sig})
    assert r.status_code == 200 and r.json()["ignored"]
    r = client.post(url, content=ping, headers={"X-GitHub-Event": "ping", "X-Hub-Signature-256": "sha256=00"})
    assert r.status_code == 403

    r = client.post(url, json={"object_kind": "push"}, headers={"X-Gitlab-Event": "Push Hook", "X-Gitlab-Token": "x"})
    assert r.status_code == 403

    push = json.dumps({"ref": "refs/heads/main", "after": "a" * 40}).encode()
    sig = "sha256=" + hmac.new(token.encode(), push, hashlib.sha256).hexdigest()
    r = client.post(url, content=push, headers={"X-GitHub-Event": "push", "X-Hub-Signature-256": sig})
    assert r.status_code == 202, r.text
    assert r.json()["event"] == {"kind": "push", "branch": "main", "commit": "a" * 40, "deleted": False}
    done = _wait(client, r.json()["run_id"])
    assert done["row"]["status"] == "completed" and done["row"]["trigger"] == "webhook"

    mr = {"object_kind": "merge_request", "object_attributes": {
        "action": "close", "source_branch": "f", "target_branch": "main", "iid": 3}}
    r = client.post(url, json=mr, headers={"X-Gitlab-Event": "Merge Request Hook", "X-Gitlab-Token": token})
    assert r.status_code == 200 and r.json()["ignored"]


@pytest.fixture
def build_project(client: TestClient, tmp_path: Path) -> dict:
    marker = tmp_path / "built.flag"
    cfg = FAST_CONFIG.replace("  build: false\n", "  build: true\n") + f"build:\n  command: touch {marker}\n"
    root = write_tree(tmp_path / "bfw", {"esqa.yml": cfg, "src/util.c": UTIL_C, "src/util.h": UTIL_H})
    r = client.post("/api/projects", json={"path": str(root), "name": "Build FW"})
    assert r.status_code == 201, r.text
    return {**r.json(), "marker": marker}


def _build_status(done: dict) -> dict:
    return next(t for t in done["result"]["tools"] if t["name"] == "build")


def test_build_policy_manual_runs_ui_builds_but_not_webhooks(client: TestClient, build_project: dict) -> None:
    pid, marker = build_project["id"], build_project["marker"]
    assert client.get("/api/health").json()["build_policy"] == "manual"
    url = client.get(f"/api/projects/{pid}").json()["webhook_path"]
    token = url.rsplit("/", 1)[1]
    push = json.dumps({"ref": "refs/heads/main", "after": "b" * 40}).encode()
    sig = "sha256=" + hmac.new(token.encode(), push, hashlib.sha256).hexdigest()
    r = client.post(url, content=push, headers={"X-GitHub-Event": "push", "X-Hub-Signature-256": sig})
    done = _wait(client, r.json()["run_id"])
    assert done["row"]["status"] == "completed"
    assert not marker.exists(), "webhook-triggered analysis must not run build.command"
    assert any("webhook" in n for n in _build_status(done)["notes"])

    done = _analyse(client, pid, build=True, only=["complexity", "build"])
    assert marker.exists() and _build_status(done)["ran"]


def test_build_policy_never(monkeypatch: pytest.MonkeyPatch, client: TestClient, build_project: dict) -> None:
    client.app.state.esqa.build_policy = "never"
    done = _analyse(client, build_project["id"], build=True, only=["complexity", "build"])
    assert not build_project["marker"].exists()
    assert any("ESQA_BUILD_POLICY=never" in n for n in _build_status(done)["notes"])


def test_build_policy_invalid_value(monkeypatch: pytest.MonkeyPatch) -> None:
    from esqa.api.app import build_policy

    monkeypatch.setenv("ESQA_BUILD_POLICY", "sometimes")
    with pytest.raises(RuntimeError, match="ESQA_BUILD_POLICY"):
        build_policy()
    monkeypatch.setenv("ESQA_BUILD_POLICY", "Always")
    assert build_policy() == "always"


def test_git_inputs_are_validated(monkeypatch: pytest.MonkeyPatch, client: TestClient, project: dict,
                                  tmp_path: Path) -> None:
    from esqa.api.jobs import valid_ref

    assert valid_ref("main") and valid_ref("feature/x-1") and valid_ref("v1.2.3") and valid_ref("a" * 40)
    assert valid_ref("HEAD~1") and valid_ref("origin/release@2")
    for bad in ("--upload-pack=touch x", "-b", "a..b", "x.lock", "a b", "x;id", "", "a/"):
        assert not valid_ref(bad), bad
    r = client.post(f"/api/projects/{project['id']}/runs", json={"ref": "--orphan=x", "build": False})
    assert r.status_code == 422

    # local repository URLs must respect ESQA_ALLOWED_ROOTS like local paths do
    client.app.state.esqa.allowed_roots = [(tmp_path / "allowed").resolve()]
    r = client.post("/api/projects", json={"repo_url": f"file://{tmp_path / 'elsewhere'}", "name": "x"})
    assert r.status_code == 403
    r = client.post("/api/projects", json={"repo_url": "/etc", "name": "y"})
    assert r.status_code == 403


def test_config_edit_refused_for_tracked_file_in_managed_clone(client: TestClient, git_project: Path) -> None:
    r = client.post("/api/projects", json={"repo_url": str(git_project), "name": "Cloned FW", "default_branch": "main"})
    assert r.status_code == 201, r.text
    pid = r.json()["id"]
    content = client.get(f"/api/projects/{pid}/config").json()["content"]
    r = client.put(f"/api/projects/{pid}/config", json={"content": content + "thresholds:\n  ccn_error: 15\n"})
    assert r.status_code == 409 and "commit" in r.json()["detail"]


def test_repository_project_clones_in_its_first_analysis_with_live_steps(client: TestClient, git_project: Path) -> None:
    """defer_clone: the request only checks the remote; the clone is a visible step of the first run."""
    r = client.post("/api/projects", json={"repo_url": str(git_project), "name": "Lazy", "default_branch": "nope",
                                           "defer_clone": True})
    assert r.status_code == 422 and "nope" in r.json()["detail"]
    r = client.post("/api/projects", json={"repo_url": str(git_project.parent / "missing"), "name": "Gone",
                                           "defer_clone": True})
    assert r.status_code == 422 and "erişilemedi" in r.json()["detail"]

    r = client.post("/api/projects", json={"repo_url": str(git_project), "name": "Lazy", "default_branch": "main",
                                           "defer_clone": True})
    assert r.status_code == 201, r.text
    p = r.json()
    assert not Path(p["root_path"]).exists()  # nothing cloned yet
    assert client.get(f"/api/projects/{p['id']}/config").json()["pending_clone"] is True

    run_id = client.post(f"/api/projects/{p['id']}/runs",
                         json={"only": FAST_ANALYZERS, "build": False}).json()["run_id"]
    done = _wait(client, run_id)
    assert done["row"]["status"] == "completed", done["row"]["error"]
    assert (Path(p["root_path"]) / ".git").is_dir()

    job = client.app.state.esqa.jobs.jobs[run_id]
    assert any(e["stage"] == "checkout" and "klonlanıyor" in e["message"] for e in job.events)
    snap = job.snapshot()
    states = {s["name"]: s for s in snap["steps"]}
    assert set(FAST_ANALYZERS) <= set(states)
    for name in FAST_ANALYZERS:
        assert states[name]["state"] == "done" and states[name]["findings"] >= 0 and "duration_s" in states[name]
        assert states[name]["title"]


def test_progress_events_carry_steps_and_recent_messages(client: TestClient, project: dict) -> None:
    run_id = client.post(f"/api/projects/{project['id']}/runs", json={"only": FAST_ANALYZERS, "build": False}).json()["run_id"]
    _wait(client, run_id)
    with client.stream("GET", f"/api/runs/{run_id}/events") as resp:
        events = [json.loads(line[6:]) for line in resp.iter_lines() if line.startswith("data: ")]
    assert events[-1]["type"] == "done" and events[-1]["progress"] == 1.0
    first = events[0]
    assert {"steps", "recent", "elapsed_s"} <= set(first)
    states = {s["name"]: s["state"] for s in first["steps"]}
    assert {states[n] for n in FAST_ANALYZERS} == {"done"}
    assert set(states.values()) <= {"done", "skipped", "unavailable"}  # analyzers outside "only" are listed as skipped
    assert first["recent"] and all({"t", "stage", "message"} <= set(m) for m in first["recent"])


def test_repository_credentials_are_not_shown_in_messages() -> None:
    from esqa.api.jobs import redact_url

    assert redact_url("https://user:s3cret@gitlab.example.com/fw.git") == "https://gitlab.example.com/fw.git"
    assert redact_url("https://oauth2:tok@host/x") == "https://host/x"
    assert redact_url("git@github.com:a/b.git") == "git@github.com:a/b.git"
    assert redact_url("/srv/repos/fw.git") == "/srv/repos/fw.git"


def test_registered_name_survives_an_analysis(client: TestClient, tiny_project: Path) -> None:
    """esqa.yml's name must not overwrite the name the project was registered with."""
    (tiny_project / "esqa.yml").write_text("project:\n  name: from-config\n", encoding="utf-8")
    p = client.post("/api/projects", json={"path": str(tiny_project), "name": "Motor kartı"}).json()
    assert p["name"] == "Motor kartı"
    _analyse(client, p["id"])
    assert client.get(f"/api/projects/{p['id']}").json()["name"] == "Motor kartı"


def test_a_project_registered_under_the_old_id_keeps_it(client: TestClient, tiny_project: Path) -> None:
    """esqa < 1.1 dropped non-ASCII letters from ids; re-adding the same directory must not fork the history."""
    st = client.app.state.esqa
    st.store.upsert_project("k-r-test", "Kör test", str(tiny_project.resolve()))
    r = client.post("/api/projects", json={"path": str(tiny_project), "id": "Kör test"})
    assert r.status_code == 201 and r.json()["id"] == "k-r-test"
    other = client.post("/api/projects", json={"path": str(tiny_project), "id": "Güç ölçer"}).json()
    assert other["id"] == "guc-olcer"
