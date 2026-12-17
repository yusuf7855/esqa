"""Local-model fix suggestions: region selection, answer parsing, loopback-only access and the
propose -> verify -> apply flow through the API (with a fake Ollama server)."""

from __future__ import annotations

import json
import shutil
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from esqa import aifix
from esqa.api.app import create_app

from conftest import FAST_CONFIG, MAIN_C, UTIL_C, UTIL_H, write_tree


# --------------------------------------------------------------------------- unit
def test_region_is_the_enclosing_function() -> None:
    lines = MAIN_C.splitlines()
    strcpy_line = next(i for i, ln in enumerate(lines, 1) if "strcpy" in ln)
    a, b = aifix.choose_region(MAIN_C, strcpy_line)
    assert lines[a - 1].startswith("void copy_name") and lines[b - 1] == "}"
    assert b - a == 3


def test_braces_in_comments_and_strings_do_not_confuse_the_region() -> None:
    src = 'int f(void)\n{\n    /* { */ const char *s = "}";\n    return 1;\n}\n\nint g(void)\n{\n    return 2;\n}\n'
    assert aifix.choose_region(src, 4) == (1, 5)
    assert aifix.choose_region(src, 9) == (7, 10)


def test_long_functions_are_cut_to_a_window() -> None:
    body = "\n".join(f"    x += {i}U;" for i in range(300))
    src = f"void big(void)\n{{\n{body}\n}}\n"
    a, b = aifix.choose_region(src, 150)
    assert b - a == 2 * aifix.WINDOW and a <= 150 <= b


def test_answer_parsing_strips_line_numbers_and_reads_the_explanation() -> None:
    code, exp = aifix.parse_answer("Here:\n```c\n  12| int a = 0;\nint b = 1;\n```\nAÇIKLAMA: Taşma giderildi.\n")
    assert code == "int a = 0;\nint b = 1;" and exp == "Taşma giderildi."
    with pytest.raises(aifix.AiFixError):
        aifix.parse_answer("no code here")


def test_replace_region_keeps_the_rest_of_the_file() -> None:
    text = "a\nb\nc\nd\n"
    assert aifix.replace_region(text, 2, 3, "X\nY\nZ") == "a\nX\nY\nZ\nd\n"


def test_only_loopback_model_servers_are_used(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ESQA_AI_URL", "http://example.com:11434")
    st = aifix.status()
    assert st["available"] is False and "localhost" in st["reason"]
    monkeypatch.setenv("ESQA_AI", "off")
    assert aifix.status()["enabled"] is False


# --------------------------------------------------------------------------- fake Ollama
class _FakeOllama:
    def __init__(self, answer: str) -> None:
        self.answer = answer
        self.prompts: list[str] = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a) -> None:  # noqa: D401
                pass

            def _send(self, obj: dict) -> None:
                data = json.dumps(obj).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:  # noqa: N802
                self._send({"models": [{"name": "fake-coder:1b", "model": "fake-coder:1b"}]})

            def do_POST(self) -> None:  # noqa: N802
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.prompts.append(body["prompt"])
                self._send({"response": outer.answer})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self) -> None:
        self.server.shutdown()


GOOD = """```c
void copy_name(const char *in)
{
    (void)strncpy(buf, in, sizeof(buf) - 1U);
    buf[sizeof(buf) - 1U] = '\\0';
}
```
AÇIKLAMA: strcpy yerine sınırlı kopyalama kullanıldı.
"""
STILL_BAD = """```c
void copy_name(const char *in)
{
    strcpy(buf, in);
    (void)in;
}
```
AÇIKLAMA: değişiklik yok sayılır.
"""
BROKEN = """```c
void copy_name(const char *in)
{
    copy_safely(buf, in, sizeof(buf));
}
```
AÇIKLAMA: tanımsız fonksiyon.
"""

CONFIG = FAST_CONFIG.replace("gcc: false", "gcc: true")


@pytest.fixture
def ai_client(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    if shutil.which("gcc") is None and shutil.which("cc") is None:
        pytest.skip("a host C compiler is needed to verify suggestions")
    monkeypatch.setenv("ESQA_DB_URL", f"sqlite:///{tmp_path / 'esqa.db'}")
    root = write_tree(tmp_path / "fw", {"src/main.c": MAIN_C, "src/util.c": UTIL_C, "src/util.h": UTIL_H,
                                        "esqa.yml": CONFIG})
    with TestClient(create_app()) as c:
        yield c, root
        c.app.state.esqa.store.engine.dispose()


def _analyse(client: TestClient, root: Path) -> tuple[str, dict]:
    import time

    pid = client.post("/api/projects", json={"path": str(root), "name": "AI"}).json()["id"]
    rid = client.post(f"/api/projects/{pid}/runs", json={"baseline": "none", "build": False}).json()["run_id"]
    for _ in range(600):
        row = client.get(f"/api/runs/{rid}").json()["row"]
        if row["status"] not in ("queued", "running"):
            break
        time.sleep(0.1)
    assert row["status"] == "completed", row
    items = client.get(f"/api/runs/{rid}/findings", params={"limit": 200}).json()["items"]
    strcpy = next(f for f in items if f["rule_id"].endswith("strcpy") or "strcpy" in f["title"])
    return rid, strcpy


def _with_model(monkeypatch: pytest.MonkeyPatch, answer: str) -> _FakeOllama:
    fake = _FakeOllama(answer)
    monkeypatch.setenv("ESQA_AI_URL", fake.url)
    monkeypatch.setenv("ESQA_AI_MODEL", "fake-coder:1b")
    return fake


def test_status_reports_the_local_model(ai_client, monkeypatch: pytest.MonkeyPatch) -> None:
    client, _ = ai_client
    fake = _with_model(monkeypatch, GOOD)
    try:
        assert client.get("/api/ai/status").json()["available"] is True
        monkeypatch.setenv("ESQA_AI_MODEL", "missing:7b")
        st = client.get("/api/ai/status").json()
        assert st["available"] is False and "ollama pull missing:7b" in st["reason"]
    finally:
        fake.close()


def test_verified_suggestion_is_written_only_after_verification(ai_client, monkeypatch: pytest.MonkeyPatch) -> None:
    client, root = ai_client
    fake = _with_model(monkeypatch, GOOD)
    try:
        _, f = _analyse(client, root)
        p = client.post(f"/api/findings/{f['id']}/ai-fix")
        assert p.status_code == 200, p.text
        prop = p.json()
        assert "strcpy" in prop["original"] and "strncpy" in prop["proposed"]
        assert prop["explanation"].startswith("strcpy yerine") and "-    strcpy(buf, in);" in prop["diff"]
        assert "void copy_name" in fake.prompts[0] and f["rule_id"] in fake.prompts[0]
        body = {k: prop[k] for k in ("file", "start", "end", "file_sha", "proposed")}
        # writing before verifying is refused and leaves the file alone
        r = client.post(f"/api/findings/{f['id']}/ai-fix/apply", json=body)
        assert r.status_code == 409 and "doğrulanmadan" in r.json()["detail"]
        assert "strcpy(buf, in)" in (root / "src/main.c").read_text()
        v = client.post(f"/api/findings/{f['id']}/ai-fix/verify", json=body).json()
        assert v["ok"] and v["compiled"] and v["finding_fixed"] and v["new_findings"] == [], v
        assert "strcpy(buf, in)" in (root / "src/main.c").read_text(), "verification must not touch the project"
        a = client.post(f"/api/findings/{f['id']}/ai-fix/apply", json=body)
        assert a.status_code == 200, a.text
        text = (root / "src/main.c").read_text()
        assert "strncpy(buf, in, sizeof(buf) - 1U);" in text and "strcpy(buf, in)" not in text
        assert text.endswith("}\n") and "int classify(int a, int b)" in text
        # the same suggestion cannot be written twice: the file changed
        assert client.post(f"/api/findings/{f['id']}/ai-fix/apply", json=body).status_code == 409
    finally:
        fake.close()


@pytest.mark.parametrize("answer, reason", [(STILL_BAD, "finding_fixed"), (BROKEN, "compiled")])
def test_bad_suggestions_fail_verification(ai_client, monkeypatch: pytest.MonkeyPatch, answer: str,
                                           reason: str) -> None:
    client, root = ai_client
    fake = _with_model(monkeypatch, answer)
    try:
        _, f = _analyse(client, root)
        prop = client.post(f"/api/findings/{f['id']}/ai-fix").json()
        body = {k: prop[k] for k in ("file", "start", "end", "file_sha", "proposed")}
        v = client.post(f"/api/findings/{f['id']}/ai-fix/verify", json=body).json()
        assert v["ok"] is False and v[reason] is False, v
        assert client.post(f"/api/findings/{f['id']}/ai-fix/apply", json=body).status_code == 409
        assert "strcpy(buf, in)" in (root / "src/main.c").read_text()
    finally:
        fake.close()


def test_suggestion_for_a_file_changed_after_the_analysis_is_refused(ai_client,
                                                                     monkeypatch: pytest.MonkeyPatch) -> None:
    import os
    import time

    client, root = ai_client
    fake = _with_model(monkeypatch, GOOD)
    try:
        _, f = _analyse(client, root)
        src = root / "src/main.c"
        later = time.time() + 30
        os.utime(src, (later, later))
        r = client.post(f"/api/findings/{f['id']}/ai-fix")
        assert r.status_code == 409 and "yeniden çalıştırın" in r.json()["detail"]
        assert fake.prompts == []
    finally:
        fake.close()
