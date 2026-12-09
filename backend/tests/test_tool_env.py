"""External tools must not reach for the network: on air-gapped CI runners and in the
Docker image, Semgrep's update check blocked every analysis until it timed out."""

from __future__ import annotations

import json
import sys

from esqa.core import utils


def _child_env(monkeypatch, **overrides) -> dict[str, str]:
    for key in ("SEMGREP_ENABLE_VERSION_CHECK", "SEMGREP_SEND_METRICS", "LC_ALL"):
        monkeypatch.delenv(key, raising=False)
    for key, value in overrides.items():
        monkeypatch.setenv(key, value)
    code = "import os, json; print(json.dumps(dict(os.environ)))"
    res = utils.run_cmd([sys.executable, "-c", code], timeout=30)
    assert res.returncode == 0, res.stderr

    return json.loads(res.stdout)


def test_tools_run_without_update_checks_or_metrics(monkeypatch):
    env = _child_env(monkeypatch)
    assert env["SEMGREP_ENABLE_VERSION_CHECK"] == "0"
    assert env["SEMGREP_SEND_METRICS"] == "off"
    assert env["LC_ALL"] == "C.UTF-8"


def test_operator_environment_wins(monkeypatch):
    env = _child_env(monkeypatch, SEMGREP_ENABLE_VERSION_CHECK="1", LC_ALL="en_US.UTF-8")
    assert env["SEMGREP_ENABLE_VERSION_CHECK"] == "1"
    assert env["LC_ALL"] == "en_US.UTF-8"


def test_caller_env_overrides_defaults(monkeypatch):
    monkeypatch.delenv("SEMGREP_SEND_METRICS", raising=False)
    code = "import os; print(os.environ['SEMGREP_SEND_METRICS'])"
    res = utils.run_cmd([sys.executable, "-c", code], timeout=30, env={"SEMGREP_SEND_METRICS": "auto"})
    assert res.stdout.strip() == "auto"
