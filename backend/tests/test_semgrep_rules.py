"""Regression tests for the bundled semgrep rule pack (esqa/rules/semgrep).

The fixture ``tests/data/semgrep/embedded-c.c`` carries semgrep-style
annotations: ``// ruleid: <id>`` requires a match of that rule on the next code
line, ``// ok: <id>`` forbids one (a fixed false positive). Every rule of the
pack must have at least one positive case.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from esqa.analyzers.semgrep import RULES_DIR

FIXTURE = Path(__file__).parent / "data" / "semgrep" / "embedded-c.c"
RULE_FILE = RULES_DIR / "embedded-c.yml"
_ANNOT = re.compile(r"//\s*(ruleid|ok):\s*([\w.-]+)")

pytestmark = pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep not installed")


def _annotations() -> tuple[set[tuple[str, int]], set[tuple[str, int]]]:
    lines = FIXTURE.read_text(encoding="utf-8").splitlines()
    want: set[tuple[str, int]] = set()
    forbid: set[tuple[str, int]] = set()
    for i, text in enumerate(lines, 1):
        m = _ANNOT.search(text)
        if not m:
            continue
        target = i + 1
        while target <= len(lines) and _ANNOT.search(lines[target - 1]):
            target += 1          # stacked annotations refer to the same code line
        (want if m.group(1) == "ruleid" else forbid).add((m.group(2), target))
    return want, forbid


@pytest.fixture(scope="module")
def matches(tmp_path_factory: pytest.TempPathFactory) -> set[tuple[str, int]]:
    home = tmp_path_factory.mktemp("semgrep-home")
    env = {**os.environ, "HOME": str(home), "SEMGREP_SEND_METRICS": "off"}
    proc = subprocess.run(
        ["semgrep", "scan", "--json", "--metrics=off", "--disable-version-check", "--quiet",
         "--config", str(RULE_FILE), str(FIXTURE)],
        capture_output=True, text=True, timeout=300, env=env, check=False)
    data = json.loads(proc.stdout)
    assert not data.get("errors"), data["errors"]
    return {(r["check_id"].rsplit(".", 1)[-1], r["start"]["line"]) for r in data["results"]}


def test_every_rule_has_a_positive_case() -> None:
    rules = {r["id"] for r in yaml.safe_load(RULE_FILE.read_text(encoding="utf-8"))["rules"]}
    want, _ = _annotations()
    assert rules - {rid for rid, _ in want} == set()


def test_expected_matches_are_reported(matches: set[tuple[str, int]]) -> None:
    want, _ = _annotations()
    assert want - matches == set()


def test_fixed_false_positives_stay_fixed(matches: set[tuple[str, int]]) -> None:
    _, forbid = _annotations()
    assert forbid & matches == set()


def test_no_unannotated_matches(matches: set[tuple[str, int]]) -> None:
    want, forbid = _annotations()
    assert matches - want - forbid == set(), "new matches need a ruleid:/ok: annotation in the fixture"
