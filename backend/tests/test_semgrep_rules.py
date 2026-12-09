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


def test_parse_errors_become_per_file_coverage_notes(tmp_path):
    from esqa.analyzers.semgrep import _parse_coverage

    root = tmp_path / "fw"
    errors = [
        {"type": "Syntax error", "path": str(root / "src/a.c"), "message": f"Syntax error at line {root}/src/a.c:1:\n `/*"},
        {"type": ["PartialParsing", [{"path": str(root / "src/b.c")}]], "path": str(root / "src/b.c"), "message": "x"},
        {"type": ["PartialParsing", [{"path": str(root / "src/a.c")}]], "path": str(root / "src/a.c"), "message": "x"},
        {"type": "Timeout", "message": f"timeout on\n {root}/src/c.c"},
    ]
    cov = _parse_coverage(errors, root)
    assert cov["unparsed_files"] == ["src/a.c"]
    assert cov["partially_parsed_files"] == ["src/b.c"]          # a fully unparsed file is not also "partial"
    notes = cov["notes"]
    assert notes[0].startswith("semgrep 1 dosyayı ayrıştıramadı") and notes[0].endswith("src/a.c")
    assert "1 dosyayı kısmen" in notes[1]
    assert notes[2] == "semgrep: timeout on src/c.c"           # single line, root stripped
    assert all("\n" not in n and str(root) not in n for n in notes)


def test_tool_notes_are_relative_to_project_root(tmp_path):
    from esqa.pipeline import _relative_notes

    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)
    notes = [f"compile error {link}/src/x.c:3: boom", f"compile error {real}/src/y.c:4: boom", "plain"]
    assert _relative_notes(notes, link) == ["compile error src/x.c:3: boom", "compile error src/y.c:4: boom", "plain"]
