"""clang's -Wconditional-uninitialized is a guess, not a path: medium severity and low confidence.

The warning is off by default in clang and does not count loop iterations. On Crazyflie 2231bbf it reported
'struct mat33 m' in math3d.h mzero() (filled by two constant-bound for loops) and 'status' in eeprom.c (assigned in
'for (retry = 0; retry < 10; ...)', which always runs) as high-severity uninitialized reads. -Wsometimes-uninitialized
names a concrete path and stays high."""

from __future__ import annotations

from pathlib import Path

import pytest

from esqa.analyzers.clang_tidy import ClangTidyAnalyzer
from esqa.knowledge import clang_tidy_rule
from esqa.models import Confidence
from esqa.service import AnalysisRequest, analyze

from conftest import write_tree

_SRC = """\
struct mat33 { float m[3][3]; };
static inline struct mat33 mzero(void) {
    struct mat33 m;
    for (int i = 0; i < 3; ++i) { for (int j = 0; j < 3; ++j) { m.m[i][j] = 0; } }
    return m;
}
int pick(int c) {
    int v;
    if (c) { v = 1; }
    return v;
}
"""

# recorded clang-tidy 23 output (paths shortened)
_OUTPUT = """\
{root}/src/m.c:5:12: warning: variable 'm' may be uninitialized when used here [clang-diagnostic-conditional-uninitialized]
{root}/src/m.c:9:9: warning: variable 'v' is used uninitialized whenever 'if' condition is false [clang-diagnostic-sometimes-uninitialized]
"""


def test_knowledge_base_tells_the_guess_from_the_path() -> None:
    assert clang_tidy_rule("clang-diagnostic-conditional-uninitialized").severity == "medium"
    assert clang_tidy_rule("clang-diagnostic-sometimes-uninitialized").severity == "high"


def test_conditional_uninitialized_is_reported_as_low_confidence(tmp_path: Path,
                                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ClangTidyAnalyzer, "_run_one",
                        lambda self, rel: (rel, _OUTPUT.format(root=self.project.root), 0))
    monkeypatch.setattr(ClangTidyAnalyzer, "check_available", classmethod(lambda cls: (True, "23.1.7", None)))
    root = write_tree(tmp_path / "fw", {"src/m.c": _SRC})
    run, _ = analyze(AnalysisRequest(root=root, baseline="none", run_build=False, only=["clang_tidy"]), store=None)
    got = {f.location.line: (f.severity.value, f.confidence) for f in run.findings if "uninitialized" in f.rule_id}
    assert got == {5: ("medium", Confidence.LOW), 9: ("high", Confidence.HIGH)}
