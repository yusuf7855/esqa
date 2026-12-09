"""cppcheck runs with the GNU library: builtins behind likely()/unlikely() are not implicit declarations (MISRA 17.3)."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from conftest import write_tree
from esqa.service import AnalysisRequest, analyze

_SRC = {
    "src/sched.c": """
#define unlikely(x) __builtin_expect(!!(x), 0)
int timer_check(int a, int b);
int timer_check(int a, int b)
{
    if (unlikely(a > b)) {
        return 1;
    }
    return a;
}
""",
}


@pytest.mark.parametrize("gnu", [True, False])
def test_builtins_are_not_implicit_declarations(tmp_path: Path, gnu: bool) -> None:
    if not shutil.which("cppcheck"):
        pytest.skip("cppcheck not installed")
    root = write_tree(tmp_path / "fw", _SRC)
    opts = "" if gnu else "\n    options:\n      gnu_library: false"
    (root / "esqa.yml").write_text(f"analyzers:\n  cppcheck:\n    enabled: true{opts}\n", encoding="utf-8")
    run, _ = analyze(AnalysisRequest(root=root, baseline="none", run_build=False, only=["cppcheck", "misra"]), store=None)
    lines = sorted(f.location.line for f in run.findings if f.rule_id == "misra-c2012-17.3")
    if not lines and not gnu:
        pytest.skip("this cppcheck MISRA add-on does not check Rule 17.3")
    # __builtin_expect behind unlikely() reads as an undeclared function only without the GNU library
    assert lines == ([] if gnu else [6])
