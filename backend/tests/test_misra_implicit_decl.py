"""MISRA C:2012 Rule 17.3 (no implicit function declarations) reports are checked against the compiler.

cppcheck does not read system headers, and its MISRA add-on reports every call to a function it has no declaration
for unless the name is in the C standard library list. Non-standard libc functions declared by the toolchain's
headers (newlib declares bzero in <strings.h>, included from <string.h>) were reported as mandatory violations:
Crazyflie 2231bbf crtpservice.c:88 and pptraj_compressed.c:250/270, a project that builds with GCC 15, where an
implicit declaration is an error. A report is dropped only when clang parses the unit without errors and reports no
implicit declaration on that line; a real implicit declaration and a unit clang cannot parse keep the report."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from conftest import make_project, write_tree
from esqa.core.codemodel import HAVE_LIBCLANG
from esqa.core.layoutcheck import LayoutChecker
from esqa.service import AnalysisRequest, analyze

pytestmark = pytest.mark.skipif(not HAVE_LIBCLANG, reason="libclang not available")

_SRC = """\
#include <string.h>
#include <strings.h>

struct pkt { unsigned char data[8]; };

void clear(struct pkt *p)
{
    bzero(p->data, sizeof(p->data));
}

int send(struct pkt *p)
{
    return transmit(p);
}
"""
_BZERO_LINE, _UNDECLARED_LINE = 8, 13


def test_declared_and_implicit_calls_are_told_apart(tmp_path: Path) -> None:
    checker = LayoutChecker(make_project(tmp_path, {"src/pkt.c": _SRC}))
    assert checker.call_is_declared("src/pkt.c", _BZERO_LINE) is True
    assert checker.call_is_declared("src/pkt.c", _UNDECLARED_LINE) is False


def test_unit_clang_cannot_parse_is_no_evidence(tmp_path: Path) -> None:
    src = _SRC.replace("#include <strings.h>", '#include <strings.h>\n#include "missing.h"')
    checker = LayoutChecker(make_project(tmp_path, {"src/pkt.c": src}))
    assert checker.implicit_declaration_lines("src/pkt.c") is None
    assert checker.call_is_declared("src/pkt.c", _BZERO_LINE + 1) is False


def test_cppcheck_misra_17_3_disproved_by_the_compiler_is_dropped(tmp_path: Path,
                                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    if not shutil.which("cppcheck"):
        pytest.skip("cppcheck not installed")

    def rule_17_3(root: Path) -> tuple[list[int], list[str]]:
        (root / "esqa.yml").write_text("target:\n  toolchain: host\nanalyzers:\n  misra: true\n", encoding="utf-8")
        run, _ = analyze(AnalysisRequest(root=root, baseline="none", run_build=False, only=["cppcheck"]), store=None)
        tool = next(t for t in run.tools if t.name == "cppcheck")
        lines = sorted(f.location.line for f in run.findings if f.rule_id == "misra-c2012-17.3")
        return lines, tool.notes

    with monkeypatch.context() as m:   # what this cppcheck version reports by itself
        m.setattr(LayoutChecker, "call_is_declared", lambda self, rel, line: False)
        reference, _ = rule_17_3(write_tree(tmp_path / "ref", {"src/pkt.c": _SRC}))
    if not reference:
        pytest.skip("cppcheck MISRA add-on not available")
    checked, notes = rule_17_3(write_tree(tmp_path / "fw", {"src/pkt.c": _SRC}))
    assert _UNDECLARED_LINE in checked                        # the real implicit declaration is kept
    assert _BZERO_LINE not in checked
    if _BZERO_LINE in reference:
        assert any("MISRA 17.3" in n and f"src/pkt.c:{_BZERO_LINE}" in n for n in notes), notes
