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


def test_asm_keyword_aliases_and_builtins_are_not_implicit_declarations(tmp_path: Path) -> None:
    """Crazyflie 2231bbf: cppcheck reads ``__asm volatile ( ... )`` (FreeRTOS portmacro.h) and CMSIS's ``__ASM``,
    ``__NOP()`` and ``__COMPILER_BARRIER()`` as calls of undeclared functions, and does not know GCC builtins.
    Headers are outside the clang cross-check, so the reported identifier itself is checked."""
    from esqa.analyzers.cppcheck import _not_a_call, asm_aliases

    aliases = asm_aliases([
        "#if defined(__GNUC__)\n  #define __ASM  __asm\n#elif defined(__ICCARM__)\n  #define __ASM __asm\n#endif\n"
        "#define __NOP()  __ASM volatile (\"nop\")\n#define __COMPILER_BARRIER() __ASM volatile(\"\":::\"memory\")\n"
        "#define __WFI    __wfi\n#define REG_READ(x)  (*(volatile unsigned *)(x))\n",
    ])
    assert aliases == {"__ASM", "__NOP", "__COMPILER_BARRIER"}
    f = tmp_path / "portmacro.h"
    f.write_text("static inline unsigned ipsr(void)\n{\n    unsigned r;\n"
                 "    __asm volatile ( \"mrs %0, ipsr\" : \"=r\" ( r ) );\n"
                 "    __ASM volatile (\"dsb\");\n    __NOP();\n    r = __builtin_bswap32(r);\n"
                 "    asm_helper(r);\n    __WFI();\n    return r;\n}\n", encoding="utf-8")
    assert all(_not_a_call(str(f), ln, 5, aliases) for ln in (4, 5, 6))
    assert _not_a_call(str(f), 7, 9, aliases)                          # __builtin_bswap32
    assert not _not_a_call(str(f), 8, 5, aliases)                      # asm_helper(): a real call
    assert not _not_a_call(str(f), 9, 5, aliases)                      # __WFI is __wfi, a function here
    assert not _not_a_call(str(f), 3, 5, aliases) and not _not_a_call(str(f), 99, 1, aliases)

