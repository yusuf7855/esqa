"""cppcheck: pointer diagnostics on linker-defined section symbols are dropped, the same ones on ordinary objects kept.

Firmware places tables in a linker section and walks them between two symbols the linker script assigns
(Crazyflie: 'extern struct log_s _log_start, _log_stop;' around the .log section; startup code: _sdata/_edata).
cppcheck sees two unrelated objects and reports subtractPointers / comparePointers (error, CWE-758) and
objectIndex (indexing the address of a single variable). Found on Crazyflie 2231bbf: 27 high findings, all of
this kind."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from conftest import write_tree
from esqa.service import AnalysisRequest, analyze

_SRC = """\
struct log_s { int type; const char *name; };
extern struct log_s _log_start;
extern struct log_s _log_stop;
int a[4], b[4];
int count(void)
{
\tint n = &_log_stop - &_log_start;
\tstruct log_s *logs = &_log_start;
\tint t = 0;
\tfor (int i = 0; i < n; i++) t += logs[i].type;
\tfor (struct log_s *p = &_log_start; p < &_log_stop; p++) t++;
\treturn t + (int)(&b[0] - &a[0]);
}
"""
_LD = "SECTIONS {\n  .log : { _log_start = .; KEEP(*(.log)) _log_stop = .; } > FLASH\n}\n"
_IDS = ("objectIndex", "subtractPointers", "comparePointers")


def _pointer_findings(root: Path):
    (root / "esqa.yml").write_text("target:\n  toolchain: host\n", encoding="utf-8")
    run, _ = analyze(AnalysisRequest(root=root, baseline="none", run_build=False, only=["cppcheck"]), store=None)
    tool = next(t for t in run.tools if t.name == "cppcheck")
    assert tool.ran and not tool.error, tool.error
    return sorted((f.rule_id, f.location.line) for f in run.findings if f.rule_id.split(":")[-1] in _IDS), tool


@pytest.fixture(autouse=True)
def _needs_cppcheck() -> None:
    if not shutil.which("cppcheck"):
        pytest.skip("cppcheck not installed")


def test_section_table_walk_is_not_reported(tmp_path: Path) -> None:
    """The same code without and with the linker script: which checks fire depends on the cppcheck version
    (2.22 reports all three kinds), so the run without the script is the reference."""
    plain, _ = _pointer_findings(write_tree(tmp_path / "plain", {"src/log.c": _SRC}))
    on_symbols = [x for x in plain if x[1] in range(7, 12)]
    if not on_symbols:
        pytest.skip("this cppcheck version reports no pointer diagnostic on the section table")
    linked, tool = _pointer_findings(write_tree(tmp_path / "linked", {"src/log.c": _SRC,
                                                                      "tools/linker/sections.ld": _LD}))
    assert [x for x in linked if x[1] in range(7, 12)] == []
    assert [x for x in linked if x[1] == 12] == [x for x in plain if x[1] == 12]   # &b[0] - &a[0] unchanged
    assert any(f"{len(on_symbols)} cppcheck bulgusu atlandı" in n for n in tool.notes), tool.notes
