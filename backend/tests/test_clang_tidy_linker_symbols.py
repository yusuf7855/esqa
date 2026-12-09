"""clang static analyzer: out-of-bounds reports on linker-defined section symbols are dropped.

LLVM 20 made the ArrayBound checker (formerly alpha.security.ArrayBoundV2) a default security check. It models
'extern uint32_t _sidata;' as a one-element object and reports the startup code's copy loop. The analyzer output
below was recorded with clang-tidy 23 on samples/demo-firmware so that the test does not depend on the installed
LLVM version (LLVM 18 does not report it at all)."""

from __future__ import annotations

from pathlib import Path

import pytest

from esqa.analyzers.clang_tidy import ClangTidyAnalyzer
from esqa.service import AnalysisRequest, analyze

from conftest import write_tree

_STARTUP = """\
#include <stdint.h>
extern uint32_t _sidata;
extern uint32_t _sdata;
extern uint32_t _edata;
extern uint32_t s_rx_buf;
void Reset_Handler(void)
{
    uint32_t *src = &_sidata;
    uint32_t *dst = &_sdata;
    while (dst < &_edata) {
        *dst = *src;
        dst++;
        src++;
    }
}
"""

# recorded clang-tidy 23 output (paths shortened); the third report is a made-up overflow of an ordinary object
_OUTPUT = """\
{root}/src/startup.c:11:16: warning: Out of bound access to memory after the end of '_sidata' [clang-analyzer-security.ArrayBound]
{root}/src/startup.c:10:5: note: Loop condition is true.  Entering loop body
{root}/src/startup.c:11:16: note: Access of '_sidata' at index 1, while it holds only a single 'unsigned int' element
{root}/src/startup.c:11:9: warning: Out of bound access to memory after the end of '_sdata' [clang-analyzer-alpha.security.ArrayBoundV2]
{root}/src/startup.c:12:9: warning: Out of bound access to memory after the end of 's_rx_buf' [clang-analyzer-security.ArrayBound]
"""


@pytest.fixture()
def recorded(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    """clang-tidy replaced by the recorded output; tests may change ``recorded["output"]``."""
    state = {"output": _OUTPUT}

    def fake_run_one(self, rel: str):
        return rel, state["output"].format(root=self.project.root), 0

    monkeypatch.setattr(ClangTidyAnalyzer, "_run_one", fake_run_one)
    monkeypatch.setattr(ClangTidyAnalyzer, "check_available", classmethod(lambda cls: (True, "23.1.7", None)))
    return state


def test_linker_symbol_out_of_bounds_is_dropped(tmp_path: Path, recorded) -> None:
    root = write_tree(tmp_path / "fw", {"src/startup.c": _STARTUP})
    run, _ = analyze(AnalysisRequest(root=root, baseline="none", run_build=False, only=["clang_tidy"]), store=None)
    oob = [(f.location.line, f.message) for f in run.findings if "ArrayBound" in f.rule_id]
    assert [line for line, _ in oob] == [12], oob      # only the ordinary object is reported
    assert "s_rx_buf" in oob[0][1]
    tool = next(t for t in run.tools if t.name == "clang_tidy")
    assert any("2 clang-analyzer" in n and "linker" in n for n in tool.notes), tool.notes


def test_symbol_assigned_in_a_linker_script_is_recognised(tmp_path: Path, recorded) -> None:
    """A section symbol with an unusual name counts when the project's linker script assigns it."""
    src = _STARTUP.replace("s_rx_buf", "ram_vectors_load")
    root = write_tree(tmp_path / "fw", {
        "src/startup.c": src,
        "link/stm32.ld": "SECTIONS { .vtor : { PROVIDE(ram_vectors_load = LOADADDR(.vtor)); } }\n",
    })
    recorded["output"] = _OUTPUT.replace("s_rx_buf", "ram_vectors_load")
    run, _ = analyze(AnalysisRequest(root=root, baseline="none", run_build=False, only=["clang_tidy"]), store=None)
    assert not [f for f in run.findings if "ArrayBound" in f.rule_id]
