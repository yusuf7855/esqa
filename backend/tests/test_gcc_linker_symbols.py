"""gcc -fanalyzer: out-of-bounds reports on linker-defined section symbols are dropped, real overflows are kept."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from conftest import write_tree
from esqa.service import AnalysisRequest, analyze

_SRC = {
    "boot.ld": "SECTIONS {\n  .data : { _data_start = .; *(.data) _data_end = .; }\n"
               "  PROVIDE(_bss_begin = .);\n}\n",
    "src/boot.c": """
extern unsigned int _data_start, _data_end, _data_flash, _bss_begin;
static void boot_copy(volatile unsigned int *d, const unsigned int *s, unsigned long n)
{
    while (n) { *d++ = *s++; n -= sizeof(*d); }
}
void reset(void)
{
    boot_copy(&_data_start, &_data_flash, (unsigned long)(&_data_end - &_data_start) * 4u);
}
int table_get(void)
{
    int t[4] = {1, 2, 3, 4};
    int sum = 0;
    for (int i = 0; i <= 4; i++)
        sum += t[i];
    return sum;
}
""",
}


def test_linker_symbol_out_of_bounds_is_dropped(tmp_path: Path) -> None:
    if not shutil.which("gcc"):
        pytest.skip("gcc not installed")
    root = write_tree(tmp_path / "fw", _SRC)
    (root / "esqa.yml").write_text("target:\n  toolchain: host\n", encoding="utf-8")
    run, _ = analyze(AnalysisRequest(root=root, baseline="none", run_build=False, only=["gcc", "gcc_analyzer"]),
                     store=None)
    oob = [f for f in run.findings if f.rule_id == "gcc:-Wanalyzer-out-of-bounds"]
    assert oob == [], [f.message for f in oob]
    tool = next(t for t in run.tools if t.name == "gcc")
    assert any("linker" in n for n in tool.notes)
    assert any(f.location.line in (15, 16) for f in run.findings)   # the t[4] read past the array is still reported
