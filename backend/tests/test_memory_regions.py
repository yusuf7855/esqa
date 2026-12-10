"""Memory regions from a GNU ld map: LENGTH = 0 placeholders of a shared linker script are not listed.

Crazyflie's F405 linker script declares FLASHPATCH and EXTMEMB0..3 with LENGTH = 0 for other boards; they showed
as seven rows at 0 % next to RAM, CCMRAM and FLASH."""

from __future__ import annotations

from pathlib import Path

from conftest import write_tree
from esqa.service import AnalysisRequest, analyze

_MAP = """\
Memory Configuration

Name             Origin             Length             Attributes
RAM              0x20000000         0x00020000         xrw
CCMRAM           0x10000000         0x00010000         xrw
FLASH            0x08004000         0x000fc000         xr
FLASHPATCH       0x00000000         0x00000000         r
EXTMEMB0         0x00000000         0x00000000         xr
*default*        0x00000000         0xffffffff

Linker script and memory map

.text           0x08004000     0x1000
.data           0x20000000      0x100 load address 0x08005000
.bss            0x20000100      0x200
.ccmbss         0x10000000      0x400
"""


def test_zero_length_regions_are_not_listed(tmp_path: Path) -> None:
    root = write_tree(tmp_path / "fw", {"src/main.c": "int main(void) { return 0; }\n", "build/fw.map": _MAP})
    (root / "esqa.yml").write_text("build:\n  map: build/fw.map\n", encoding="utf-8")
    run, _ = analyze(AnalysisRequest(root=root, baseline="none", run_build=False, only=["memory"]), store=None)
    regions = {r["name"]: r for r in run.metrics["memory"]["regions"]}
    assert set(regions) == {"RAM", "CCMRAM", "FLASH"}
    assert regions["CCMRAM"]["used"] == 0x400 and regions["RAM"]["used"] == 0x300
    tool = next(t for t in run.tools if t.name == "memory")
    assert any("FLASHPATCH, EXTMEMB0" in n for n in tool.notes), tool.notes
