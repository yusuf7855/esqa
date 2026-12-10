"""gcc -fanalyzer: out-of-bounds reports on linker-defined section symbols are dropped, real overflows are kept."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest

from conftest import write_tree
from esqa.core.utils import which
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
    # the tool table shows the compiler that ran (the host gcc here), not arm-none-eabi-gcc found first on the PATH
    from esqa.core.utils import host_gcc, tool_version

    assert tool.version == tool_version(host_gcc())
    assert next(t for t in run.tools if t.name == "gcc_analyzer").version == tool.version


# --------------------------------------------------------------------------- tool-independent checks
# GCC 16 removed -fdiagnostics-format=json; its SARIF output is converted to the same structure. The recorded result
# below keeps the check deterministic whatever GCC version runs the test suite.
_DATA = Path(__file__).parent / "data"


def test_gcc16_sarif_is_converted_to_the_json_structure() -> None:
    from esqa.analyzers.gcc import sarif_to_gcc_json

    doc = json.loads((_DATA / "gcc16-analyzer-oob.sarif").read_text(encoding="utf-8"))
    (d,) = sarif_to_gcc_json(doc)
    assert d["kind"] == "warning" and d["option"] == "-Wanalyzer-out-of-bounds"
    assert d["message"] == "buffer overflow"
    # SARIF gives the start of the highlighted range ('*d++ = *s++'), the JSON format gave the caret ('=')
    assert d["locations"][0]["caret"] == {"file": "/src/boot.c", "line": 5, "column": 17}
    assert d["metadata"] == {"cwe": 787}
    assert "write of 4 bytes to beyond the end of '_data_start'" in [c["message"] for c in d["children"]]
    assert d["path"][-1]["function"] == "boot_copy"
    assert "'_data_start' ends at byte 4" in d["path"][-1]["description"]


def test_gcc16_linker_symbol_report_is_recognised(tmp_path: Path) -> None:
    from esqa.analyzers.gcc import sarif_to_gcc_json
    from esqa.core.linkersyms import linker_script_symbols, mentions_linker_symbol

    root = write_tree(tmp_path / "fw", _SRC)
    (d,) = sarif_to_gcc_json(json.loads((_DATA / "gcc16-analyzer-oob.sarif").read_text(encoding="utf-8")))
    texts = [d["message"]] + [c["message"] for c in d["children"]]
    assert mentions_linker_symbol(texts, linker_script_symbols(root))
    # an overflow of an ordinary object is not mistaken for one
    assert not mentions_linker_symbol(["write of 4 bytes to beyond the end of 'rx_buf'"], linker_script_symbols(root))


def test_compiler_failing_without_diagnostics_is_a_tool_error(tmp_path: Path) -> None:
    """A compiler that rejects ESQA's options must not read as "no warnings" (GCC 16 and the json format)."""
    fake = tmp_path / "bin" / "gcc"
    fake.parent.mkdir()
    fake.write_text("#!/bin/sh\necho \"gcc: error: unrecognized command-line option '-fnew-thing'\" >&2\nexit 1\n")
    fake.chmod(0o755)
    root = write_tree(tmp_path / "fw", {"src/a.c": "int a(void) { return 0; }\n"})
    (root / "esqa.yml").write_text("target:\n  toolchain: host\n", encoding="utf-8")
    old = os.environ["PATH"]
    os.environ["PATH"] = f"{fake.parent}{os.pathsep}{old}"
    which.cache_clear()
    try:
        run, _ = analyze(AnalysisRequest(root=root, baseline="none", run_build=False, only=["gcc"]), store=None)
    finally:
        os.environ["PATH"] = old
        which.cache_clear()
    tool = next(t for t in run.tools if t.name == "gcc")
    assert tool.error and "unrecognized command-line option" in tool.error


_PTRDIFF_SRC = (
    "extern unsigned int _sbss, _ebss;\n"
    "int a[4], b[4];\n"
    "long bss_words(void)\n"
    "{\n"
    "\treturn &_ebss - &_sbss;\n"          # tab: GCC's display column 23 is the '-' only with tabs expanded
    "}\n"
    "long gap(void)\n"
    "{\n"
    "    return &b[0] - &a[0];\n"          # two ordinary arrays: undefined behaviour, still reported
    "}\n"
)


def _gcc_major() -> int:
    from esqa.core.utils import host_gcc, is_clang_driver, tool_version

    exe = host_gcc()
    if not exe or is_clang_driver(exe):
        return 0
    version = tool_version(exe)
    return int(version.split(".")[0]) if version and version[0].isdigit() else 0


def test_subtraction_of_linker_symbols_is_dropped(tmp_path: Path) -> None:
    if _gcc_major() < 14:
        pytest.skip("-Wanalyzer-undefined-behavior-ptrdiff exists since GCC 14")
    root = write_tree(tmp_path / "fw", {"src/bss.c": _PTRDIFF_SRC})
    (root / "esqa.yml").write_text("target:\n  toolchain: host\n", encoding="utf-8")
    run, _ = analyze(AnalysisRequest(root=root, baseline="none", run_build=False, only=["gcc", "gcc_analyzer"]),
                     store=None)
    lines = sorted(f.location.line for f in run.findings if f.rule_id == "gcc:-Wanalyzer-undefined-behavior-ptrdiff")
    assert lines == [9]
    tool = next(t for t in run.tools if t.name == "gcc")
    assert any("işaretçi çıkarma" in n for n in tool.notes), tool.notes


@pytest.mark.parametrize(("line", "column", "expected"), [
    ("    n = &_edata - &_sdata;", 17, True),
    ("    n = _ebss - _sbss;", 15, True),                         # symbols declared as arrays
    ("    n = (&_edata) - (&_sdata);", 19, True),
    ("\tn = &_edata - &_sdata;", 21, True),                       # display column, tab expanded to 8
    ("\tn = &_edata - &_sdata;", 14, True),                       # byte column
    ("    n = &_edata - &rx_buf;", 17, False),                    # one ordinary object
    ("    n = &b[0] - &a[0];", 15, False),
    ("    n = &_edata - &_sdata;", 16, False),                    # column not on the operator
    ("    n = _edata--;", 15, False),
    ("    p = _end->next;", 13, False),
])
def test_subtracts_linker_symbols(line: str, column: int, expected: bool) -> None:
    from esqa.core.linkersyms import subtracts_linker_symbols

    assert subtracts_linker_symbols(line, column, frozenset()) is expected


@pytest.mark.parametrize(("line", "column", "expected"), [
    ("extern struct log_s _log_start;", 21, "_log_start"),
    ("int a[4], b[4];", 11, "b"),
    ("\tint x;", 6, "x"),                 # display column with the tab expanded
    ("\tint x;", 2, "int"),               # byte column
    ("int abc;", 6, None),                # middle of an identifier
    ("int x;", 0, None),
])
def test_identifier_at(line: str, column: int, expected: str | None) -> None:
    from esqa.core.linkersyms import identifier_at

    assert identifier_at(line, column) == expected
