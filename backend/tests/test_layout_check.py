"""cppcheck bufferAccessOutOfBounds reports are checked against clang's layout of the types involved.

cppcheck 2.22 overestimates sizeof of a struct whose anonymous union holds an anonymous struct, and reports
'memcpy(dst, src8, sizeof(T))' with an 8-byte T as a critical overrun of src8 (Crazyflie 2231bbf,
src/hal/src/ow_syslink.c:136). A report is dropped only when the copied size and the buffer size are both
compile-time constants and the size fits; real overruns and anything clang cannot size are kept."""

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
typedef unsigned char uint8_t;
void *memcpy(void *d, const void *s, unsigned long n);
void *memset(void *d, int c, unsigned long n);
typedef struct { union { struct { uint8_t type; uint8_t id[6]; uint8_t crc; }; uint8_t data[8]; }; } Serial;
typedef struct { uint8_t nmem; struct { uint8_t memId[8]; } info; } Cmd;
static Cmd cmd;
static uint8_t small[4];
void serial_get(Serial *s) { memcpy(s, cmd.info.memId, sizeof(Serial)); }
void serial_bad(Serial *s) { memcpy(s, small, sizeof(Serial)); }
void cmd_clear(void) { memset(&cmd, 0, sizeof(Cmd)); }
void cmd_clear_more(void) { memset(&cmd, 0, 16); }
void copy_n(Serial *s, unsigned long n) { memcpy(s, cmd.info.memId, n); }
void copy_to_ptr(uint8_t *dst) { memcpy(dst, small, sizeof(Serial)); }
"""


@pytest.fixture()
def checker(tmp_path: Path) -> LayoutChecker:
    return LayoutChecker(make_project(tmp_path, {"src/ser.c": _SRC}))


@pytest.mark.parametrize(("line", "buffer", "fits"), [
    (8, "cmd.info.memId", True),      # 8 bytes into 8: cppcheck's anonymous-union sizeof bug
    (9, "small", False),              # 8 bytes from a 4-byte array: real overrun
    (10, "&cmd", True),               # sizeof(Cmd) == 9
    (11, "&cmd", False),              # 16 > 9
    (12, "cmd.info.memId", False),    # size not a constant
    (13, "dst", False),               # pointer of unknown extent
    (8, "s", False),                  # buffer not named in the report
    (7, "small", False),              # no call on the line
])
def test_copy_fits(checker: LayoutChecker, line: int, buffer: str, fits: bool) -> None:
    assert checker.copy_fits("src/ser.c", line, buffer) is fits


def test_file_clang_cannot_parse_is_no_evidence(tmp_path: Path) -> None:
    checker = LayoutChecker(make_project(tmp_path, {"src/bad.c": _SRC + "int broken( {\n"}))
    assert checker.copy_fits("src/bad.c", 8, "cmd.info.memId") is False


def test_cppcheck_reports_disproved_by_layout_are_dropped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    if not shutil.which("cppcheck"):
        pytest.skip("cppcheck not installed")

    def oob(root: Path) -> tuple[list[int], list[str]]:
        (root / "esqa.yml").write_text("target:\n  toolchain: host\n", encoding="utf-8")
        run, _ = analyze(AnalysisRequest(root=root, baseline="none", run_build=False, only=["cppcheck"]), store=None)
        tool = next(t for t in run.tools if t.name == "cppcheck")
        lines = sorted(f.location.line for f in run.findings if f.rule_id == "cppcheck:bufferAccessOutOfBounds")
        return lines, tool.notes

    with monkeypatch.context() as m:   # what this cppcheck version reports by itself
        m.setattr(LayoutChecker, "copy_fits", lambda self, rel, line, buffer: False)
        reference, _ = oob(write_tree(tmp_path / "ref", {"src/ser.c": _SRC}))
    checked, notes = oob(write_tree(tmp_path / "fw", {"src/ser.c": _SRC}))
    assert 9 in checked or 9 not in reference          # the real overrun is never dropped
    assert [x for x in checked if x != 9] == [x for x in reference if x not in (8, 9, 10)]
    if 8 in reference:
        assert any("bufferAccessOutOfBounds bulgusu atlandı" in n and "src/ser.c:8" in n for n in notes), notes
