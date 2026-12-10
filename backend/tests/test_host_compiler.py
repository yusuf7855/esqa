"""Host compiler selection and the doctor's toolchain warnings.

macOS ships Apple clang as ``gcc``: GCC-only options (-fanalyzer, -fcallgraph-info) then fail. A real GCC installed
next to it (Homebrew's ``gcc-16``) is used instead. Homebrew's ``arm-none-eabi-gcc`` has no C library, so firmware
builds fail; the doctor says so. The compilers are small shell scripts on a private PATH."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from esqa.core import utils

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="shell-script fake compilers")

_CLANG = 'echo "Apple clang version 17.0.0 (clang-1700.6.3.2)"\necho "Target: arm64-apple-darwin25"'
_GCC = 'echo "gcc-14 (Homebrew GCC 14.2.0) 14.2.0"'


def _tool(bindir: Path, name: str, body: str) -> None:
    exe = bindir / name
    exe.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
    exe.chmod(0o755)


@pytest.fixture()
def bindir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """A PATH with only the fake tools the test puts here: /bin holds a real gcc on Linux (usrmerge). The scripts
    start /bin/sh by absolute path and only use shell builtins."""
    d = tmp_path / "bin"
    d.mkdir()
    monkeypatch.setenv("PATH", str(d))
    utils.which.cache_clear()
    utils.is_clang_driver.cache_clear()
    utils.tool_version.cache_clear()
    yield d
    utils.which.cache_clear()
    utils.is_clang_driver.cache_clear()
    utils.tool_version.cache_clear()


def test_real_gcc_named_gcc_is_used(bindir: Path) -> None:
    _tool(bindir, "gcc", _GCC)
    _tool(bindir, "gcc-13", _GCC)
    assert utils.host_gcc() == str(bindir / "gcc")


def test_versioned_gcc_replaces_clang_named_gcc(bindir: Path) -> None:
    _tool(bindir, "gcc", _CLANG)
    _tool(bindir, "gcc-12", _GCC)
    _tool(bindir, "gcc-14", _GCC)
    assert utils.host_gcc() == str(bindir / "gcc-14")       # the newest one


def test_clang_named_gcc_is_the_fallback(bindir: Path) -> None:
    _tool(bindir, "gcc", _CLANG)
    assert utils.host_gcc() == str(bindir / "gcc")
    assert utils.is_clang_driver(str(bindir / "gcc"))


def test_no_compiler(bindir: Path) -> None:
    assert utils.host_gcc() is None


def test_doctor_warns_about_clang_and_arm_gcc_without_newlib(bindir: Path) -> None:
    from esqa.cli import _toolchain_warnings

    _tool(bindir, "gcc", _CLANG)
    # GCC answers -print-file-name with the bare name when it has no such file (no newlib installed)
    _tool(bindir, "arm-none-eabi-gcc", 'case "$1" in -print-file-name=*) echo "${1#-print-file-name=}";; '
                                       '*) echo "arm-none-eabi-gcc (GCC) 15.2.0";; esac')
    text = "\n".join(_toolchain_warnings())
    assert "gcc = clang" in text
    assert "newlib" in text


def test_doctor_accepts_a_complete_toolchain(bindir: Path, tmp_path: Path) -> None:
    from esqa.cli import _toolchain_warnings

    spec = tmp_path / "lib" / "nano.specs"
    spec.parent.mkdir()
    spec.write_text("")
    _tool(bindir, "gcc-16", 'echo "gcc-16 (Homebrew GCC 16.2.0) 16.2.0"')
    _tool(bindir, "arm-none-eabi-gcc", f'case "$1" in -print-file-name=*) echo "{spec}";; '
                                       '*) echo "arm-none-eabi-gcc (Arm GNU Toolchain 15.3.Rel2) 15.3.1";; esac')
    lines = _toolchain_warnings()
    assert len(lines) == 1 and lines[0].startswith("  OK   gcc (host)") and "gcc-16" in lines[0]
