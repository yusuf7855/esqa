"""Tool arguments from esqa.yml (repository-controlled) are filtered through allow-lists."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from esqa.core.argpolicy import cppcheck_args, gcc_warning_args
from esqa.service import AnalysisRequest, analyze

from conftest import UTIL_C, UTIL_H, write_tree


def test_gcc_allows_only_warning_options() -> None:
    ok, bad = gcc_warning_args(["-Wshadow", "-Wno-unused-parameter", "-Wformat=2", "-Werror=format-security",
                                "-Wpedantic", "-pedantic", "-fplugin=./evil.so", "-wrapper", "sh,-c,id",
                                "-specs=evil.specs", "-Wl,--wrap=main", "-Wp,-fplugin=x.so", "-Wa,-o,/tmp/x",
                                "@args.rsp", "-B/tmp", "-fanalyzer"])
    assert ok == ["-Wshadow", "-Wno-unused-parameter", "-Wformat=2", "-Werror=format-security", "-Wpedantic",
                  "-pedantic"]
    assert {"-fplugin=./evil.so", "-wrapper", "-specs=evil.specs", "-Wl,--wrap=main", "-Wp,-fplugin=x.so",
            "@args.rsp", "-B/tmp"} <= set(bad)


def test_cppcheck_allows_analysis_options_and_bundled_addons_only() -> None:
    ok, bad = cppcheck_args(["--enable=style", "--suppress=missingIncludeSystem", "-DSTM32F7", "-Iinc",
                             "--addon=cert", "--addon=./evil.py", "--addon=/tmp/x.json", "--addon-python=/bin/sh",
                             "--dump", "--output-file=/etc/x", "--cppcheck-build-dir=/", "--rule-file=r.xml",
                             "--library=$(id)", "--inconclusive"])
    assert ok == ["--enable=style", "--suppress=missingIncludeSystem", "-DSTM32F7", "-Iinc", "--addon=cert",
                  "--inconclusive"]
    assert "--addon=./evil.py" in bad and "--addon-python=/bin/sh" in bad and "--library=$(id)" in bad


@pytest.mark.skipif(shutil.which("gcc") is None, reason="gcc not installed")
def test_rejected_gcc_arguments_are_reported_not_used(tmp_path: Path) -> None:
    marker = tmp_path / "plugin-loaded"
    root = write_tree(tmp_path / "fw", {
        "esqa.yml": "name: argpol\nanalyzers:\n  gcc:\n    options:\n      extra_warnings:\n"
                    "        - -Wshadow\n"
                    f"        - -wrapper\n        - /bin/sh,-c,touch {marker}\n",
        "src/util.c": UTIL_C, "src/util.h": UTIL_H,
    })
    run, _ = analyze(AnalysisRequest(root=root, baseline="none", only=["gcc"], run_build=False))
    assert run.status == "completed", run.error
    gcc = next(t for t in run.tools if t.name == "gcc")
    assert gcc.ran and not marker.exists()
    assert any("güvenlik politikası" in n and "-wrapper" in n for n in gcc.notes)
