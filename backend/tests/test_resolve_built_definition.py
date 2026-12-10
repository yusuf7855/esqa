"""Several definitions of one function name: calls resolve to the one the build compiles.

Crazyflie defines powerDistribution() in power_distribution_quadrotor.c (compiled for CF2) and
power_distribution_flapper.c (not compiled). Resolution took the first non-static definition in file order, the
flapper one, so the call graph of the analysed firmware went through code the linker never sees: a task-task race
on flapperConfig was reported for 34 tasks, and stack paths could run through the wrong implementation."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from esqa.config import ProjectConfig
from esqa.core.codemodel import HAVE_LIBCLANG, build_code_model
from esqa.core.project import Project
from esqa.service import AnalysisRequest, analyze

from conftest import write_tree

_FILES = {
    "src/main.c": "void dist(void);\nint main(void) { dist(); return 0; }\n",
    # first in file order, not compiled: a deep frame that would dominate the worst case
    "src/a_flapper.c": "volatile char sink;\nvoid dist(void) { volatile char big[2048]; big[0] = 1; sink = big[0]; }\n",
    "src/b_quad.c": "volatile int out;\nvoid dist(void) { volatile int t[16]; t[0] = 1; out = t[0]; }\n",
}


def _project(tmp_path: Path, listed: list[str]) -> Project:
    root = tmp_path / "fw"
    entries = [{"directory": str(root), "file": f, "arguments": ["gcc", "-c", f]} for f in listed]
    write_tree(root, {**_FILES, "compile_commands.json": json.dumps(entries)})
    return Project(root, ProjectConfig(name="t"))


@pytest.mark.skipif(not HAVE_LIBCLANG, reason="libclang not available")
def test_code_model_resolves_to_the_built_definition(tmp_path: Path) -> None:
    model = build_code_model(_project(tmp_path, ["src/main.c", "src/b_quad.c"]), jobs=1)
    assert model.resolve("src/main.c", "dist") == next(k for k, f in model.functions.items()
                                                         if f.name == "dist" and f.file == "src/b_quad.c")


@pytest.mark.skipif(not HAVE_LIBCLANG, reason="libclang not available")
def test_without_compile_db_resolution_is_unchanged(tmp_path: Path) -> None:
    root = write_tree(tmp_path / "fw", _FILES)
    model = build_code_model(Project(root, ProjectConfig(name="t")), jobs=1)
    assert model.functions[model.resolve("src/main.c", "dist")].file == "src/a_flapper.c"


@pytest.mark.slow
def test_stack_worst_case_follows_the_built_definition(tmp_path: Path) -> None:
    if not (shutil.which("gcc") or shutil.which("cc")):
        pytest.skip("no host compiler")
    p = _project(tmp_path, ["src/main.c", "src/b_quad.c"])
    (p.root / "esqa.yml").write_text("target:\n  toolchain: host\n", encoding="utf-8")
    run, _ = analyze(AnalysisRequest(root=p.root, baseline="none", run_build=False, only=["stack"]), store=None)
    main = next(r for r in run.metrics["stack"]["functions"] if r["name"] == "main")
    assert main["worst_case"] < 1024, main          # the 2 KiB frame of the uncompiled definition is not on the path
    assert "dist" in main["path"], main["path"]     # ... but the compiled one is
