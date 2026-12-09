"""Project model: compile database handling and caches that must survive a moved checkout."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from esqa.config import ProjectConfig
from esqa.core.project import Project
from esqa.service import AnalysisRequest, analyze

from conftest import MAIN_C, UTIL_C, UTIL_H, write_tree


def _project_with_db(tmp_path: Path, entries: list[dict]) -> Project:
    root = write_tree(tmp_path / "fw", {"src/main.c": MAIN_C, "src/util.c": UTIL_C, "inc/util.h": UTIL_H,
                                         "build/compile_commands.json": json.dumps(entries)})
    return Project(root, ProjectConfig(name="t", build={"compile_commands": "build/compile_commands.json"}))


@pytest.mark.parametrize("old_root, sep", [("/home/dev/work/fw", "/"), ("C:\\Users\\dev\\fw", "\\")])
def test_compile_db_from_another_checkout_is_rerooted(tmp_path: Path, old_root: str, sep: str) -> None:
    def j(*parts: str) -> str:
        return sep.join((old_root, *parts))

    entries = [{"directory": old_root, "file": j("src", "main.c"),
                "arguments": ["arm-none-eabi-gcc", "-c", f"-I{j('inc')}", "-isystem", j("third", "inc"),
                              "-DBOARD_REV=3", "-std=gnu11", "-mcpu=cortex-m7", j("src", "main.c")]},
               {"directory": old_root, "file": "src/util.c",
                "command": f"gcc -c -I{j('inc')} -DUTIL=1 src/util.c"}]
    p = _project_with_db(tmp_path, entries)
    main = p.flags_for("src/main.c")
    assert main.directory == str(p.root)
    assert str(p.root / "inc") in main.include_dirs
    assert str(p.root / "third" / "inc") in main.include_dirs
    assert "BOARD_REV=3" in main.defines and "-mcpu=cortex-m7" in main.other_flags
    assert "UTIL=1" in p.flags_for("src/util.c").defines
    assert set(p.compile_db) >= {"src/main.c", "src/util.c"}


def test_compile_db_of_this_checkout_is_untouched(tmp_path: Path) -> None:
    root = tmp_path / "fw"
    entries = [{"directory": str(root), "file": "src/main.c", "arguments": ["gcc", "-c", "-Iinc", "-DX=1", "src/main.c"]}]
    p = _project_with_db(tmp_path, entries)
    e = p.flags_for("src/main.c")
    assert e.include_dirs == [str(root / "inc")] and e.defines == ["X=1"]


@pytest.mark.skipif(shutil.which("cppcheck") is None, reason="cppcheck not installed")
def test_cppcheck_cache_does_not_leak_paths_of_a_moved_checkout(tmp_path: Path) -> None:
    files = {"esqa.yml": "name: moved\n", "src/main.c": MAIN_C, "src/util.c": UTIL_C, "src/util.h": UTIL_H,
             "src/bug.c": "int f(void) { int a[4]; return a[4]; }\n"}
    first_root = write_tree(tmp_path / "a" / "fw", files)
    first, _ = analyze(AnalysisRequest(root=first_root, baseline="none", only=["cppcheck"], run_build=False))
    assert first.status == "completed", first.error
    moved = tmp_path / "b" / "fw"
    moved.parent.mkdir()
    shutil.move(str(first_root), moved)  # .esqa/cache travels with the checkout
    second, _ = analyze(AnalysisRequest(root=moved, baseline="none", only=["cppcheck"], run_build=False))
    files_2 = {f.location.file for f in second.findings if f.tool.startswith("cppcheck")}
    assert files_2 and all(not Path(x).is_absolute() for x in files_2), files_2
    assert {f.fingerprint for f in first.findings} == {f.fingerprint for f in second.findings}
