"""Project model: compile database handling and caches that must survive a moved checkout."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from esqa.config import ProjectConfig
from esqa.core.project import Project
from esqa.service import AnalysisRequest, analyze

from conftest import MAIN_C, UTIL_C, UTIL_H, make_project, write_tree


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


@pytest.mark.skipif(shutil.which("cppcheck") is None, reason="cppcheck not installed")
def test_cppcheck_cache_follows_configuration_changes(tmp_path: Path) -> None:
    """cppcheck replays stored per-file results for unchanged files: turning the MISRA add-on off must not
    bring back the add-on results of the previous run (the incremental directory is keyed by the options)."""
    files = {"esqa.yml": "name: misra-toggle\n", "src/main.c": MAIN_C, "src/util.c": UTIL_C, "src/util.h": UTIL_H,
             "src/rule.c": "int f(int a) { if (a) return 1; return 2; }\n"}
    root = write_tree(tmp_path / "fw", files)
    with_misra, _ = analyze(AnalysisRequest(root=root, baseline="none", only=["cppcheck"], run_build=False))
    assert with_misra.status == "completed", with_misra.error
    if not any(f.tool == "cppcheck-misra" for f in with_misra.findings):
        pytest.skip("cppcheck MISRA add-on not available")
    (root / "esqa.yml").write_text("name: misra-toggle\nanalyzers:\n  misra: false\n")
    without, _ = analyze(AnalysisRequest(root=root, baseline="none", only=["cppcheck"], run_build=False))
    assert without.status == "completed", without.error
    assert not [f for f in without.findings if f.tool == "cppcheck-misra"]
    assert len(list((root / ".esqa" / "cache" / "cppcheck").iterdir())) == 1   # the old configuration's cache is dropped


def test_generated_headers_are_searched_last_and_kept_in_sync(tmp_path: Path) -> None:
    from esqa.config import ProjectConfig, SourcesConfig

    cfg = ProjectConfig(name="t", sources=SourcesConfig(include_dirs=["inc"], generated_headers={
        "autoconf.h": "#define CONFIG_N 4", "generated/version.h": "#define VERSION \"1.0\"\n"}))
    root = tmp_path / "fw"
    project = make_project(root, {"inc/a.h": "int a;\n", "src/main.c": '#include "autoconf.h"\nint x[CONFIG_N];\n'}, cfg)
    gen = root / ".esqa" / "generated" / "include"
    assert project.include_dirs == [str((root / "inc").resolve()), str(gen.resolve())]
    assert (gen / "autoconf.h").read_text() == "#define CONFIG_N 4\n"
    assert (gen / "generated" / "version.h").is_file()
    assert str(gen.resolve()) in project.flags_for("src/main.c").include_dirs
    assert not any(f.rel.startswith(".esqa/") for f in project.files)   # never analysed as project sources
    # a header dropped from the configuration is removed on the next run
    cfg2 = ProjectConfig(name="t", sources=SourcesConfig(include_dirs=["inc"], generated_headers={"autoconf.h": "x"}))
    Project(root, cfg2).include_dirs
    assert not (gen / "generated" / "version.h").exists()


@pytest.mark.parametrize("name", ["../evil.h", "/etc/evil.h", "a/../../evil.h", "C:/evil.h", ""])
def test_generated_header_names_must_stay_inside(name: str) -> None:
    from pydantic import ValidationError

    from esqa.config import SourcesConfig

    with pytest.raises(ValidationError):
        SourcesConfig(generated_headers={name: "x"})


def test_generated_headers_never_follow_a_planted_symlink(tmp_path: Path) -> None:
    from esqa.config import ProjectConfig, SourcesConfig

    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("precious")
    root = tmp_path / "fw"
    make_project(root, {"src/main.c": "int x;\n"})
    (root / ".esqa" / "generated").mkdir(parents=True)
    (root / ".esqa" / "generated" / "include").symlink_to(outside, target_is_directory=True)
    cfg = ProjectConfig(name="t", sources=SourcesConfig(generated_headers={"autoconf.h": "x"}))
    project = Project(root, cfg)
    assert project.generated_include_dir is None
    assert (outside / "keep.txt").read_text() == "precious" and not (outside / "autoconf.h").exists()


def test_semantic_target_flags_reach_gcc_and_clang_tools() -> None:
    from esqa.core.project import target_flags

    cflags = ["-mcpu=cortex-m4", "-mthumb", "-mfp16-format=ieee", "-funsigned-char", "-fshort-enums", "-O2", "-g3",
              "-Wall", "-DX=1"]
    assert target_flags(cflags) == ["-mcpu=cortex-m4", "-mthumb", "-mfp16-format=ieee", "-funsigned-char", "-fshort-enums"]
    # clang has __fp16 natively on ARM and rejects -mfp16-format
    assert target_flags(cflags, for_clang=True) == ["-mcpu=cortex-m4", "-mthumb", "-funsigned-char", "-fshort-enums"]


def test_gcc_flags_keep_char_signedness_and_enum_size(tmp_path: Path) -> None:
    from esqa.analyzers.gcc import _flags_for
    from esqa.config import BuildConfig, TargetConfig

    cfg = ProjectConfig(name="t", target=TargetConfig(toolchain="arm-none-eabi"),
                        build=BuildConfig(cflags=["-mcpu=cortex-m4", "-mthumb", "-funsigned-char", "-fshort-enums"]))
    project = make_project(tmp_path / "fw", {"src/main.c": "int main(void) { return 0; }\n"}, cfg)
    if not project.is_embedded_target():
        pytest.skip("arm-none-eabi toolchain not installed")
    flags = _flags_for(project, "src/main.c")
    assert "-funsigned-char" in flags and "-fshort-enums" in flags and "-mcpu=cortex-m4" in flags


def test_clip_text_cuts_at_a_word_and_marks_the_cut():
    from esqa.core.utils import clip_text

    msg = ("Call to function 'strcpy' is insecure as it does not provide bounding of the memory buffer. "
           "Replace unbounded copy functions with analogous functions that support length arguments such as 'strlcpy'.")
    out = clip_text(msg, 160)
    assert len(out) <= 160 and out.endswith("…")
    assert msg.startswith(out[:-1])
    assert msg[len(out) - 1] == " "  # the cut falls between words
    assert clip_text("short  text\n", 160) == "short text"
    # one very long token still gets clipped to the limit
    assert len(clip_text("x" * 500, 40)) == 40


def test_finding_titles_are_clipped_by_the_factory(tmp_path):
    from esqa.analyzers.base import AnalysisContext, Analyzer

    proj = make_project(tmp_path / "p", {"src/main.c": MAIN_C})

    class _Probe(Analyzer):
        name = "probe"

        def run(self):  # pragma: no cover - not called
            raise NotImplementedError

    f = _Probe(AnalysisContext(project=proj, work_dir=tmp_path / "w")).finding(rule_id="probe:x", title="word " * 80, message="m", file="src/main.c", line=1)
    assert len(f.title) <= 160 and f.title.endswith("…")


def test_source_missing_from_compile_db_gets_the_builds_shared_context(tmp_path: Path) -> None:
    """Crazyflie: deck drivers disabled in Kconfig are not in compile_commands.json, but still analysed. They used
    to get only the auto-detected header dirs, so build/include/generated (autoconf.h), -DSTM32F40_41xxx and -mcpu
    were missing and clang failed on 26 units."""
    root = tmp_path / "fw"
    entries = [
        {"directory": str(root / "build"), "file": "../src/main.c",
         "arguments": ["arm-none-eabi-gcc", "-Wp,-MD,src/.main.o.d", "-I../inc", "-Iinclude/generated",
                       "-DSTM32F40_41xxx", "-DMODULE=main", "-mcpu=cortex-m4", "-std=gnu11", "-c", "../src/main.c"]},
        {"directory": str(root / "build"), "file": "../src/util.c",
         "arguments": ["arm-none-eabi-gcc", "-Wp,-MD,src/.util.o.d", "-I../inc", "-Iinclude/generated",
                       "-I../drivers/util", "-DSTM32F40_41xxx", "-DMODULE=util", "-mcpu=cortex-m4", "-std=gnu11",
                       "-fno-strict-aliasing", "-c", "../src/util.c"]},
    ]
    write_tree(root, {"src/main.c": MAIN_C, "src/util.c": UTIL_C, "inc/util.h": UTIL_H,
                      "src/extra.c": "int extra(void) { return 0; }\n",
                      "build/include/generated/autoconf.h": "#define CONFIG_X 1\n",
                      "build/compile_commands.json": json.dumps(entries)})
    p = Project(root, ProjectConfig(name="t", build={"compile_commands": "build/compile_commands.json"},
                                    sources={"defines": ["EXTRA_CFG=1"]}))
    extra = p.flags_for("src/extra.c")
    assert str(root / "build" / "include" / "generated") in extra.include_dirs
    assert str(root / "drivers" / "util") in extra.include_dirs           # union of the database's directories
    assert extra.defines == ["STM32F40_41xxx", "EXTRA_CFG=1"]             # per-file MODULE=... left out
    assert extra.other_flags == ["-mcpu=cortex-m4", "-std=gnu11"]         # -fno-strict-aliasing is util.c's only
    assert "MODULE=util" in p.flags_for("src/util.c").defines             # listed units keep their own flags


def test_findings_in_sources_outside_the_build_are_tagged(tmp_path: Path) -> None:
    """A finding in a source the compile database does not list gets extra.not_in_build; it stays active."""
    from esqa.core.postprocess import postprocess
    from esqa.models import Severity
    from esqa.reporting.exporters import to_markdown
    from esqa.models import RunResult

    from conftest import mk

    root = tmp_path / "fw"
    entries = [{"directory": str(root), "file": "src/main.c", "arguments": ["gcc", "-c", "src/main.c"]}]
    write_tree(root, {"src/main.c": MAIN_C, "src/off.c": "int off(void) { return 0; }\n", "inc/util.h": UTIL_H,
                      "compile_commands.json": json.dumps(entries)})
    p = Project(root, ProjectConfig(name="t"))
    found = [mk("A", file="src/main.c", severity=Severity.HIGH), mk("B", file="src/off.c", severity=Severity.HIGH),
             mk("C", file="inc/util.h", severity=Severity.HIGH)]
    out, _, stats = postprocess(p, found, fp_rules=[])
    tagged = {f.location.file: f.extra.get("not_in_build", False) for f in out}
    assert tagged == {"src/main.c": False, "src/off.c": True, "inc/util.h": False}
    assert stats["not_in_build"] == 1
    assert all(f.is_active for f in out)
    md = to_markdown(RunResult(run_id="r", project_id="p", project_name="t", project_root=str(root), findings=out))
    assert "1 aktif bulgu, derleme yapılandırmasının derlemediği" in md
    assert "`src/off.c` *(derlemede yok)*" in md and "`src/main.c` |" in md


def test_without_compile_db_nothing_is_tagged_as_outside_the_build(tmp_path: Path) -> None:
    from esqa.core.postprocess import postprocess

    from conftest import mk

    root = write_tree(tmp_path / "fw", {"src/main.c": MAIN_C})
    out, _, stats = postprocess(Project(root, ProjectConfig(name="t")), [mk("A", file="src/main.c")], fp_rules=[])
    assert "not_in_build" not in out[0].extra and stats["not_in_build"] == 0


def test_project_ids_transliterate_turkish_letters() -> None:
    from esqa.pipeline import legacy_slugify, slugify

    assert slugify("Kör test (geçici)") == "kor-test-gecici"
    assert slugify("Örnek 4 – Kalite ve mimari hataları") == "ornek-4-kalite-ve-mimari-hatalari"
    assert slugify("İŞLEMCİ Çğü") == "islemci-cgu"
    assert slugify("Café_Ünïcode") == "cafe-unicode"
    assert slugify("çğş") == "cgs" and slugify("—") == "project"
    assert legacy_slugify("Kör test") == "k-r-test"
