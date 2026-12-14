"""Evidence of a finding: the producing tool command is recorded and turned into a re-runnable one, and the
explanation names the method, the confidence reasons and the command."""

from __future__ import annotations

from pathlib import Path

from esqa.core.evidence import _portable, analyzers_for, attach_repro, explain
from esqa.core.project import Project
from esqa.core.utils import record_commands, run_cmd
from esqa.models import Category, Finding, Location, Severity


def _finding(tool: str, rule: str, file: str, line: int = 3, **kw) -> Finding:
    return Finding(tool=tool, rule_id=rule, title="t", message="m", kind=kw.pop("kind", "out-of-bounds"),
                   category=Category.QUALITY, severity=Severity.HIGH,
                   location=Location(file=file, line=line), **kw)


def _project(tmp_path: Path) -> Project:
    (tmp_path / "src").mkdir()
    (tmp_path / "inc").mkdir()
    (tmp_path / "src" / "a.c").write_text('#include "b.h"\nint a(void) { return 0; }\n')
    (tmp_path / "src" / "c.c").write_text("int c(void) { return 1; }\n")
    (tmp_path / "inc" / "b.h").write_text('#include "d.h"\n')
    (tmp_path / "inc" / "d.h").write_text("#define D 1\n")
    return Project(tmp_path)


def test_commands_are_recorded_per_project(tmp_path: Path) -> None:
    other = tmp_path.parent / (tmp_path.name + "-other")
    other.mkdir()
    with record_commands(tmp_path) as mine:
        run_cmd(["echo", str(tmp_path / "x.c")])
        run_cmd(["echo", "unrelated"], cwd=other)
        run_cmd(["echo", "in-root"], cwd=tmp_path)
    assert [i["argv"][1] for i in mine.items] == [str(tmp_path / "x.c"), "in-root"]


def test_portable_command_keeps_only_the_finding_file(tmp_path: Path) -> None:
    root = str(tmp_path)
    work = f"{root}/.esqa/work"
    lst = tmp_path / "files.txt"
    lst.write_text(f"{root}/src/a.c\n{root}/src/c.c")
    argv = ["cppcheck", "--xml", "--xml-version=2", f"-I{root}/inc", f"-I{work}/cppcheck/overlay{root}/inc2",
            f"--addon={work}/cppcheck/misra.json", "-j8", f"--cppcheck-build-dir={work}/b", f"--file-list={lst}"]
    files = {"src/a.c", "src/c.c"}
    out, wd = _portable(argv, root, root, "src/c.c", files, work, lst.read_text().split())
    # scratch overlay -> real directory, generated addon file -> bundled misra addon, machine output dropped
    assert out == ["cppcheck", "-Iinc", "-Iinc2", "--addon=misra", "src/c.c"]
    assert wd == "."
    # rules decided over the whole program keep every analysed file
    out, _ = _portable(argv, root, root, None, files, work, lst.read_text().split())
    assert out[-2:] == ["src/a.c", "src/c.c"]
    # a compiler command for another file than the finding's drops nothing but output format
    cc = ["gcc", "-c", "-o", "/dev/null", "-fdiagnostics-format=json", f"-I{root}/inc", f"{root}/src/a.c"]
    assert _portable(cc, root, root, "src/a.c", files)[0] == ["gcc", "-c", "-o", "/dev/null", "-Iinc", "src/a.c"]
    gl = ["gitleaks", "detect", "--source", root, "--report-format", "json", "--report-path", f"{work}/g.json"]
    assert _portable(gl, root, root, "src/a.c", files)[0] == ["gitleaks", "detect", "--source", "."]


def test_header_finding_is_reproduced_through_an_including_source(tmp_path: Path) -> None:
    p = _project(tmp_path)
    root = str(p.root)
    with record_commands(root) as log:
        for src in ("src/a.c", "src/c.c"):
            log.add(["clang-tidy", "--quiet", f"{root}/{src}", "--", f"-I{root}/inc"], root)
    fs = [_finding("clang-tidy", "clang-tidy:bugprone-x", "inc/d.h"),
          _finding("clang-tidy", "clang-tidy:bugprone-x", "src/c.c"),
          _finding("clang-tidy", "clang-tidy:bugprone-x", "inc/nowhere.h")]
    table = attach_repro(p, fs, log)
    via = fs[0].extra["repro"]
    assert via["via"] == "src/a.c" and table[via["cmd"]] == ["clang-tidy", "src/a.c", "--", "-Iinc"]
    assert fs[1].extra["repro"]["via"] is None and "src/c.c" in table[fs[1].extra["repro"]["cmd"]]
    assert len(table) == 2
    # no command analysed a file including it: no command is offered rather than one that would not show it
    assert "repro" not in fs[2].extra


def test_cross_unit_misra_rule_keeps_the_whole_file_list(tmp_path: Path) -> None:
    p = _project(tmp_path)
    root = str(p.root)
    lst = tmp_path / "list.txt"
    lst.write_text(f"{root}/src/a.c\n{root}/src/c.c")
    with record_commands(root) as log:
        log.add(["cppcheck", f"--addon={root}/x/misra.json", f"--file-list={lst}"], root)
    one = _finding("cppcheck-misra", "misra-c2012-10.4", "src/a.c", kind="misra")
    prog = _finding("cppcheck-misra", "misra-c2012-5.9", "src/a.c", kind="misra")
    prog2 = _finding("cppcheck-misra", "misra-c2012-5.9", "src/c.c", kind="misra")
    table = attach_repro(p, [one, prog, prog2], log)
    assert table[one.extra["repro"]["cmd"]][-1] == "src/a.c" and one.extra["repro"]["via"] is None
    assert table[prog.extra["repro"]["cmd"]][-2:] == ["src/a.c", "src/c.c"] and prog.extra["repro"]["via"] == "*"
    # the whole-program command is stored once, not per finding
    assert prog.extra["repro"]["cmd"] == prog2.extra["repro"]["cmd"] and len(table) == 2


def test_explain_names_method_confirmation_and_commands() -> None:
    f = _finding("gcc-analyzer", "gcc:-Wanalyzer-null-dereference", "src/a.c", kind="null-dereference",
                 related=[Location(file="src/a.c", line=1, note="NULL atanır"), Location(file="src/a.c", line=3, note="erişim")])
    f.extra["repro"] = {"cmd": 1, "cwd": ".", "via": None}
    f.extra["merged"] = [{"tool": "cppcheck", "rule_id": "nullPointer", "message": "Null pointer",
                          "repro": {"cmd": 0, "cwd": ".", "via": None}}]
    ev = explain(f.model_dump(mode="json"), [["cppcheck", "src/a.c"], ["gcc", "-fanalyzer", "src/a.c"]])
    assert "NULL" in ev["why"] and "-fanalyzer" in ev["method"]["title"]
    assert any("cppcheck" in r for r in ev["confidence"]["reasons"])
    assert any("2 adımlık" in r for r in ev["confidence"]["reasons"])
    assert [r["command"] for r in ev["reproduce"]] == ["gcc -fanalyzer src/a.c", "cppcheck src/a.c"]
    # the confirming tool's own rule is what its output shows
    assert "nullPointer" in ev["reproduce"][1]["expect"]
    assert [m["tool"] for m in ev["raw"]] == ["gcc-analyzer", "cppcheck"]


def test_internal_analyzer_command_runs_what_the_finding_needs() -> None:
    # the FreeRTOS task stack check reads the stack analysis and the task list of the concurrency analysis
    assert {"freertos", "stack", "concurrency", "architecture"} <= set(analyzers_for("freertos"))
    f = _finding("freertos", "esqa:rtos.task-stack-overflow", "src/a.c", kind="task-stack-overflow")
    cmd = explain(f.model_dump(mode="json"))["reproduce"][0]["command"]
    assert cmd.startswith("esqa analyze . --only freertos,") and "stack" in cmd and "--no-store" in cmd


def test_dependency_vulnerability_points_at_the_version_line() -> None:
    f = _finding("dependency_vulns", "esqa:vuln.CVE-2021-31571", "inc/task.h", line=1, kind="vulnerable-dependency",
                 extra={"vuln_id": "CVE-2021-31571", "component": "freertos-kernel", "applicable": True})
    ev = explain(f.model_dump(mode="json"))
    assert [r["tool"] for r in ev["reproduce"]] == ["grep", "dependency_vulns"]
    assert ev["reproduce"][0]["command"] == "grep -n -i -E version inc/task.h"
    assert "sbom" in ev["reproduce"][1]["command"]


def test_cppcheck_command_regenerates_the_compiler_macros_it_was_given(tmp_path: Path) -> None:
    """cppcheck reads the toolchain's predefined macros from a scratch header (--include); the shown command writes
    them first with the same compiler command, so it runs outside the analysis."""
    from esqa.core.evidence import PREDEF_FILE

    p = _project(tmp_path)
    root = str(p.root)
    work = f"{root}/.esqa/work"
    with record_commands(root, work) as log:
        log.add(["arm-none-eabi-gcc", "-mcpu=cortex-m4", "-mthumb", "-dM", "-E", "-x", "c", "/dev/null"], root)
        log.add(["cppcheck", f"--include={work}/cppcheck/compiler_predefs.h", f"-I{root}/inc", f"{root}/src/a.c"],
                root)
    f = _finding("cppcheck", "cppcheck:nullPointer", "src/a.c")
    table = attach_repro(p, [f], log)
    r = f.extra["repro"]
    assert table[r["cmd"]] == ["cppcheck", f"--include={PREDEF_FILE}", "-Iinc", "src/a.c"]
    cmd = explain(f.model_dump(mode="json"), table)["reproduce"][0]["command"]
    assert cmd == (f"mkdir -p /tmp/esqa-kanit && arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb -dM -E -x c /dev/null > "
                   f"{PREDEF_FILE}.$$ && mv {PREDEF_FILE}.$$ {PREDEF_FILE} && cppcheck --include={PREDEF_FILE} -Iinc src/a.c")


def test_header_finding_is_reproduced_through_the_source_in_its_trace(tmp_path: Path) -> None:
    """Crazyflie estimator.h:160 (cppcheck uninitvar): the uninitialised value comes from a caller in
    lighthouse_position_est.c; analysing the first includer of the header does not show it."""
    p = _project(tmp_path)
    root = str(p.root)
    with record_commands(root) as log:
        for src in ("src/a.c", "src/c.c"):
            log.add(["cppcheck", f"-I{root}/inc", f"{root}/{src}"], root)
    f = _finding("cppcheck", "cppcheck:uninitvar", "inc/d.h",
                 related=[Location(file="src/c.c", line=1, note="Calling function 'x'")])
    table = attach_repro(p, [f], log)
    assert f.extra["repro"]["via"] == "src/c.c" and table[f.extra["repro"]["cmd"]][-1] == "src/c.c"


def test_compiler_warning_is_not_reproduced_by_a_build_that_silences_warnings(tmp_path: Path) -> None:
    """Crazyflie mpu6500.h -Wstrict-prototypes: the stack-usage build (-w) also compiles mpu6500.c and was chosen."""
    p = _project(tmp_path)
    root = str(p.root)
    with record_commands(root) as log:
        log.add(["arm-none-eabi-gcc", "-c", "-Os", "-fstack-usage", "-w", "-o", "x.o", f"{root}/src/a.c"], root)
        log.add(["arm-none-eabi-gcc", "-c", "-o", "/dev/null", "-fdiagnostics-format=json", "-Wall",
                 f"{root}/src/a.c"], root)
    f = _finding("gcc", "gcc:-Wstrict-prototypes", "inc/b.h")
    table = attach_repro(p, [f], log)
    assert "-w" not in table[f.extra["repro"]["cmd"]] and "-Wall" in table[f.extra["repro"]["cmd"]]
