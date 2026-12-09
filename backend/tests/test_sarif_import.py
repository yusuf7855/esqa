"""Import of external SARIF results (CodeQL and other tools) and their baseline handling."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from esqa.config import ProjectConfig
from esqa.core.project import Project
from esqa.models import Category, Confidence, Severity
from esqa.pipeline import RunOptions, plan_analyzers
from esqa.reporting import exporters as ex
from esqa.service import AnalysisRequest, analyze

from conftest import write_tree

MAIN_C = """\
#include <string.h>
static char buf[8];
void copy(const char *in)
{
    strcpy(buf, in);
    int unused = 0;
}
"""

FILES = {"src/main.c": MAIN_C, "src/util.c": "int util(void) { return 0; }\n"}


def codeql_sarif(revision: str = "0123456789abcdef") -> dict:
    """Shape of `codeql database analyze --format=sarif-latest`: rules in an extension."""
    help_md = ("# Unbounded copy\n\nThe copy does not check the destination size.\n\n"
               "## Recommendation\nUse a bounded copy such as `strlcpy` and check the length.\n\n"
               "## References\n* CWE-120\n")
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {"name": "CodeQL", "semanticVersion": "2.19.0", "rules": []},
                "extensions": [{
                    "name": "codeql/cpp-queries",
                    "rules": [
                        {"id": "cpp/unbounded-write", "shortDescription": {"text": "Unbounded write"},
                         "help": {"text": help_md, "markdown": help_md},
                         "properties": {"tags": ["security", "external/cwe/cwe-120", "external/cwe/cwe-787",
                                                 "external/cert/id/str31-c"],
                                        "security-severity": "9.3", "precision": "high",
                                        "problem.severity": "error"}},
                        {"id": "cpp/unused-local-variable", "shortDescription": {"text": "Unused local variable"},
                         "properties": {"tags": ["maintainability", "useless-code", "external/cwe/cwe-563"],
                                        "precision": "very-high", "problem.severity": "recommendation"}},
                    ],
                }],
            },
            "originalUriBaseIds": {"%SRCROOT%": {"uri": "file:///home/runner/work/fw/fw/"}},
            "versionControlProvenance": [{"repositoryUri": "https://example.invalid/fw", "revisionId": revision}],
            "invocations": [{"executionSuccessful": True, "toolExecutionNotifications": []}],
            "results": [
                {"ruleId": "cpp/unbounded-write", "rule": {"id": "cpp/unbounded-write", "index": 0,
                                                           "toolComponent": {"index": 0}},
                 "message": {"text": "This write into [buf](1) may overflow the destination."},
                 "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/main.c", "uriBaseId": "%SRCROOT%"},
                                                     "region": {"startLine": 5, "startColumn": 5, "endLine": 5}}}],
                 "relatedLocations": [{"id": 1, "message": {"text": "buf"},
                                       "physicalLocation": {"artifactLocation": {"uri": "src/main.c", "uriBaseId": "%SRCROOT%"},
                                                            "region": {"startLine": 2}}}],
                 "codeFlows": [{"threadFlows": [{"locations": [
                     {"location": {"message": {"text": "in"}, "physicalLocation": {
                         "artifactLocation": {"uri": "src/main.c", "uriBaseId": "%SRCROOT%"}, "region": {"startLine": 3}}}},
                     {"location": {"physicalLocation": {
                         "artifactLocation": {"uri": "src/main.c", "uriBaseId": "%SRCROOT%"}, "region": {"startLine": 5}}}},
                 ]}]}]},
                {"ruleId": "cpp/unused-local-variable", "rule": {"id": "cpp/unused-local-variable", "index": 1,
                                                                 "toolComponent": {"index": 0}},
                 "message": {"text": "Variable unused is not used."},
                 "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/main.c", "uriBaseId": "%SRCROOT%"},
                                                     "region": {"startLine": 6}}}]},
                # suppressed in the tool, absent from its baseline, outside the project: not imported
                {"ruleId": "cpp/unused-local-variable", "message": {"text": "suppressed"},
                 "suppressions": [{"kind": "inSource"}],
                 "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/util.c", "uriBaseId": "%SRCROOT%"},
                                                     "region": {"startLine": 1}}}]},
                {"ruleId": "cpp/unused-local-variable", "message": {"text": "gone"}, "baselineState": "absent",
                 "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/util.c", "uriBaseId": "%SRCROOT%"},
                                                     "region": {"startLine": 1}}}]},
                {"ruleId": "cpp/unbounded-write", "message": {"text": "system header"},
                 "locations": [{"physicalLocation": {"artifactLocation": {"uri": "file:///usr/include/string.h"},
                                                     "region": {"startLine": 10}}}]},
            ],
        }],
    }


def lint_sarif() -> dict:
    """A second tool: rules in the driver, ruleIndex, locations through the artifacts table,
    an absolute path of a Windows workstation."""
    return {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "PC-lint Plus", "rules": [
                {"id": "613", "shortDescription": {"text": "Potential use of null pointer"},
                 "defaultConfiguration": {"level": "error"}},
                {"id": "9003", "shortDescription": {"text": "Could define variable at block scope"},
                 "defaultConfiguration": {"level": "note"}, "properties": {"tags": ["MISRA", "external/misra/id/rule-8-9"]}},
            ]}},
            "artifacts": [{"location": {"uri": "file:///C:/Users/dev/fw/src/util.c"}}],
            "results": [
                {"ruleId": "613", "ruleIndex": 0, "message": {"text": "Possible use of null pointer 'p'"},
                 "locations": [{"physicalLocation": {"artifactLocation": {"index": 0}, "region": {"startLine": 1}}}]},
                {"ruleId": "9003", "ruleIndex": 1, "level": "warning", "message": {"text": "Could define at block scope"},
                 "locations": [{"physicalLocation": {"artifactLocation": {"uri": "C:\\Users\\dev\\fw\\src\\main.c"},
                                                     "region": {"startLine": 2}}}]},
            ],
        }],
    }


def _project(tmp_path: Path, sarifs: dict[str, dict], **options) -> Path:
    root = write_tree(tmp_path / "fw", FILES)
    for name, doc in sarifs.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(json.dumps(doc), encoding="utf-8")
    cfg = {"name": "fw", "analyzers": {"sarif_import": {"options": options}}} if options else {"name": "fw"}
    (root / "esqa.yml").write_text(json.dumps(cfg), encoding="utf-8")  # JSON is valid YAML
    return root


def _run(root: Path, only=("sarif_import",), **kw):
    run, gate = analyze(AnalysisRequest(root=root, baseline=kw.pop("baseline", "none"), run_build=False,
                                        only=list(only), **kw), store=None)
    assert run.status == "completed", run.error
    return run, gate


def test_codeql_results_are_normalised(tmp_path: Path) -> None:
    root = _project(tmp_path, {"build/codeql.sarif": codeql_sarif()}, files=["build/codeql.sarif"])
    run, _ = _run(root)
    by_rule = {f.rule_id: f for f in run.findings}
    assert set(by_rule) == {"codeql:cpp/unbounded-write", "codeql:cpp/unused-local-variable"}

    w = by_rule["codeql:cpp/unbounded-write"]
    assert w.tool == "codeql" and w.extra["sarif_tool"] == "CodeQL"
    assert (w.location.file, w.location.line, w.location.column) == ("src/main.c", 5, 5)
    assert w.severity == Severity.CRITICAL  # security-severity 9.3
    assert w.confidence == Confidence.HIGH
    assert w.cwe == [120, 787] and w.kind == "buffer-overflow" and w.category == Category.SECURITY
    assert w.standards["CERT C"] == ["STR31-C"]
    assert w.message == "This write into buf may overflow the destination."
    assert w.title == "Unbounded write"
    assert w.recommendation.startswith("Use a bounded copy such as `strlcpy`")
    assert [(r.file, r.line) for r in w.related] == [("src/main.c", 2), ("src/main.c", 3)]

    u = by_rule["codeql:cpp/unused-local-variable"]
    assert u.kind == "unused-variable" and u.category == Category.QUALITY
    assert u.severity == Severity.LOW  # problem.severity: recommendation

    m = run.metrics["sarif_import"]
    assert (m["imported"], m["suppressed_by_tool"], m["absent"], m["outside_project"]) == (2, 1, 1, 1)
    notes = " ".join(next(t for t in run.tools if t.name == "sarif_import").notes)
    assert "proje dışındaki ya da kapsam dışı" in notes and "bastırılmış" in notes


def test_rules_in_driver_artifact_index_and_foreign_absolute_paths(tmp_path: Path) -> None:
    root = _project(tmp_path, {"reports/lint.sarif": lint_sarif()}, files=["reports/*.sarif"])
    run, _ = _run(root)
    got = {(f.tool, f.rule_id, f.location.file, f.location.line, f.severity) for f in run.findings}
    assert got == {
        ("pc-lint-plus", "pc-lint-plus:613", "src/util.c", 1, Severity.HIGH),  # defaultConfiguration level error
        ("pc-lint-plus", "pc-lint-plus:9003", "src/main.c", 2, Severity.MEDIUM),  # result level wins
    }
    misra = next(f for f in run.findings if f.rule_id.endswith("9003"))
    assert misra.standards["MISRA C:2012"] == ["Rule 8.9"] and misra.kind == "misra"


def test_commit_mismatch_and_bad_files_are_reported(tmp_path: Path) -> None:
    (tmp_path / "outside.sarif").write_text(json.dumps(codeql_sarif()), encoding="utf-8")
    root = _project(tmp_path, {"a.sarif": codeql_sarif(revision="feedface"), "b.sarif": {"not": "sarif"}},
                    files=["a.sarif", "b.sarif", "missing.sarif", "../outside.sarif"])
    import subprocess

    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", "add", "."], cwd=root, check=True)
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "x"], cwd=root, check=True)
    run, _ = _run(root)
    notes = "\n".join(next(t for t in run.tools if t.name == "sarif_import").notes)
    assert "başka bir commit için üretilmiş (feedface" in notes
    assert "b.sarif SARIF değil" in notes
    assert "'missing.sarif' bulunamadı" in notes
    assert "'../outside.sarif' proje kökü dışında" in notes
    assert len(run.findings) == 2  # only a.sarif was imported


def test_operator_files_may_be_outside_the_project(tmp_path: Path) -> None:
    root = _project(tmp_path, {})
    sarif = tmp_path / "ci-artifacts" / "codeql.sarif"
    sarif.parent.mkdir()
    sarif.write_text(json.dumps(codeql_sarif()), encoding="utf-8")
    run, _ = _run(root, sarif_files=[sarif])
    assert len(run.findings) == 2


def test_not_applicable_without_sarif(tmp_path: Path) -> None:
    root = write_tree(tmp_path / "fw", FILES)
    project = Project(root, ProjectConfig(name="fw"))
    plan, skipped = plan_analyzers(project, RunOptions())
    assert "sarif_import" not in [c.name for c in plan]
    assert "SARIF dosyası tanımlı değil" in skipped["sarif_import"]
    plan, skipped = plan_analyzers(project, RunOptions(sarif_files=[root / "x.sarif"]))
    assert "sarif_import" in [c.name for c in plan]


def test_codeql_alert_merges_with_the_same_defect_of_another_tool(tmp_path: Path) -> None:
    root = _project(tmp_path, {"codeql.sarif": codeql_sarif()}, files=["codeql.sarif"])
    run, _ = _run(root, only=("insecure_api", "sarif_import"))
    on_line5 = [f for f in run.findings if f.location.file == "src/main.c" and f.location.line == 5]
    assert len(on_line5) == 1, [(f.tool, f.rule_id) for f in on_line5]
    assert any("codeql" in tag or "api" in tag for tag in on_line5[0].also_reported_by)


@pytest.mark.parametrize("with_sarif_in", ["head", "base"])
def test_findings_of_an_analyzer_missing_on_one_side_are_not_compared(tmp_path: Path, with_sarif_in: str) -> None:
    """CodeQL ran for the merge request but not for its baseline (or the other way round):
    its alerts are neither new (they would block the merge) nor fixed."""
    root = _project(tmp_path, {"codeql.sarif": codeql_sarif()})
    sarif = [root / "codeql.sarif"]
    base_run, _ = _run(root, only=("insecure_api", "sarif_import"),
                       sarif_files=sarif if with_sarif_in == "base" else [])
    base_json = tmp_path / "base.esqa.json"
    base_json.write_text(ex.to_json(base_run), encoding="utf-8")

    head, gate = _run(root, only=("insecure_api", "sarif_import"), baseline=str(base_json),
                      sarif_files=sarif if with_sarif_in == "head" else [])
    assert head.baseline_run_id == base_run.run_id
    stats = head.metrics["postprocess"]
    if with_sarif_in == "head":
        alone = [f for f in head.findings if f.tool == "codeql" and not f.also_reported_by]
        merged = [f for f in head.findings if f.tool == "codeql" and f.also_reported_by]
        assert alone and {f.baseline_state for f in alone} == {"uncompared"}
        assert stats["uncompared"] == len(alone)
        # the critical CodeQL alert on the strcpy line is the defect insecure_api reported in the
        # baseline: matched through the merged finding's fingerprint, so it is not new either
        assert [f.baseline_state for f in merged] == ["existing"]
        assert gate.passed, gate.summary()
        assert any("karşılaştırılmadı" in line for line in head.log)
    else:
        assert not [f for f in head.fixed_findings if f.tool == "codeql"]
        assert stats["not_fixed_uncompared"] >= 1
    # the analyzer that ran on both sides is still compared normally
    api = [f for f in head.findings if "insecure_api" in
           {f.extra.get("analyzer")} | {m.get("analyzer") for m in f.extra.get("merged", [])}]
    assert api and {f.baseline_state for f in api} == {"existing"}


def test_system_headers_and_excluded_files_are_not_mapped(tmp_path: Path) -> None:
    doc = codeql_sarif()
    results = doc["runs"][0]["results"]
    gen = {"ruleId": "cpp/unbounded-write", "message": {"text": "generated"},
           "locations": [{"physicalLocation": {"artifactLocation": {"uri": "build/gen.c", "uriBaseId": "%SRCROOT%"},
                                               "region": {"startLine": 1}}}]}
    sys_hdr = {"ruleId": "cpp/unbounded-write", "message": {"text": "libc"},
               "locations": [{"physicalLocation": {"artifactLocation": {"uri": "file:///usr/include/string.h"},
                                                   "region": {"startLine": 1}}}]}
    doc["runs"][0]["results"] = results[:1] + [gen, sys_hdr]
    root = _project(tmp_path, {"codeql.sarif": doc}, files=["codeql.sarif"])
    write_tree(root, {"include/string.h": "/* project libc subset */\n", "build/gen.c": "int g;\n"})
    cfg = json.loads((root / "esqa.yml").read_text())
    cfg["sources"] = {"exclude": ["build/**"]}
    (root / "esqa.yml").write_text(json.dumps(cfg), encoding="utf-8")
    run, _ = _run(root)
    assert [(f.location.file, f.location.line) for f in run.findings] == [("src/main.c", 5)]
    assert run.metrics["sarif_import"]["outside_project"] == 2


def gcc_sarif(build_dir: Path) -> dict:
    """Shape of GCC 13 `-fdiagnostics-format=sarif-file` (taken from a real arm-none-eabi-gcc run):
    paths relative to the compiler's working directory through the PWD base id."""
    loc = {"artifactLocation": {"uri": "../src/main.c", "uriBaseId": "PWD"},
           "region": {"startLine": 5, "startColumn": 5, "endColumn": 20}}
    return {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "GNU C11", "fullName": "GNU C11 version 13.2.1 (arm-none-eabi)", "rules": [
                {"id": "-Wanalyzer-double-free", "helpUri": "https://gcc.gnu.org/onlinedocs/gcc/Static-Analyzer-Options.html"},
                {"id": "-Wunused-variable"}]}},
            "taxonomies": [{"name": "CWE", "version": "4.7"}],
            "invocations": [{"executionSuccessful": True, "toolExecutionNotifications": []}],
            "originalUriBaseIds": {"PWD": {"uri": build_dir.as_uri() + "/"}},
            "results": [
                {"ruleId": "-Wanalyzer-double-free", "taxa": [{"id": "415", "toolComponent": {"name": "cwe"}}],
                 "level": "warning", "message": {"text": "double-'free' of 'tmp'"},
                 "locations": [{"physicalLocation": loc, "logicalLocations": [
                     {"name": "copy", "fullyQualifiedName": "copy", "kind": "function"}]}]},
                {"ruleId": "-Wunused-variable", "level": "warning", "message": {"text": "unused variable 'unused'"},
                 "locations": [{"physicalLocation": {**loc, "region": {"startLine": 6, "startColumn": 9}},
                                "logicalLocations": [{"name": "copy", "kind": "function"}]}]},
            ],
        }],
    }


def test_gcc_sarif_gets_the_native_rule_knowledge(tmp_path: Path) -> None:
    root = _project(tmp_path, {})
    (root / "build").mkdir()
    (root / "build" / "main.c.sarif").write_text(json.dumps(gcc_sarif(root / "build")), encoding="utf-8")
    run, _ = _run(root, sarif_files=[root / "build" / "main.c.sarif"])
    by_rule = {f.rule_id: f for f in run.findings}
    df = by_rule["gcc:-Wanalyzer-double-free"]
    assert (df.tool, df.kind, df.category) == ("gcc-analyzer", "double-free", Category.SECURITY)
    assert df.severity == Severity.CRITICAL  # every GCC diagnostic says "warning"; ESQA's knowledge decides
    assert 415 in df.cwe and df.function == "copy" and df.location.file == "src/main.c"
    assert df.message == "double-'free' of 'tmp' [-Wanalyzer-double-free]"  # the native gcc analyzer's wording
    uv = by_rule["gcc:-Wunused-variable"]
    assert (uv.tool, uv.kind, uv.severity) == ("gcc", "unused-variable", Severity.LOW)


def test_cppcheck_sarif_gets_the_native_rule_knowledge(tmp_path: Path) -> None:
    doc = {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "Cppcheck", "rules": [{"id": "nullPointer"}, {"id": "misra-c2012-17.7"}]}},
        "results": [
            {"ruleId": "nullPointer", "level": "error", "message": {"text": "Null pointer dereference: p"},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/main.c"}, "region": {"startLine": 5}}}]},
            {"ruleId": "misra-c2012-17.7", "level": "note", "message": {"text": "misra violation"},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/main.c"}, "region": {"startLine": 5}}}]},
        ]}]}
    root = _project(tmp_path, {"cppcheck.sarif": doc}, files=["cppcheck.sarif"])
    run, _ = _run(root)
    by_rule = {f.rule_id: f for f in run.findings}
    npd = by_rule["cppcheck:nullPointer"]
    assert (npd.tool, npd.kind) == ("cppcheck", "null-dereference") and 476 in npd.cwe
    assert by_rule["misra-c2012-17.7"].tool == "cppcheck-misra"
