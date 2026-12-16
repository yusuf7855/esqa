"""Finding post-processing: de-duplication, merging, fingerprints, suppressions, triage, baseline diff."""

from __future__ import annotations

from datetime import date
from pathlib import Path

from esqa.config import ProjectConfig, SuppressionRule
from esqa.core.postprocess import (
    apply_config_suppressions,
    apply_fp_rules,
    apply_inline_suppressions,
    apply_triage,
    compute_fingerprints,
    diff_baseline,
    drop_exact_duplicates,
    load_fp_rules,
    merge_cross_tool,
    postprocess,
)
from esqa.core.project import Project
from esqa.models import Category, Confidence, Severity, TriageState

from conftest import make_project, mk

SRC = """\
#include <string.h>
void f(char *d, const char *s)
{
    strcpy(d, s);
    strcpy(d, s);
}
"""


# --------------------------------------------------------------------------- fingerprints
def test_fingerprint_survives_line_shift(tmp_path: Path) -> None:
    proj = make_project(tmp_path, {"src/a.c": SRC})
    a = [mk("esqa:api.strcpy", line=4, function="f")]
    compute_fingerprints(proj, a)

    (tmp_path / "src/a.c").write_text("/* new header */\n\n\n" + SRC, encoding="utf-8")
    proj2 = Project(tmp_path, ProjectConfig(name="t"))
    b = [mk("esqa:api.strcpy", line=7, function="f")]
    compute_fingerprints(proj2, b)
    assert a[0].fingerprint == b[0].fingerprint
    assert len(a[0].fingerprint) == 20


def test_identical_lines_get_distinct_fingerprints(tmp_path: Path) -> None:
    proj = make_project(tmp_path, {"src/a.c": SRC})
    fs = [mk("esqa:api.strcpy", line=4, function="f"), mk("esqa:api.strcpy", line=5, function="f")]
    compute_fingerprints(proj, fs)
    assert fs[0].fingerprint != fs[1].fingerprint


def test_fingerprint_changes_when_code_changes(tmp_path: Path) -> None:
    proj = make_project(tmp_path, {"src/a.c": SRC})
    a = [mk("esqa:api.strcpy", line=4, function="f")]
    compute_fingerprints(proj, a)
    (tmp_path / "src/a.c").write_text(SRC.replace("strcpy(d, s);\n    strcpy", "strcpy(d, s + 1);\n    strcpy"))
    b = [mk("esqa:api.strcpy", line=4, function="f")]
    compute_fingerprints(Project(tmp_path, ProjectConfig(name="t")), b)
    assert a[0].fingerprint != b[0].fingerprint


def test_project_level_fingerprint_ignores_numbers(tmp_path: Path) -> None:
    proj = make_project(tmp_path, {})
    a = [mk("mem.ram", file="", line=0, title="RAM usage 91.2 % exceeds 85 %")]
    b = [mk("mem.ram", file="", line=0, title="RAM usage 93.7 % exceeds 85 %")]
    compute_fingerprints(proj, a)
    compute_fingerprints(proj, b)
    assert a[0].fingerprint == b[0].fingerprint


# --------------------------------------------------------------------------- de-duplication / merging
def test_drop_exact_duplicates_keeps_first() -> None:
    fs = [mk("R", line=3), mk("R", line=3), mk("R", line=4)]
    assert len(drop_exact_duplicates(fs)) == 2


def test_merge_cross_tool_same_defect() -> None:
    a = mk("arrayIndexOutOfBounds", tool="cppcheck", line=10, kind="out-of-bounds", cwe=[788], severity=Severity.HIGH,
           category=Category.SECURITY)
    b = mk("clang-analyzer-security.ArrayBound", tool="clang-tidy", line=10, kind="buffer-overflow", cwe=[119],
           severity=Severity.HIGH, category=Category.SECURITY, recommendation="check the index")
    out = merge_cross_tool([a, b])
    assert len(out) == 1
    primary = out[0]
    assert primary.tool == "clang-tidy"  # preferred tool on equal severity
    assert primary.also_reported_by == ["cppcheck:arrayIndexOutOfBounds"]
    assert primary.cwe == [119, 788]
    assert primary.confidence == Confidence.HIGH  # independent confirmation


def test_merge_tag_does_not_repeat_the_tool_namespace() -> None:
    a = mk("gcc:-Wanalyzer-null-dereference", tool="gcc-analyzer", line=7, kind="null-dereference", cwe=[476],
           severity=Severity.HIGH)
    b = mk("gcc:-Wnull-dereference", tool="gcc", line=7, kind="null-dereference", cwe=[476], severity=Severity.MEDIUM)
    out = merge_cross_tool([a, b])
    assert len(out) == 1
    assert out[0].also_reported_by == ["gcc:-Wnull-dereference"]


def test_merge_keeps_different_misra_rules_apart() -> None:
    a = mk("misra-c2012-10.4", tool="cppcheck-misra", line=5, kind="misra", standards={"MISRA C:2012": ["Rule 10.4"]})
    b = mk("misra-c2012-14.4", tool="cppcheck-misra", line=5, kind="misra", standards={"MISRA C:2012": ["Rule 14.4"]})
    c = mk("readability-x", tool="clang-tidy", line=5, kind="misra", standards={"MISRA C:2012": ["Rule 10.4"]})
    out = merge_cross_tool([a, b, c])
    assert len(out) == 2
    merged = next(f for f in out if f.also_reported_by)
    assert {merged.rule_id, merged.also_reported_by[0].split(":", 1)[1]} == {"misra-c2012-10.4", "readability-x"}


def test_merge_does_not_join_unrelated_kinds() -> None:
    a = mk("nullPointer", tool="cppcheck", line=7, kind="null-dereference", cwe=[476])
    b = mk("esqa:api.strcpy", tool="insecure_api", line=7, kind="insecure-api", cwe=[120])
    assert len(merge_cross_tool([a, b])) == 2


def test_merge_by_shared_cwe_but_not_compiler_warning() -> None:
    a = mk("nullPointer", tool="cppcheck", line=7, kind="null-dereference", cwe=[476])
    b = mk("-Wanalyzer-null-dereference", tool="gcc-analyzer", line=7, kind="null-deref", cwe=[476])
    c = mk("-Wnonnull", tool="gcc", line=7, kind="compiler-warning", cwe=[476])
    out = merge_cross_tool([a, b, c])
    assert len(out) == 2
    assert any(f.tool == "gcc" for f in out)


# --------------------------------------------------------------------------- suppressions
SUPPRESS_SRC = """\
#include <string.h>
void f(char *d, const char *s)
{
    strcpy(d, s); // esqa-suppress(esqa:api.strcpy): length checked by caller
    /* esqa-deviation(Rule 21.6): stdio used only in the debug console */
    printf("x");
    strcat(d, s); // NOLINT(bugprone-*)
    // cppcheck-suppress nullPointer
    *d = 0;
    gets(d); // esqa-suppress(other-rule): does not match
}
"""


def test_inline_suppressions(tmp_path: Path) -> None:
    proj = make_project(tmp_path, {"src/a.c": SUPPRESS_SRC})
    fs = [
        mk("esqa:api.strcpy", tool="insecure_api", line=4),
        mk("misra-c2012-21.6", tool="cppcheck-misra", line=6, kind="misra", standards={"MISRA C:2012": ["Rule 21.6"]}),
        mk("bugprone-not-null-terminated-result", tool="clang-tidy", line=7),
        mk("readability-foo", tool="clang-tidy", line=7),
        mk("nullPointer", tool="cppcheck", line=9),
        mk("esqa:api.gets", tool="insecure_api", line=10),
    ]
    n = apply_inline_suppressions(proj, fs)
    by = {f.rule_id: f for f in fs}
    assert by["esqa:api.strcpy"].suppressed
    assert "length checked by caller" in by["esqa:api.strcpy"].suppression_reason
    assert by["misra-c2012-21.6"].suppressed and by["misra-c2012-21.6"].extra.get("deviation") is True
    assert by["bugprone-not-null-terminated-result"].suppressed
    assert not by["readability-foo"].suppressed  # NOLINT restricted to bugprone-*
    assert by["nullPointer"].suppressed
    assert not by["esqa:api.gets"].suppressed  # rule list does not match
    assert n == 4


def test_inline_suppression_on_previous_line_requires_comment(tmp_path: Path) -> None:
    src = 'const char *m = "esqa-suppress";\nstrcpy(a, b);\n'
    proj = make_project(tmp_path, {"src/a.c": src})
    f = mk("esqa:api.strcpy", tool="insecure_api", line=2)
    apply_inline_suppressions(proj, [f])
    assert not f.suppressed


def test_config_suppressions_with_expiry() -> None:
    cfg = ProjectConfig(suppressions=[
        SuppressionRule(rule="esqa:api.*", path="src/legacy/**", reason="legacy module, replaced in v2", author="qa"),
        SuppressionRule(rule="CWE-476", path="**", reason="old", expires="2020-01-01"),
        SuppressionRule(rule="nullPointer", path="src/a.c", line=99, reason="only line 99"),
        SuppressionRule(rule="x", reason="bad date", expires="not-a-date"),
    ])
    fs = [
        mk("esqa:api.strcpy", file="src/legacy/old.c", line=3),
        mk("esqa:api.strcpy", file="src/new.c", line=3),
        mk("nullPointer", file="src/a.c", line=7, cwe=[476]),
        mk("nullPointer", file="src/a.c", line=99, cwe=[476]),
    ]
    n, expired = apply_config_suppressions(cfg, fs, today=date(2026, 1, 1))
    assert n == 2
    assert [f.suppressed for f in fs] == [True, False, False, True]
    assert "(qa)" in fs[0].suppression_reason
    assert len(expired) == 2
    assert any("süresi 2025" in e or "süresi" in e and "doldu" in e for e in expired)
    assert any("geçersiz" in e for e in expired)


def test_suppression_matches_misra_and_cwe_aliases() -> None:
    cfg = ProjectConfig(suppressions=[SuppressionRule(rule="MISRA 11.4", reason="hw access")])
    f = mk("misra-c2012-11.4", kind="misra", standards={"MISRA C:2012": ["Rule 11.4"]})
    apply_config_suppressions(cfg, [f])
    assert f.suppressed


def test_suppression_suffix_matches_only_at_a_separator(tmp_path: Path) -> None:
    """'1.4' names Rule 1.4, not Rule 11.4 / 21.4; '87' is not CWE-787 (a suffix must start at a separator)."""
    def rule(n: str):
        return mk(f"misra-c2012-{n}", tool="cppcheck-misra", kind="misra", standards={"MISRA C:2012": [f"Rule {n}"]})

    r14, r114, r214 = rule("1.4"), rule("11.4"), rule("21.4")
    apply_config_suppressions(ProjectConfig(suppressions=[SuppressionRule(rule="1.4", reason="x")]), [r14, r114, r214])
    assert [f.suppressed for f in (r14, r114, r214)] == [True, False, False]
    cwe = mk("cppcheck:arrayIndexOutOfBounds", cwe=[787])
    apply_config_suppressions(ProjectConfig(suppressions=[SuppressionRule(rule="87", reason="x")]), [cwe])
    assert not cwe.suppressed
    apply_config_suppressions(ProjectConfig(suppressions=[SuppressionRule(rule="787", reason="x")]), [cwe])
    assert cwe.suppressed
    # bare tool rule names still match the "tool:rule" spelling
    npd = mk("nullPointer", tool="cppcheck")
    apply_config_suppressions(ProjectConfig(suppressions=[SuppressionRule(rule="nullPointer", reason="x")]), [npd])
    assert npd.suppressed

    # the inline deviation comment shown on the MISRA rules page: esqa-deviation(11.4) and esqa-deviation(Dir 4.6)
    proj = make_project(tmp_path, {"src/a.c": "x = (uint32_t)p; /* esqa-deviation(11.4): register access */\n"
                                              "int y; /* esqa-deviation(Dir 4.6): vendor API type */\n"})
    a, b = rule("11.4"), rule("1.4")
    c = mk("misra-c2012-dir-4.6", tool="cppcheck-misra", kind="misra", line=2, standards={"MISRA C:2012": ["Dir 4.6"]})
    for f in (a, b):
        f.location.file, f.location.line = "src/a.c", 1
    c.location.file = "src/a.c"
    apply_inline_suppressions(proj, [a, b, c])
    assert a.suppressed and a.extra.get("deviation") is True and "register access" in a.suppression_reason
    assert not b.suppressed
    assert c.suppressed and c.extra.get("deviation") is True


# --------------------------------------------------------------------------- false-positive rules
def test_builtin_fp_rules(tmp_path: Path) -> None:
    src = ("void TIM2_IRQHandler(void) {}\n"
           "#define GPIOA ((GPIO_TypeDef *) GPIOA_BASE)\n")
    proj = make_project(tmp_path, {"src/it.c": src})
    unused = mk("unusedFunction", tool="cppcheck", file="src/it.c", line=1, function="TIM2_IRQHandler",
                message="The function 'TIM2_IRQHandler' is never used.", severity=Severity.LOW)
    cast = mk("misra-c2012-11.4", tool="cppcheck-misra", file="src/it.c", line=2, kind="misra",
              severity=Severity.MEDIUM)
    n = apply_fp_rules(proj, [unused, cast], load_fp_rules())
    assert n == 2
    assert unused.suppressed and unused.extra["fp_rule"].startswith("vector-table-handler-unused")
    assert "Bilinen yanlış pozitif" in unused.suppression_reason
    assert not cast.suppressed and cast.severity == Severity.LOW and cast.confidence == Confidence.LOW


def test_project_fp_rules_extend_builtin(tmp_path: Path) -> None:
    proj = make_project(tmp_path, {"src/a.c": "x = HAL_GetTick();\n"})
    f = mk("knownConditionTrueFalse", tool="cppcheck", line=1)
    rules = load_fp_rules([{"id": "hal-tick", "rule": "cppcheck:knownCondition*", "code": "HAL_GetTick",
                            "reason": "volatile tick counter"}])
    apply_fp_rules(proj, [f], rules)
    assert f.suppressed and f.extra["fp_rule"] == "hal-tick"


# --------------------------------------------------------------------------- triage + baseline
def test_triage_matches_alt_fingerprints() -> None:
    f = mk("R")
    f.fingerprint = "aaa"
    f.extra["alt_fingerprints"] = ["bbb"]
    n = apply_triage([f], {"bbb": {"state": "false_positive", "comment": "checked"}})
    assert n == 1 and f.triage == TriageState.FALSE_POSITIVE and not f.is_active


def test_diff_baseline_new_existing_fixed() -> None:
    def fp(f, v):
        f.fingerprint = v
        return f

    base = [fp(mk("A"), "a"), fp(mk("B"), "b"), fp(mk("C", triage=TriageState.FALSE_POSITIVE), "c"), fp(mk("D"), "d")]
    base[3].extra["alt_fingerprints"] = ["d-alt"]
    head = [fp(mk("A"), "a"), fp(mk("N"), "n"), fp(mk("D2"), "d-alt")]
    fixed, _ = diff_baseline(head, base)
    assert [f.baseline_state for f in head] == ["existing", "new", "existing"]
    # 'b' disappeared -> fixed; dismissed 'c' is not reported as fixed; 'd' matched via alternative fingerprint
    assert [f.fingerprint for f in fixed] == ["b"]
    assert fixed[0].baseline_state == "fixed"


def test_postprocess_end_to_end(tmp_path: Path) -> None:
    files = {"src/a.c": SRC, "Middlewares/Third_Party/lib/x.c": "int x;\n",
             "Middlewares/Third_Party/FreeRTOS/Source/include/task.h": '#define tskKERNEL_VERSION_NUMBER "V10.0.1"\n'}
    proj = make_project(tmp_path, files, ProjectConfig(name="t", sources={"third_party": ["Middlewares/**"]}))
    raw = [
        mk("esqa:api.strcpy", tool="insecure_api", line=4, severity=Severity.HIGH, category=Category.SECURITY),
        mk("esqa:api.strcpy", tool="insecure_api", line=4, severity=Severity.HIGH, category=Category.SECURITY),
        mk("unusedVariable", file="Middlewares/Third_Party/lib/x.c", line=1),
        mk("CVE-2021-31571", tool="dependency_vulns", kind="vulnerable-dependency", severity=Severity.CRITICAL,
           category=Category.SECURITY, file="Middlewares/Third_Party/FreeRTOS/Source/include/task.h", line=1),
    ]
    findings, fixed, stats = postprocess(proj, raw, fp_rules=[], baseline=[])
    assert stats["raw"] == 4 and stats["after_exact_dedup"] == 3
    by = {f.rule_id: f for f in findings}
    assert by["unusedVariable"].third_party
    assert not by["CVE-2021-31571"].third_party  # product-level finding on a vendored file stays visible
    assert findings[0].severity == Severity.CRITICAL  # sorted by severity
    assert all(f.baseline_state == "new" for f in findings) and fixed == []
    assert by["esqa:api.strcpy"].snippet and by["esqa:api.strcpy"].extra["snippet_start"] == 2


def test_config_accepts_yaml_scalars(tmp_path) -> None:
    from esqa.config import load_config

    (tmp_path / "esqa.yml").write_text(
        "name: 2024\nversion: 1.0\nsuppressions:\n  - rule: esqa:api.gets\n    expires: 2027-06-30\n", encoding="utf-8")
    cfg = load_config(tmp_path)
    assert cfg.name == "2024" and cfg.version == "1.0"
    assert cfg.suppressions[0].expires == "2027-06-30"


def test_same_rule_of_one_tool_from_two_analyzers_is_one_finding() -> None:
    """GCC SARIF imported next to the native gcc run: one defect, reported once."""
    def gcc(column: int, analyzer: str):
        f = mk("gcc:-Wuse-after-free", tool="gcc", line=4)
        f.location.column = column
        f.extra["analyzer"] = analyzer
        return f

    native, imported = gcc(16, "gcc"), gcc(9, "sarif_import")
    other_var = gcc(30, "gcc")  # same analyzer: a second diagnostic on the line, kept apart
    out = merge_cross_tool([native, imported, other_var])
    assert len(out) == 2
    assert out[0] is native and native.also_reported_by == ["gcc:-Wuse-after-free (sarif_import)"]
    assert not other_var.also_reported_by
