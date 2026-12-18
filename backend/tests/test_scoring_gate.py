"""Quality score model and quality gate decisions."""

from __future__ import annotations

import pytest

from esqa.config import ProjectConfig, QualityGateConfig
from esqa.gate import evaluate_gate
from esqa.models import Category, Confidence, RunResult, ScoreBreakdown, Severity, TriageState
from esqa.scoring import compute_score, grade_for

from conftest import mk


@pytest.mark.parametrize("score,grade", [(100, "A"), (90, "A"), (89.9, "B"), (80, "B"), (70, "C"), (60, "D"),
                                         (59.9, "E"), (40, "E"), (39.9, "F"), (0, "F")])
def test_grade_boundaries(score: float, grade: str) -> None:
    assert grade_for(score) == grade


def test_clean_project_scores_100() -> None:
    s = compute_score([], 5.0, ProjectConfig(), {}, None)
    assert s.overall == 100.0 and s.grade == "A"


def test_critical_security_caps_overall_score() -> None:
    f = mk("CVE", category=Category.SECURITY, severity=Severity.CRITICAL, confidence=Confidence.LOW)
    s = compute_score([f], 1000.0, ProjectConfig(), {}, 100.0)  # tiny density, would otherwise be ~100
    assert s.overall == 59.0 and s.grade == "E"
    assert any("59" in e for e in s.explanation)


def test_inactive_findings_do_not_count() -> None:
    sup = mk("A", severity=Severity.HIGH, suppressed=True)
    tp = mk("B", severity=Severity.HIGH, third_party=True)
    fp = mk("C", severity=Severity.HIGH, triage=TriageState.FALSE_POSITIVE)
    s = compute_score([sup, tp, fp], 1.0, ProjectConfig(), {}, None)
    assert s.overall == 100.0


def test_score_is_normalised_by_code_size() -> None:
    fs = [mk(f"R{i}", severity=Severity.HIGH, category=Category.QUALITY) for i in range(10)]
    small = compute_score(fs, 1.0, ProjectConfig(), {}, None)
    large = compute_score(fs, 20.0, ProjectConfig(), {}, None)
    assert small.quality < large.quality < 100.0
    # kloc below 1 is treated as 1 KLOC so that tiny projects are not over-penalised
    assert compute_score(fs, 0.1, ProjectConfig(), {}, None).quality == small.quality


def test_memory_utilisation_reduces_memory_score() -> None:
    cfg = ProjectConfig()
    warn = compute_score([], 1.0, cfg, {"memory": {"ram": {"pct": 85.0}}}, None)
    err = compute_score([], 1.0, cfg, {"memory": {"ram": {"pct": 97.0}, "flash": {"pct": 99.0}}}, None)
    assert warn.memory == 85.0
    assert err.memory == pytest.approx(36.0)


def test_compliance_feeds_weighted_overall() -> None:
    s = compute_score([], 1.0, ProjectConfig(), {}, 0.0)
    assert s.compliance == 0.0 and s.overall == 85.0  # 15 % weight


def test_missing_compliance_is_not_counted_as_perfect() -> None:
    # quality 100*e^-1 = 36.8 with 30 penalty points per KLOC; nothing else
    fs = [mk(f"Q{i}", severity=Severity.HIGH, category=Category.QUALITY) for i in range(6)]
    with_comp = compute_score(fs, 1.0, ProjectConfig(), {}, 100.0)
    without = compute_score(fs, 1.0, ProjectConfig(), {}, None)
    assert without.compliance is None
    assert without.overall < with_comp.overall  # no free 15 points for an unevaluated compliance part
    expected = (0.30 * 100 + 0.25 * without.quality + 0.15 * 100 + 0.15 * 100) / 0.85
    assert without.overall == pytest.approx(round(expected, 1))
    assert any("dağıtıldı" in e for e in without.explanation)


# --------------------------------------------------------------------------- quality gate
def _run(findings, *, baseline: bool, score: float = 80.0, metrics: dict | None = None) -> RunResult:
    for i, f in enumerate(findings):
        f.fingerprint = f.fingerprint or f"fp{i}"
    return RunResult(run_id="r", project_id="p", project_name="p", project_root="/", findings=findings,
                     baseline_run_id="base" if baseline else None, score=ScoreBreakdown(overall=score),
                     metrics=metrics or {}, status="completed")


def test_gate_without_baseline_counts_all_findings() -> None:
    run = _run([mk("A", severity=Severity.HIGH)], baseline=False)
    g = evaluate_gate(run, QualityGateConfig())
    assert g.mode == "total" and not g.passed
    assert g.blocking_findings == ["fp0"]
    assert "1 toplam yüksek önemli bulgu" in g.summary()


def test_gate_with_baseline_only_counts_new_findings() -> None:
    old = mk("A", severity=Severity.CRITICAL, baseline_state="existing")
    new_low = mk("B", severity=Severity.LOW, baseline_state="new")
    g = evaluate_gate(_run([old, new_low], baseline=True), QualityGateConfig())
    assert g.mode == "new" and g.passed
    assert g.summary() == "Kalite kapısı GEÇTİ."

    new_high = mk("C", severity=Severity.HIGH, baseline_state="new")
    g = evaluate_gate(_run([old, new_low, new_high], baseline=True), QualityGateConfig())
    assert not g.passed and g.blocking_findings == ["fp2"]


def test_gate_dismissed_findings_do_not_block() -> None:
    f = mk("A", severity=Severity.CRITICAL, triage=TriageState.ACCEPTED_RISK, baseline_state="new")
    assert evaluate_gate(_run([f], baseline=True), QualityGateConfig()).passed


def test_gate_secrets_use_same_pool() -> None:
    existing = mk("gitleaks:key", kind="secret", severity=Severity.MEDIUM, baseline_state="existing")
    cfg = QualityGateConfig(max_new={})
    assert evaluate_gate(_run([existing], baseline=True), cfg).passed
    new = mk("gitleaks:key2", kind="hardcoded-credential", severity=Severity.MEDIUM, baseline_state="new")
    g = evaluate_gate(_run([existing, new], baseline=True), cfg)
    assert not g.passed and [c.name for c in g.conditions if not c.passed] == ["secrets"]
    assert evaluate_gate(_run([existing, new], baseline=True), QualityGateConfig(max_new={}, block_on_secrets=False)).passed


def test_gate_total_limits_apply_in_new_mode() -> None:
    fs = [mk(f"M{i}", severity=Severity.MEDIUM, baseline_state="existing") for i in range(3)]
    cfg = QualityGateConfig(max_total={"medium": 2})
    g = evaluate_gate(_run(fs, baseline=True), cfg)
    assert not g.passed and any(c.name == "total_medium" and c.actual == 3 for c in g.conditions)


def test_gate_score_memory_and_cycles() -> None:
    cyc = mk("cycle", kind="circular-dependency", severity=Severity.MEDIUM, category=Category.ARCHITECTURE)
    run = _run([cyc], baseline=False, score=55.0, metrics={"memory": {"ram": {"pct": 91.0}, "flash": {"pct": 40.0}}})
    cfg = QualityGateConfig(max_new={}, min_score=60, max_ram_pct=90, max_flash_pct=90, block_on_cycles=True)
    g = evaluate_gate(run, cfg)
    failed = sorted(c.name for c in g.conditions if not c.passed)
    assert failed == ["cycles", "max_ram_pct", "min_score"]


def test_gate_disabled() -> None:
    g = evaluate_gate(_run([mk("A", severity=Severity.CRITICAL)], baseline=False), QualityGateConfig(enabled=False))
    assert g.passed and g.conditions == [] and "devre dışı" in g.summary()


def test_summary_breaks_dead_code_down_by_kind() -> None:
    from esqa.pipeline import build_summary

    run = RunResult(run_id="r", project_id="p", project_name="p", project_root="/p", findings=[
        mk("U1", kind="unused-function"), mk("U2", kind="unused-function", line=2),
        mk("P1", kind="unused-parameter", line=3), mk("C1", kind="complexity", line=4),
        mk("U3", kind="unused-variable", line=5, suppressed=True),
    ])
    s = build_summary(run)
    assert s.dead_code_by_kind == {"unused-function": 2, "unused-parameter": 1}
    assert s.dead_code == 3


def test_misra_by_rule_counts_only_active_first_party_findings() -> None:
    """The per-rule MISRA chart must add up to the MISRA KPI: cppcheck's raw per-rule counter also includes
    third-party code, duplicates and findings that post-processing drops, so it is replaced by the active count."""
    from esqa.pipeline import build_summary

    rule = {"MISRA C:2012": ["Rule 2.5"]}
    run = RunResult(run_id="r", project_id="p", project_name="p", project_root="/p", findings=[
        mk("misra-c2012-2.5", tool="cppcheck-misra", kind="misra", standards=rule),
        mk("misra-c2012-2.5", tool="cppcheck-misra", kind="misra", standards=rule, line=2),
        mk("misra-c2012-2.5", tool="cppcheck-misra", kind="misra", standards=rule, line=3, third_party=True),
        mk("misra-c2012-2.5", tool="cppcheck-misra", kind="misra", standards=rule, line=4, suppressed=True),
        mk("misra-c2012-dir-4.1", tool="cppcheck-misra", kind="misra", standards={"MISRA C:2012": ["Dir 4.1"]}, line=5),
        # a non-MISRA finding that merely maps to a MISRA rule is not a MISRA-checker violation
        mk("gcc:-Warray-bounds", tool="gcc", standards={"MISRA C:2012": ["Rule 18.1"]}, line=6),
    ], metrics={"cppcheck": {"misra_by_rule": {"2.5": 315, "Dir 4.1": 3, "18.1": 1}}})
    s = build_summary(run)
    by_rule = run.metrics["cppcheck"]["misra_by_rule"]
    assert by_rule == {"2.5": 2, "Dir 4.1": 1}
    assert sum(by_rule.values()) == s.misra_violations
    assert run.metrics["cppcheck"]["misra_by_rule_raw"] == {"2.5": 315, "Dir 4.1": 3, "18.1": 1}


def test_gcc_by_option_counts_only_active_findings() -> None:
    """The compiler-warning chart must add up to the compiler-warning KPI."""
    from esqa.pipeline import build_summary

    run = RunResult(run_id="r", project_id="p", project_name="p", project_root="/p", findings=[
        mk("gcc:-Wmissing-prototypes", tool="gcc"),
        mk("gcc:-Wmissing-prototypes", tool="gcc", line=2),
        mk("gcc:-Wanalyzer-out-of-bounds", tool="gcc-analyzer", line=3),
        mk("gcc:-Wconversion", tool="gcc", line=4, suppressed=True),
        mk("gcc:-Wvla", tool="gcc", line=5, third_party=True),
        mk("arrayIndexOutOfBounds", tool="cppcheck", line=6),
    ], metrics={"gcc": {"warnings_by_option": {"-Wmissing-prototypes": 9, "-Wconversion": 4, "-Wvla": 1}}})
    s = build_summary(run)
    by_option = run.metrics["gcc"]["warnings_by_option"]
    assert by_option == {"-Wmissing-prototypes": 2, "-Wanalyzer-out-of-bounds": 1}
    assert sum(by_option.values()) == s.compiler_warnings
    assert run.metrics["gcc"]["warnings_by_option_raw"]["-Wconversion"] == 4


def test_tidy_by_check_counts_only_active_findings() -> None:
    from esqa.pipeline import build_summary

    run = RunResult(run_id="r", project_id="p", project_name="p", project_root="/p", findings=[
        mk("clang-tidy:bugprone-branch-clone", tool="clang-tidy"),
        mk("clang-tidy:bugprone-branch-clone", tool="clang-tidy", line=2, third_party=True),
        mk("clang-tidy:cert-msc30-c", tool="clang-tidy", line=3),
    ], metrics={"clang_tidy": {"by_check": {"bugprone-branch-clone": 7, "cert-msc30-c": 1}}})
    build_summary(run)
    assert run.metrics["clang_tidy"]["by_check"] == {"bugprone-branch-clone": 1, "cert-msc30-c": 1}
    assert run.metrics["clang_tidy"]["by_check_raw"]["bugprone-branch-clone"] == 7


def test_score_detail_recomputes_the_overall_score() -> None:
    """The structured detail shown in the UI must add up to the reported score."""
    fs = [mk("S1", category=Category.SECURITY, severity=Severity.CRITICAL),
          mk("S2", category=Category.SECURITY, severity=Severity.HIGH, confidence=Confidence.MEDIUM),
          mk("Q1", category=Category.QUALITY, severity=Severity.MEDIUM),
          mk("Q2", category=Category.QUALITY, severity=Severity.INFO)]
    s = compute_score(fs, 0.412, ProjectConfig(), {"memory": {"ram": {"pct": 85.0}}}, 77.3)
    d = s.detail
    assert d is not None and d.kloc == 1.0 and d.loc == 412
    parts = {p.key: p for p in d.parts}
    assert [p.key for p in d.parts] == ["security", "quality", "memory", "architecture", "compliance"]
    assert parts["security"].penalty == 12.0  # 10 x 0.8 (mk default: medium confidence) + 5 x 0.8 and parts["security"].findings == {"critical": 1, "high": 1}
    assert parts["quality"].findings == {"medium": 1}  # info findings carry no penalty
    assert parts["security"].scale == 12.0 and parts["memory"].factors  # RAM warning multiplier listed
    assert abs(sum(p.weight or 0 for p in d.parts) - 1.0) < 1e-3
    assert abs(sum(p.contribution or 0 for p in d.parts) - d.weighted) < 0.1
    assert d.cap == 59.0 and d.critical_security == 1 and s.overall == 59.0


def test_score_detail_marks_compliance_left_out() -> None:
    s = compute_score([], 2.0, ProjectConfig(), {}, None)
    comp = next(p for p in s.detail.parts if p.key == "compliance")
    assert comp.score is None and comp.weight is None and s.detail.cap is None
    assert abs(sum(p.weight or 0 for p in s.detail.parts) - 1.0) < 1e-3
