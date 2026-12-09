"""Standards compliance evaluation (selectors, check types, MISRA matrix, manual reviews)."""

from __future__ import annotations

from esqa.config import ProjectConfig
from esqa.models import Category, Severity, ToolStatus
from esqa.standards.compliance import evaluate_compliance, load_catalog, match_selector, standard_ids

from conftest import mk

ALL_STANDARDS = ["MISRA-C:2012", "CERT-C", "CWE", "ISO-IEC-12207", "ISO-IEC-25010", "EN-50716", "EN-50126",
                 "IEC-61508", "AQAP-2210", "IEC-62443"]


def _tools(*names: str) -> list[ToolStatus]:
    return [ToolStatus(name=n, available=True, ran=True) for n in names]


def _std(res: dict, sid: str) -> dict:
    return next(s for s in res["standards"] if s["id"] == sid)


def _check(res: dict, sid: str, cid: str) -> dict:
    return next(c for c in _std(res, sid)["checks"] if c["id"] == cid)


def test_catalog_covers_requested_standards() -> None:
    assert set(ALL_STANDARDS) <= set(standard_ids())
    cat = load_catalog()
    assert cat.get("disclaimer"), "the catalog must state that automated results do not prove compliance"
    for s in cat["standards"]:
        ids = [c["id"] for c in s["checks"]]
        assert len(ids) == len(set(ids)), f"duplicate check id in {s['id']}"
        for c in s["checks"]:
            assert c["type"] in ("findings", "metric", "analyzer", "manual"), c


def test_selector_semantics() -> None:
    f = mk("arrayIndexOutOfBounds", kind="out-of-bounds", cwe=[788], severity=Severity.HIGH, category=Category.SECURITY)
    assert match_selector(f, {"kinds": ["out-of-bounds"]})
    assert match_selector(f, {"kinds": ["nope"], "cwe": [788]})  # kinds / cwe are alternatives
    assert not match_selector(f, {"kinds": ["out-of-bounds"], "categories": ["quality"]})  # categories restrict
    assert not match_selector(f, {"kinds": ["out-of-bounds"], "min_severity": "critical"})
    assert not match_selector(f, {"kinds": ["out-of-bounds"], "exclude_kinds": ["out-of-bounds"]})
    assert match_selector(f, {"rules": ["arrayIndex*"]})
    f.extra["merged"] = [{"rule_id": "clang-analyzer-security.ArrayBound"}]
    assert match_selector(f, {"rules": ["clang-analyzer-security.*"]})
    assert match_selector(f, {})


def test_misra_category_selector() -> None:
    mandatory = mk("misra-c2012-17.3", kind="misra", standards={"MISRA C:2012": ["Rule 17.3"]})
    advisory = mk("misra-c2012-15.5", kind="misra", standards={"MISRA C:2012": ["Rule 15.5"]})
    assert match_selector(mandatory, {"misra_categories": ["Mandatory"]})
    assert not match_selector(advisory, {"misra_categories": ["Mandatory"]})
    assert match_selector(advisory, {"misra_categories": ["Advisory"]})
    # a non-MISRA finding never matches a MISRA category selector
    assert not match_selector(mk("x", kind="dead-code"), {"misra_categories": ["Advisory"]})


def test_not_evaluated_when_required_tools_did_not_run() -> None:
    res = evaluate_compliance(ProjectConfig(standards=ALL_STANDARDS), [], {}, [])
    c = _check(res, "CERT-C", "cert.arr30")
    assert c["status"] == "not_evaluated" and "Değerlendirilemedi" in c["evidence"]
    assert _check(res, "MISRA-C:2012", "misra.mandatory")["status"] == "not_evaluated"
    # missing tools must never turn into "compliant"
    assert all(s["status"] != "compliant" for s in res["standards"])
    assert res["disclaimer"]


def test_findings_checks_pass_and_fail() -> None:
    tools = _tools("cppcheck", "clang_tidy", "gcc", "insecure_api", "architecture", "complexity")
    clean = evaluate_compliance(ProjectConfig(standards=["CERT-C"]), [], {}, tools)
    assert _check(clean, "CERT-C", "cert.arr30")["status"] == "pass"

    bug = mk("arrayIndexOutOfBounds", kind="out-of-bounds", severity=Severity.HIGH, category=Category.SECURITY)
    bug.fingerprint = "fp-bug"
    res = evaluate_compliance(ProjectConfig(standards=["CERT-C"]), [bug], {}, tools)
    c = _check(res, "CERT-C", "cert.arr30")
    assert c["status"] == "fail" and c["violations"] == 1 and c["findings"] == ["fp-bug"]
    assert _std(res, "CERT-C")["status"] == "non_compliant"


def test_suppressed_findings_are_reported_as_evidence_not_violations() -> None:
    tools = _tools("cppcheck", "clang_tidy", "gcc")
    f = mk("arrayIndexOutOfBounds", kind="out-of-bounds", suppressed=True, suppression_reason="checked")
    res = evaluate_compliance(ProjectConfig(standards=["CERT-C"]), [f], {}, tools)
    c = _check(res, "CERT-C", "cert.arr30")
    assert c["status"] == "pass" and "bastırılmış" in c["evidence"]


def test_manual_review_overrides_manual_check() -> None:
    cfg = ProjectConfig(standards=["MISRA-C:2012"])
    pending = evaluate_compliance(cfg, [], {}, _tools("cppcheck"))
    assert _check(pending, "MISRA-C:2012", "misra.gep")["status"] == "manual"
    assert pending["manual_pending"] >= 1
    reviews = {"MISRA-C:2012/misra.gep": {"status": "pass", "reviewer": "QA", "date": "2026-01-01", "comment": "GEP v3"},
               "MISRA-C:2012/misra.adopted": {"status": "not_applicable", "reviewer": "QA"}}
    res = evaluate_compliance(cfg, [], {}, _tools("cppcheck"), manual=reviews)
    assert _check(res, "MISRA-C:2012", "misra.gep")["status"] == "pass"
    assert "QA" in _check(res, "MISRA-C:2012", "misra.gep")["evidence"]
    assert _check(res, "MISRA-C:2012", "misra.adopted")["status"] == "not_applicable"


def test_metric_checks_without_measurements_are_not_evaluated() -> None:
    cat = load_catalog()
    metric_checks = [(s["id"], c) for s in cat["standards"] for c in s["checks"]
                     if c["type"] == "metric" and not c["metric"].startswith("quality_gate.")]
    assert metric_checks
    res = evaluate_compliance(ProjectConfig(standards=ALL_STANDARDS), [], {}, [])
    for sid, c in metric_checks:
        # a measured metric that was not measured is never claimed as passed
        assert _check(res, sid, c["id"])["status"] == "not_evaluated", c["id"]


def test_metric_checks_use_configured_thresholds() -> None:
    cfg = ProjectConfig(standards=["ISO-IEC-25010", "ISO-IEC-12207"])
    metrics = {"complexity": {"max_ccn": 25}, "memory": {"ram": {"pct": 50.0}, "flash": {"pct": 90.0}},
               "duplication": {"duplication_pct": 1.2}}
    res = evaluate_compliance(cfg, [], metrics, [], git={"is_repo": True})
    assert _check(res, "ISO-IEC-25010", "25010.analysability")["status"] == "fail"  # 25 > ccn_error 20
    assert _check(res, "ISO-IEC-25010", "25010.analysability")["target"] == 20
    assert _check(res, "ISO-IEC-25010", "25010.resource")["status"] == "pass"
    assert _check(res, "ISO-IEC-25010", "25010.resource-flash")["status"] == "fail"  # 90 > 85
    assert _check(res, "ISO-IEC-25010", "25010.modifiability")["status"] == "pass"
    assert _check(res, "ISO-IEC-12207", "12207.cm")["status"] == "pass"
    cfg.thresholds.ccn_error = 30
    res = evaluate_compliance(cfg, [], metrics, [], git={"is_repo": False})
    assert _check(res, "ISO-IEC-25010", "25010.analysability")["status"] == "pass"
    assert _check(res, "ISO-IEC-12207", "12207.cm")["status"] == "fail"


def test_misra_matrix_counts() -> None:
    tools = _tools("cppcheck", "gcc")
    viol = mk("misra-c2012-17.3", kind="misra", standards={"MISRA C:2012": ["Rule 17.3"]})
    dev = mk("misra-c2012-21.6", kind="misra", standards={"MISRA C:2012": ["Rule 21.6"]}, suppressed=True)
    dev.extra["deviation"] = True
    vendor = mk("misra-c2012-10.4", kind="misra", standards={"MISRA C:2012": ["Rule 10.4"]}, third_party=True)
    m = evaluate_compliance(ProjectConfig(standards=["MISRA-C:2012"]), [viol, dev, vendor], {}, tools)["misra"]
    rows = {r["rule"]: r for r in m["rules"]}
    assert rows["17.3"]["status"] == "violated" and rows["17.3"]["violations"] == 1
    assert rows["21.6"]["status"] == "deviated"
    assert rows["10.4"]["status"] == "compliant"  # vendor code is outside the compliance scope
    assert m["mandatory_violations"] == 1
    assert sum(m["counts"].values()) == m["total_rules"]
    assert 0 < m["compliance_pct"] < 100


# --------------------------------------------------------------------------- MISRA Compliance:2020 GRP
def _grp(plan: dict) -> ProjectConfig:
    return ProjectConfig.model_validate({"standards": ["MISRA-C:2012"], "misra": {"recategorization": plan}})


def test_grp_validation_follows_misra_compliance_2020() -> None:
    import pytest
    import yaml
    from pydantic import ValidationError

    cfg = _grp({"Rule 15.5": "disapplied", "10.4": "MANDATORY", "dir 4.6": "required"})
    assert cfg.misra.recategorization == {"15.5": "Disapplied", "10.4": "Mandatory", "Dir 4.6": "Required"}
    for bad in ({"17.3": "Required"},      # Mandatory can never be relaxed
                {"10.4": "Advisory"},      # Required may only become Mandatory
                {"10.4": "Disapplied"},    # only Advisory guidelines may be disapplied
                {"99.9": "Required"},      # unknown guideline
                {"15.5": "optional"}):     # unknown category
        with pytest.raises(ValidationError):
            _grp(bad)
    # unquoted YAML keys: 15.5 is unambiguous, 20.1 could be 20.10 -> refused
    assert yaml.safe_load("a: {15.5: x}")["a"] == {15.5: "x"}
    assert _grp(yaml.safe_load("{15.5: disapplied}")).misra.recategorization == {"15.5": "Disapplied"}
    with pytest.raises(ValidationError, match="belirsiz"):
        _grp(yaml.safe_load("{20.10: disapplied}"))


def test_grp_disapplies_and_recategorizes_findings() -> None:
    from esqa.core.postprocess import apply_misra_recategorization

    cfg = _grp({"15.5": "Disapplied", "10.4": "Mandatory"})
    adv = mk("misra-c2012-15.5", kind="misra", severity=Severity.LOW, standards={"MISRA C:2012": ["Rule 15.5"]})
    req = mk("misra-c2012-10.4", kind="misra", severity=Severity.MEDIUM, standards={"MISRA C:2012": ["Rule 10.4"]})
    other = mk("misra-c2012-12.1", kind="misra", severity=Severity.LOW, standards={"MISRA C:2012": ["Rule 12.1"]})
    mapped = mk("cppcheck:nullPointer", kind="null-dereference", severity=Severity.HIGH,
                standards={"MISRA C:2012": ["Rule 15.5"]})       # a defect that merely maps to the rule
    stats = apply_misra_recategorization(cfg, [adv, req, other, mapped])
    assert stats == {"disapplied": 1, "recategorized": 1}
    assert adv.suppressed and "GRP" in adv.suppression_reason and not adv.is_active
    assert req.severity == Severity.HIGH and req.extra["misra_recategorized"] == "Required -> Mandatory"
    assert other.is_active and other.severity == Severity.LOW
    assert mapped.is_active and not mapped.suppressed

    m = evaluate_compliance(cfg, [adv, req, other], {}, _tools("cppcheck", "misra"))["misra"]
    rows = {r["rule"]: r for r in m["rules"]}
    assert rows["15.5"]["status"] == "disapplied" and rows["15.5"]["deviations"] == 0
    assert rows["15.5"]["original_category"] == "Advisory" and rows["15.5"]["category"] == "Disapplied"
    assert rows["10.4"]["category"] == "Mandatory" and rows["10.4"]["status"] == "violated"
    assert m["mandatory_violations"] == 1 and m["counts"]["disapplied"] == 1
    assert {"rule": "15.5", "from": "Advisory", "to": "Disapplied"} in m["recategorization"]
    assert sum(m["counts"].values()) == m["total_rules"]
    # a disapplied guideline is outside the compliance claim: neither in the numerator nor the denominator
    decided = m["counts"]["compliant"] + m["counts"]["violated"] + m["counts"]["deviated"]
    assert m["compliance_pct"] == round(100.0 * (m["counts"]["compliant"] + m["counts"]["deviated"]) / decided, 1)
    # the Mandatory selector of the catalog follows the effective category
    assert match_selector(req, {"misra_categories": ["Mandatory"]})
    assert not match_selector(req, {"misra_categories": ["Required"]})
