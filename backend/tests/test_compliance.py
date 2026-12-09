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
