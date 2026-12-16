"""MISRA rules page: Turkish rule reference, per-rule finding filter and rule-level project decisions."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient
from pydantic import ValidationError

from esqa.api.app import create_app
from esqa.config import ProjectConfig
from esqa.models import RunResult, Severity, ToolStatus, TriageState
from esqa.standards.compliance import evaluate_compliance
from esqa.standards.misra import MISRA_RULES, MISRA_TR, misra_checked_by, misra_rule_reference
from esqa.storage.db import Store

from conftest import mk


def test_every_guideline_has_a_turkish_explanation() -> None:
    assert set(MISRA_TR) == set(MISRA_RULES)          # no missing and no unknown rule ids
    ref = misra_rule_reference()
    assert len(ref) == len(MISRA_RULES) == 175
    for r in ref:
        assert r["ozet"] and r["neden"], r["rule"]
        assert r["category"] == MISRA_RULES[r["rule"]]["category"]
        assert r["directive"] == r["rule"].startswith("Dir ")
        assert r["checked_by"] == misra_checked_by(r["rule"])
    # examples are kept as multi-line code
    r113 = next(r for r in ref if r["rule"] == "11.3")
    assert "uint32_t" in r113["kotu"] and "\n" in r113["kotu"] and "memcpy" in r113["iyi"]
    assert misra_checked_by("Dir 4.12") == "esqa" and misra_checked_by("Dir 1.1") is None


def test_rule_notes_are_validated_and_shown_in_the_matrix() -> None:
    cfg = ProjectConfig.model_validate({"standards": ["MISRA-C:2012"], "misra": {"notes": {
        "Rule 11.4": "Register access through CMSIS macros; deviation permit DP-01",
        "dir 4.6": {"note": "uint*_t types are used everywhere", "approved_by": "QA", "date": "2026-12-01"},
    }}})
    assert set(cfg.misra.notes) == {"11.4", "Dir 4.6"}
    assert cfg.misra.notes["Dir 4.6"].approved_by == "QA"
    # a YAML date value is stored as ISO text
    assert ProjectConfig.model_validate(yaml.safe_load(
        "misra: {notes: {'15.5': {note: x, date: 2026-12-01}}}")).misra.notes["15.5"].date == "2026-12-01"
    for bad in ({"99.9": "x"},                       # unknown guideline
                {"15.5": {"approved_by": "QA"}}):    # note text is required
        with pytest.raises(ValidationError):
            ProjectConfig.model_validate({"misra": {"notes": bad}})
    with pytest.raises(ValidationError, match="belirsiz"):    # unquoted 20.10 reads as 20.1
        ProjectConfig.model_validate(yaml.safe_load("misra: {notes: {20.10: x}}"))

    tools = [ToolStatus(name=n, available=True, ran=True) for n in ("cppcheck", "misra")]
    rows = {r["rule"]: r for r in evaluate_compliance(cfg, [], {}, tools)["misra"]["rules"]}
    assert rows["11.4"]["note"]["note"].startswith("Register access")
    assert rows["Dir 4.6"]["note"] == {"note": "uint*_t types are used everywhere", "approved_by": "QA", "date": "2026-12-01"}
    assert rows["8.4"]["note"] is None


def test_findings_can_be_filtered_by_misra_rule(tmp_path: Path) -> None:
    store = Store(f"sqlite:///{tmp_path / 'esqa.db'}")
    store.upsert_project("p", "P", str(tmp_path))
    a = mk("misra-c2012-8.4", kind="misra", line=1, standards={"MISRA C:2012": ["Rule 8.4"]})
    b = mk("misra-c2012-8.4", kind="misra", line=2, standards={"MISRA C:2012": ["Rule 8.4"]}, suppressed=True,
           suppression_reason="Belgelenmiş sapma (deviation): DP-02")
    c = mk("misra-c2012-8.14", kind="misra", line=3, standards={"MISRA C:2012": ["Rule 8.14"]})  # 8.14 != 8.4
    d = mk("misra-c2012-dir-4.6", kind="misra", line=4, standards={"MISRA C:2012": ["Dir 4.6"]},
           triage=TriageState.ACCEPTED_RISK, triage_comment="vendor typedefs")
    e = mk("cppcheck:nullPointer", kind="null-dereference", line=5, severity=Severity.HIGH,
           standards={"MISRA C:2012": ["Rule 1.3"], "CERT C": ["EXP34-C"]})
    for i, f in enumerate((a, b, c, d, e)):
        f.fingerprint = f"fp{i}"
    store.save_run(RunResult(run_id="r", project_id="p", project_name="P", project_root=str(tmp_path),
                             status="completed", findings=[a, b, c, d, e]), trigger="cli")

    def lines(**kw) -> list[int]:
        return sorted(f["location"]["line"] for f in store.query_findings("r", **kw)[1])

    assert lines(misra="8.4", state="all") == [1, 2]
    assert lines(misra="Rule 8.4", state="active") == [1]          # 'Rule 8.4' and '8.4' are the same rule
    assert lines(misra="8.4", state="suppressed") == [2]
    assert lines(misra="dir 4.6", state="all") == [4]
    assert lines(misra="1.3", state="all") == [5]                  # findings of other tools mapped to the rule
    assert lines(misra="15.5", state="all") == []
    store.engine.dispose()


def test_misra_rules_endpoint(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("ESQA_DB_URL", f"sqlite:///{tmp_path / 'esqa.db'}")
    with TestClient(create_app()) as c:
        r = c.get("/api/misra/rules")
        assert r.status_code == 200
        body = r.json()
        assert len(body) == 175 and {x["rule"] for x in body} == set(MISRA_RULES)
        assert next(x for x in body if x["rule"] == "15.6")["ozet"].startswith("Döngü")
        c.app.state.esqa.store.engine.dispose()


# --------------------------------------------------------------------------- all standards ("Standart Kuralları")
def test_rule_reference_covers_every_catalog_standard() -> None:
    from esqa.standards.compliance import load_catalog
    from esqa.standards.reference import cert_checked_rules, cwe_checked, rule_reference

    catalog = load_catalog()
    ref = rule_reference()
    assert [s["id"] for s in ref["standards"]] == [s["id"] for s in catalog["standards"]]
    by = {s["id"]: s for s in ref["standards"]}
    for s in ref["standards"]:
        assert s["items"], f"{s['id']}: no items"
        ids = [it["id"] for it in s["items"]]
        assert len(ids) == len(set(ids)), f"{s['id']}: duplicate ids"
        groups = {g["id"] for g in s["groups"]}
        for it in s["items"]:
            assert it.get("grup") in groups, f"{s['id']} {it['id']}: unknown group {it.get('grup')}"
            assert it.get("baslik"), f"{s['id']} {it['id']}: no title"
            assert it.get("neden") or it.get("ozet"), f"{s['id']} {it['id']}: no explanation"

    assert by["MISRA-C:2012"]["kind"] == "misra" and len(by["MISRA-C:2012"]["items"]) == 175

    cert = by["CERT-C"]["items"]
    cert_ids = {it["id"] for it in cert}
    assert all(re.fullmatch(r"[A-Z]{3}\d{2}-C", i) for i in cert_ids)
    assert len([it for it in cert if it.get("tur") == "kural"]) >= 90
    # every CERT id esqa attaches to a finding has an explanation, and is flagged as checked
    assert not cert_checked_rules() - cert_ids, sorted(cert_checked_rules() - cert_ids)
    assert next(it for it in cert if it["id"] == "ARR30-C")["denetleyen"]

    cwe = by["CWE"]["items"]
    cwe_ids = {it["id"] for it in cwe}
    views = {"658", "937", "1000", "699"}       # CWE views/categories are not weaknesses
    missing = sorted(cwe_checked() - cwe_ids - views, key=int)
    assert not missing, f"CWE ids esqa reports without an explanation: {missing}"
    assert all(it.get("resmi_ad") for it in cwe)
    assert sum(1 for it in cwe if it.get("top25")) == 25

    for s in ref["standards"]:
        if s["kind"] != "process":
            continue
        cat = next(c for c in catalog["standards"] if c["id"] == s["id"])
        check_ids = {c["id"] for c in cat.get("checks", [])}
        linked = {c for it in s["items"] for c in it.get("esqa", [])}
        assert linked <= check_ids
        assert check_ids <= linked, f"{s['id']}: checks without a requirement item: {sorted(check_ids - linked)}"
        assert s["tanim"], f"{s['id']}: no beginner description"
        assert all(it.get("otomatik") in ("tam", "kismi", "yok") for it in s["items"])


def test_rules_endpoint_and_cert_filter(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("ESQA_DB_URL", f"sqlite:///{tmp_path / 'esqa.db'}")
    with TestClient(create_app()) as c:
        body = c.get("/api/rules").json()
        assert len(body["standards"]) == 10 and body["disclaimer"]
        c.app.state.esqa.store.engine.dispose()

    store = Store(f"sqlite:///{tmp_path / 's.db'}")
    store.upsert_project("p", "P", str(tmp_path))
    a = mk("cppcheck:arrayIndexOutOfBounds", line=1, standards={"CERT C": ["ARR30-C"]}, cwe=[787])
    b = mk("esqa:api.strcpy", line=2, standards={"CERT C": ["STR31-C", "ARR30-C"]})
    cc = mk("esqa:api.rand", line=3, standards={"CERT C": ["MSC30-C"]})
    for i, f in enumerate((a, b, cc)):
        f.fingerprint = f"c{i}"
    store.save_run(RunResult(run_id="r", project_id="p", project_name="P", project_root=str(tmp_path),
                             status="completed", findings=[a, b, cc]), trigger="cli")
    assert sorted(f["location"]["line"] for f in store.query_findings("r", cert="arr30-c", state="all")[1]) == [1, 2]
    assert [f["location"]["line"] for f in store.query_findings("r", cert="MSC30-C")[1]] == [3]
    store.engine.dispose()
