"""MISRA rules page: Turkish rule reference, per-rule finding filter and rule-level project decisions."""

from __future__ import annotations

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
