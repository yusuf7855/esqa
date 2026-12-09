"""Report exporters: SARIF, GitLab Code Quality, JUnit, CycloneDX, CSV, Markdown, HTML/PDF.

SARIF and CycloneDX output is validated against the official JSON schemas (vendored in tests/data)."""

from __future__ import annotations

import csv
import io
import json
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from esqa.config import ProjectConfig
from esqa.gate import evaluate_gate
from esqa.models import RunResult
from esqa.reporting import exporters as ex
from esqa.reporting.html import render_html
from esqa.service import AnalysisRequest, analyze

from conftest import FAST_ANALYZERS, FAST_CONFIG, MAIN_C, UTIL_C, UTIL_H, write_tree

DATA = Path(__file__).parent / "data"
jsonschema = pytest.importorskip("jsonschema")


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory) -> RunResult:
    root = write_tree(tmp_path_factory.mktemp("fw"), {
        "esqa.yml": FAST_CONFIG + "suppressions:\n  - rule: esqa:api.strcpy\n    reason: reviewed\n"
                    "  - rule: esqa:api.gets\n    reason: old waiver\n    expires: 2020-01-31\n",
        "src/main.c": MAIN_C, "src/util.c": UTIL_C, "src/util.h": UTIL_H,
        "Middlewares/Third_Party/FreeRTOS/Source/include/task.h": '#define tskKERNEL_VERSION_NUMBER "V10.2.1"\n',
        "Middlewares/Third_Party/FreeRTOS/Source/portable/GCC/ARM_CM4_MPU/port.c": "int p;\n",
    })
    result, _ = analyze(AnalysisRequest(root=root, baseline="none", only=FAST_ANALYZERS + ["dependency_vulns"],
                                        run_build=False))
    assert result.status == "completed", result.error
    return result


@pytest.fixture(scope="module")
def gate(run: RunResult):
    return evaluate_gate(run, ProjectConfig().quality_gate)


def test_run_has_expected_content(run: RunResult) -> None:
    rules = {f.rule_id for f in run.findings}
    assert {"esqa:api.gets", "esqa:api.strcpy"} <= rules
    assert any(f.kind == "vulnerable-dependency" for f in run.findings)
    assert next(f for f in run.findings if f.rule_id == "esqa:api.strcpy").suppressed


def test_sarif_is_schema_valid(run: RunResult) -> None:
    doc = ex.to_sarif(run)
    schema = json.loads((DATA / "sarif-schema-2.1.0.json").read_text())
    jsonschema.validate(doc, schema)
    results = [r for rr in doc["runs"] for r in rr["results"]]
    assert len(results) == sum(1 for f in run.findings if not f.third_party)
    for rr in doc["runs"]:
        rule_ids = {r["id"] for r in rr["tool"]["driver"]["rules"]}
        assert all(r["ruleId"] in rule_ids for r in rr["results"])
    strcpy = next(r for r in results if r["ruleId"] == "esqa:api.strcpy")
    assert strcpy["suppressions"][0]["status"] == "accepted"
    gets = next(r for r in results if r["ruleId"] == "esqa:api.gets")
    assert gets["level"] == "error" and gets["partialFingerprints"]["esqa/v1"]
    assert gets["locations"][0]["physicalLocation"]["region"]["startLine"] > 0
    # GitHub code scanning reads security-severity as a numeric string
    sec_rules = [r for rr in doc["runs"] for r in rr["tool"]["driver"]["rules"] if "security-severity" in r["properties"]]
    assert sec_rules and all(float(r["properties"]["security-severity"]) >= 0 for r in sec_rules)
    assert not ex.to_sarif(run, include_suppressed=False)["runs"][0]["results"] or all(
        "suppressions" not in r for rr in ex.to_sarif(run, include_suppressed=False)["runs"] for r in rr["results"])


def test_cyclonedx_is_schema_valid(run: RunResult) -> None:
    from referencing import Registry, Resource

    schemas = {p.name: json.loads(p.read_text()) for p in DATA.glob("cdx-*.json")}
    registry = Registry().with_resources(
        (s["$id"], Resource.from_contents(s)) for s in schemas.values())
    doc = ex.to_cyclonedx(run)
    validator = jsonschema.Draft7Validator(schemas["cdx-bom-1.5.schema.json"], registry=registry)
    errors = sorted(validator.iter_errors(doc), key=lambda e: list(e.path))
    assert not errors, "\n".join(f"{list(e.path)}: {e.message}" for e in errors[:10])
    refs = {c["bom-ref"] for c in doc["components"]}
    assert doc["vulnerabilities"]
    for v in doc["vulnerabilities"]:
        assert all(a["ref"] in refs for a in v["affects"]), v["affects"]
    states = {v["id"]: v["analysis"]["state"] for v in doc["vulnerabilities"]}
    assert states["CVE-2021-43997"] == "exploitable"  # MPU port -> applicable


def test_gitlab_code_quality(run: RunResult) -> None:
    items = ex.to_gitlab_codequality(run)
    assert len(items) == len(run.active_findings())
    fps = [i["fingerprint"] for i in items]
    assert len(fps) == len(set(fps)) and all(fps)
    for i in items:
        assert i["severity"] in ("info", "minor", "major", "critical", "blocker")
        assert i["location"]["path"] and i["location"]["lines"]["begin"] >= 1
        assert i["description"] and i["check_name"] and i["categories"]


def test_junit(run: RunResult, gate) -> None:
    xml = ex.to_junit(run, gate)
    root = ET.fromstring(xml)
    suites = {s.get("name"): s for s in root.findall("testsuite")}
    assert set(suites) == {"quality-gate", "findings"}
    failures = [c for c in suites["quality-gate"].findall("testcase") if c.find("failure") is not None]
    assert len(failures) == sum(1 for c in gate.conditions if not c.passed) > 0
    assert int(suites["findings"].get("tests")) == len(run.active_findings())


def test_csv_and_markdown(run: RunResult, gate) -> None:
    rows = list(csv.DictReader(io.StringIO(ex.to_csv(run))))
    assert len(rows) == len(run.findings)
    assert {r["state"] for r in rows} >= {"suppressed", "open"}
    md = ex.to_markdown(run, gate, link="https://esqa.example/runs/1")
    assert "Kalite kapısı BAŞARISIZ" in md and "[Ayrıntılı rapor](https://esqa.example/runs/1)" in md
    assert "standart uygunluğunu tek başına kanıtlamaz" in md


def test_markdown_with_partial_memory_summary(run: RunResult) -> None:
    r = run.model_copy(deep=True)
    r.summary.ram_used, r.summary.ram_total = 1000, 4000
    r.summary.flash_used = r.summary.flash_total = None
    assert "RAM: 1,000 / 4,000 B (%25.0)" in ex.to_markdown(r)


def test_expired_suppression_is_reported(run: RunResult, gate) -> None:
    gets = next(f for f in run.findings if f.rule_id == "esqa:api.gets")
    assert not gets.suppressed  # expired waiver no longer applies
    assert any("UYARI" in line and "2020-01-31" in line for line in run.log)
    assert "2020-01-31" in ex.to_markdown(run, gate)
    assert "Süresi dolmuş" in render_html(run, gate)


def test_json_roundtrip(run: RunResult) -> None:
    again = RunResult.model_validate_json(ex.to_json(run))
    assert again.run_id == run.run_id and len(again.findings) == len(run.findings)


def test_html_report(run: RunResult, gate) -> None:
    html = render_html(run, gate)
    assert html.startswith("<!DOCTYPE html>") or html.lstrip().lower().startswith("<!doctype html>")
    assert "esqa:api.gets" in html or "gets" in html
    assert "<script" not in html.lower()  # self-contained, static report


def test_pdf_report(run: RunResult, gate) -> None:
    pytest.importorskip("weasyprint")
    from esqa.reporting.html import render_pdf

    pdf = render_pdf(run, gate)
    assert pdf[:5] == b"%PDF-" and len(pdf) > 5000


@pytest.mark.parametrize("url", ["file:///etc/passwd", "http://127.0.0.1:9/x.png", "https://example.invalid/a.css"])
def test_pdf_renderer_fetches_no_external_resources(url: str) -> None:
    pytest.importorskip("weasyprint")
    from esqa.reporting.html import _offline_url_fetcher

    with pytest.raises(ValueError):
        _offline_url_fetcher()(url)


def test_pdf_renderer_keeps_data_uris() -> None:
    pytest.importorskip("weasyprint")
    from esqa.reporting.html import _offline_url_fetcher

    resource = _offline_url_fetcher()("data:text/plain;base64,aGk=")
    try:
        body = resource["string"] if isinstance(resource, dict) else resource.read()
    finally:
        if hasattr(resource, "close"):
            resource.close()
    assert body == b"hi"
