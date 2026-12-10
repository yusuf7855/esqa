"""Machine readable exports of a run.

* JSON                full RunResult (lossless, re-importable as baseline)
* SARIF 2.1.0         GitHub code scanning / Azure DevOps / IDE viewers
* GitLab Code Quality merge request widget
* JUnit XML           CI test report (quality gate + findings as failures)
* CycloneDX 1.5       SBOM with the vulnerability section
* CSV                 spreadsheet friendly finding list
* Markdown            merge request / pull request comment
"""

from __future__ import annotations

import csv
import io
import json
from typing import Any
from xml.sax.saxutils import escape, quoteattr

from .. import __version__
from ..gate import GateResult
from ..knowledge import cwe_name
from ..models import Finding, RunResult, Severity

_SARIF_LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning",
                Severity.LOW: "note", Severity.INFO: "note"}
_SECURITY_SEVERITY = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5",
                      Severity.LOW: "2.0", Severity.INFO: "0.0"}
_GITLAB_SEVERITY = {Severity.CRITICAL: "blocker", Severity.HIGH: "critical", Severity.MEDIUM: "major",
                    Severity.LOW: "minor", Severity.INFO: "info"}
SEV_TR = {"critical": "Kritik", "high": "Yüksek", "medium": "Orta", "low": "Düşük", "info": "Bilgi"}


def to_json(run: RunResult, indent: int | None = 2) -> str:
    return run.model_dump_json(indent=indent)


# --------------------------------------------------------------------------- SARIF
def to_sarif(run: RunResult, include_suppressed: bool = True) -> dict:
    by_tool: dict[str, list[Finding]] = {}
    for f in run.findings:
        if f.third_party:
            continue
        if f.suppressed and not include_suppressed:
            continue
        by_tool.setdefault(f.tool, []).append(f)
    versions = {t.name: t.version for t in run.tools}
    runs = []
    for tool, items in sorted(by_tool.items()):
        rules: dict[str, dict] = {}
        results = []
        for f in items:
            if f.rule_id not in rules:
                tags = [f.category.value, f.kind] + [f"CWE-{c}" for c in f.cwe]
                for std, refs in f.standards.items():
                    tags += [f"{std} {r}" for r in refs]
                rules[f.rule_id] = {
                    "id": f.rule_id, "name": f.rule_id.split(":")[-1],
                    "shortDescription": {"text": f.title[:200]},
                    "help": {"text": f.recommendation or f.title},
                    "defaultConfiguration": {"level": _SARIF_LEVEL[f.severity]},
                    "properties": {"tags": tags, "security-severity": _SECURITY_SEVERITY[f.severity]
                                   if f.category.value == "security" else None, "precision":
                                   {"high": "high", "medium": "medium", "low": "low"}[f.confidence.value]},
                }
                rules[f.rule_id]["properties"] = {k: v for k, v in rules[f.rule_id]["properties"].items() if v is not None}
            loc: dict[str, Any] = {"physicalLocation": {"artifactLocation": {"uri": f.location.file, "uriBaseId": "SRCROOT"}}}
            if f.location.line > 0:
                region: dict[str, Any] = {"startLine": f.location.line}
                if f.location.column > 0:
                    region["startColumn"] = f.location.column
                if f.location.end_line:
                    region["endLine"] = f.location.end_line
                loc["physicalLocation"]["region"] = region
            if f.function:
                loc["logicalLocations"] = [{"name": f.function, "kind": "function"}]
            res: dict[str, Any] = {
                "ruleId": f.rule_id, "level": _SARIF_LEVEL[f.severity],
                "message": {"text": f.message + (f"\nÖneri: {f.recommendation}" if f.recommendation else "")},
                "locations": [loc],
                "partialFingerprints": {"esqa/v1": f.fingerprint},
                "properties": {"severity": f.severity.value, "category": f.category.value, "kind": f.kind,
                               "cwe": f.cwe, "standards": f.standards, "confidence": f.confidence.value,
                               "alsoReportedBy": f.also_reported_by, "triage": f.triage.value},
            }
            if f.related:
                res["relatedLocations"] = [
                    {"id": i, "physicalLocation": {"artifactLocation": {"uri": r.file, "uriBaseId": "SRCROOT"},
                                                   **({"region": {"startLine": r.line}} if r.line else {})},
                     "message": {"text": r.note or ""}} for i, r in enumerate(f.related[:20])]
            if f.baseline_state in ("new", "existing"):  # "uncompared": no baseline result to compare with
                res["baselineState"] = "new" if f.baseline_state == "new" else "unchanged"
            if f.suppressed or f.triage.is_dismissed:
                res["suppressions"] = [{
                    "kind": "inSource" if f.suppression_reason and "Satır içi" in f.suppression_reason else "external",
                    "status": "accepted", "justification": f.suppression_reason or f.triage_comment or f.triage.value}]
            results.append(res)
        runs.append({
            "tool": {"driver": {"name": tool, "version": _tool_version(versions, tool),
                                "rules": list(rules.values())}},
            "automationDetails": {"id": f"esqa/{run.project_id}/{run.run_id}"},
            "originalUriBaseIds": {"SRCROOT": {"uri": "file://" + run.project_root.rstrip("/") + "/"}},
            "versionControlProvenance": [{"repositoryUri": run.git.remote, "revisionId": run.git.commit,
                                          **({"branch": run.git.branch} if run.git.branch else {})}]
            if run.git.commit and run.git.remote else [],
            "results": results,
        })
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": runs}


def _tool_version(versions: dict[str, str | None], tool: str) -> str:
    for k in (tool, tool.replace("-", "_"), tool.split("-")[0]):
        v = versions.get(k)
        if v:
            return str(v)[:60]
    return __version__


# --------------------------------------------------------------------------- GitLab
def to_gitlab_codequality(run: RunResult, only_active: bool = True) -> list[dict]:
    out = []
    for f in run.findings:
        if only_active and not f.is_active:
            continue
        out.append({
            "description": f"[{f.tool}] {f.title}",
            "check_name": f.rule_id,
            "fingerprint": f.fingerprint,
            "severity": _GITLAB_SEVERITY[f.severity],
            "categories": ["Security"] if f.category.value == "security" else
                          (["Complexity"] if f.kind in ("complexity",) else
                           (["Duplication"] if f.kind == "duplication" else ["Bug Risk"])),
            "location": {"path": f.location.file, "lines": {"begin": max(1, f.location.line)}},
        })
    return out


# --------------------------------------------------------------------------- JUnit
def to_junit(run: RunResult, gate: GateResult | None = None, max_findings: int = 2000) -> str:
    buf = io.StringIO()
    act = run.active_findings()
    gate_cases = gate.conditions if gate else []
    fails = sum(1 for c in gate_cases if not c.passed)
    buf.write('<?xml version="1.0" encoding="UTF-8"?>\n')
    buf.write(f'<testsuites name="esqa" tests="{len(gate_cases) + min(len(act), max_findings)}" '
              f'failures="{fails + min(len(act), max_findings)}" time="{run.duration_s}">\n')
    buf.write(f'  <testsuite name="quality-gate" tests="{len(gate_cases)}" failures="{fails}">\n')
    for c in gate_cases:
        buf.write(f'    <testcase classname="esqa.gate" name={quoteattr(c.name)}>')
        if not c.passed:
            buf.write(f'<failure message={quoteattr(c.message)}>{escape(c.message)}</failure>')
        buf.write("</testcase>\n")
    buf.write("  </testsuite>\n")
    buf.write(f'  <testsuite name="findings" tests="{min(len(act), max_findings)}" failures="{min(len(act), max_findings)}">\n')
    for f in act[:max_findings]:
        name = f"{f.location.file}:{f.location.line} {f.rule_id}"
        buf.write(f'    <testcase classname={quoteattr("esqa." + f.category.value)} name={quoteattr(name)} '
                  f'file={quoteattr(f.location.file)} line="{f.location.line}">')
        buf.write(f'<failure type={quoteattr(f.severity.value)} message={quoteattr(f.title[:300])}>'
                  f'{escape(f.message)}\n{escape(f.recommendation)}</failure></testcase>\n')
    buf.write("  </testsuite>\n</testsuites>\n")
    return buf.getvalue()


# --------------------------------------------------------------------------- CycloneDX
def to_cyclonedx(run: RunResult) -> dict:
    from ..analyzers.sbom import Component, to_cyclonedx as build

    comps = []
    for c in (run.metrics.get("sbom") or {}).get("components", []):
        try:
            comps.append(Component(**c))
        except TypeError:
            continue
    doc = build(run.project_name, comps, run.git.short_commit)
    vulns = []
    refs = {f"{c.key}": f"{c.key}@{c.version or 'unknown'}:{c.path}" for c in comps}
    for v in (run.metrics.get("dependency_vulns") or {}).get("vulnerabilities", []):
        key = next((c.key for c in comps if c.name == v["component"] and c.version == v["version"]), None)
        vulns.append({
            "id": v["id"], "source": {"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{v['id']}"}
            if v["id"].startswith("CVE-") else {"name": "esqa"},
            "ratings": [{"score": v.get("cvss"), "severity": v["severity"] if v["severity"] != "info" else "none",
                         "method": "CVSSv31"}] if v.get("cvss") else [],
            "description": v.get("summary", ""),
            "recommendation": "Upgrade to " + ", ".join(str(x) for x in v.get("fixed", [])) if v.get("fixed") else "",
            "affects": [{"ref": refs.get(key, key or v["component"])}],
            "analysis": {"state": "exploitable" if v.get("applicable") else "not_affected",
                         **({} if v.get("applicable") else {"justification": "code_not_reachable",
                                                             "detail": "vulnerable port / feature not compiled in"})},
        })
    if vulns:
        doc["vulnerabilities"] = vulns
    return doc


# --------------------------------------------------------------------------- CSV
def to_csv(run: RunResult, only_active: bool = False) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["fingerprint", "severity", "category", "kind", "tool", "rule_id", "file", "line", "function", "title",
                "message", "cwe", "standards", "recommendation", "state", "baseline", "also_reported_by"])
    for f in run.findings:
        if only_active and not f.is_active:
            continue
        state = ("third-party" if f.third_party else "suppressed" if f.suppressed else f.triage.value)
        w.writerow([f.fingerprint, f.severity.value, f.category.value, f.kind, f.tool, f.rule_id, f.location.file,
                    f.location.line, f.function or "", f.title, f.message, " ".join(f"CWE-{c}" for c in f.cwe),
                    "; ".join(f"{k}: {', '.join(v)}" for k, v in f.standards.items()), f.recommendation, state,
                    f.baseline_state or "", " ".join(f.also_reported_by)])
    return buf.getvalue()


# --------------------------------------------------------------------------- Markdown
def to_markdown(run: RunResult, gate: GateResult | None = None, link: str | None = None, max_items: int = 15) -> str:
    s = run.summary
    lines = []
    icon = "✅" if (gate is None or gate.passed) else "❌"
    lines.append(f"## {icon} Gömülü Yazılım Kalite Analizi – {run.project_name}")
    if run.git.short_commit:
        lines.append(f"Commit `{run.git.short_commit}` ({run.git.branch or '-'}) · esqa {run.engine_version}")
    lines.append("")
    lines.append("| Kalite skoru | Kritik | Yüksek | Orta | Düşük | Güvenlik | MISRA | Uyumluluk |")
    lines.append("|---|---|---|---|---|---|---|---|")
    comp = f"%{s.compliance_pct}" if s.compliance_pct is not None else "-"
    lines.append(f"| **{s.score} ({s.grade})** | {s.by_severity.get('critical', 0)} | {s.by_severity.get('high', 0)} | "
                 f"{s.by_severity.get('medium', 0)} | {s.by_severity.get('low', 0)} | {s.security_vulnerabilities} | "
                 f"{s.misra_violations} | {comp} |")
    if s.new_findings is not None:
        lines.append("")
        lines.append(f"Önceki analize göre: **{s.new_findings} yeni**, **{s.fixed_findings} düzeltilmiş** bulgu.")
    mem_parts = []
    for label, used, total in (("RAM", s.ram_used, s.ram_total), ("Flash", s.flash_used, s.flash_total)):
        if total:
            mem_parts.append(f"{label}: {used or 0:,} / {total:,} B (%{100 * (used or 0) / total:.1f})")
    if s.max_stack_bytes:
        mem_parts.append(f"En kötü stack: {s.max_stack_bytes} B")
    if mem_parts:
        lines.append("")
        lines.append(" · ".join(mem_parts))
    expired = (run.metrics.get("postprocess") or {}).get("expired_suppressions") or []
    if expired:
        lines.append("")
        lines.append(f"⚠️ **{len(expired)} bastırma kuralının süresi dolmuş veya tarihi geçersiz** – ilgili bulgular yeniden açık:")
        lines.extend(f"- {e}" for e in expired[:10])
    if gate:
        lines.append("")
        lines.append(f"**{gate.summary()}**")
        for c in gate.conditions:
            lines.append(f"- {'✅' if c.passed else '❌'} {c.message}")
    act = run.active_findings()
    outside = sum(1 for f in act if f.extra.get("not_in_build"))
    if outside:
        lines.append("")
        lines.append(f"ℹ️ {outside} aktif bulgu, derleme yapılandırmasının derlemediği kaynak dosyalarda "
                     f"(`compile_commands.json`'da yok); tabloda *derlemede yok* olarak işaretlidir.")
    pool = [f for f in act if f.baseline_state == "new"] if s.new_findings is not None else act
    pool = sorted(pool, key=lambda f: -f.severity.rank)[:max_items]
    if pool:
        lines.append("")
        lines.append(f"### {'Yeni ' if s.new_findings is not None else ''}bulgular (en önemli {len(pool)})")
        lines.append("| Önem | Dosya | Satır | Açıklama | Araç |")
        lines.append("|---|---|---|---|---|")
        for f in pool:
            title = f.title.replace("|", "\\|")
            where = f"`{f.location.file}`" + (" *(derlemede yok)*" if f.extra.get("not_in_build") else "")
            lines.append(f"| {SEV_TR[f.severity.value]} | {where} | {f.location.line} | {title} | {f.tool} |")
    if link:
        lines.append("")
        lines.append(f"[Ayrıntılı rapor]({link})")
    lines.append("")
    lines.append("<sub>Otomatik analiz sonuçları standart uygunluğunu tek başına kanıtlamaz.</sub>")
    return "\n".join(lines)


def cwe_label(c: int) -> str:
    return f"CWE-{c}: {cwe_name(c)}"


def dumps(obj: Any) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False, default=str)
