"""Known-vulnerability scan of the components found by the SBOM analyzer.

The default source is the curated offline database shipped with esqa
(``esqa/data/vulndb.json``) so that analysis works in air-gapped build
environments, which is the norm for defence / railway projects. Teams can
add their own advisories via ``analyzers.dependency_vulns.options.extra_db``
(same JSON format). With ``options.online: true`` the analyzer additionally
queries the OSV.dev API for components that carry a GitHub purl (best effort;
failures are reported as notes, never as errors).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from ..models import Category, Confidence
from .base import Analyzer, AnalyzerOutput, register

_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "vulndb.json"


def parse_version(v: str | None) -> tuple:
    """Lenient semantic version key: 'V10.4.1' -> (10, 4, 1); 'R0.13c' -> (0, 13, 'c')."""
    if not v:
        return ()
    v = v.strip().lstrip("vVrR")
    parts: list = []
    for tok in re.split(r"[.\-_+]", v):
        m = re.match(r"(\d+)([a-z]*)", tok, re.I)
        if not m:
            break
        parts.append(int(m.group(1)))
        if m.group(2):
            parts.append(m.group(2).lower())
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def _cmp(a: tuple, b: tuple) -> int:
    for x, y in zip(a, b):
        if x == y:
            continue
        if isinstance(x, int) and isinstance(y, int):
            return -1 if x < y else 1
        return -1 if str(x) < str(y) else 1
    return (len(a) > len(b)) - (len(a) < len(b))


def version_affected(version: str, ranges: list[dict]) -> bool:
    v = parse_version(version)
    if not v:
        return False
    for r in ranges:
        intro = parse_version(str(r.get("introduced", "0")))
        fixed = r.get("fixed")
        last = r.get("last_affected")
        if intro and _cmp(v, intro) < 0:
            continue
        if fixed is not None and _cmp(v, parse_version(str(fixed))) >= 0:
            continue
        if last is not None and _cmp(v, parse_version(str(last))) > 0:
            continue
        return True
    return False


def _severity_from_cvss(score: float | None) -> str:
    if score is None:
        return "medium"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def load_db(extra: list[str] | None = None, root: Path | None = None) -> list[dict]:
    vulns = list(json.loads(_DB_PATH.read_text())["vulnerabilities"])
    for e in extra or []:
        p = Path(e)
        if root is not None and not p.is_absolute():
            p = root / p
        data = json.loads(p.read_text())
        vulns.extend(data["vulnerabilities"] if isinstance(data, dict) else data)
    return vulns


@register
class DependencyVulnAnalyzer(Analyzer):
    name = "dependency_vulns"
    title = "Dependency vulnerability scan"
    description = "Matches SBOM components against a curated offline CVE database (FreeRTOS, lwIP, mbedTLS, cJSON ...) and optionally OSV.dev."
    category = Category.SECURITY
    requires = ("sbom",)
    metrics_key = "dependency_vulns"

    def run(self) -> AnalyzerOutput:
        out = AnalyzerOutput()
        comps = self.ctx.get("components") or []
        try:
            db = load_db(self.options.get("extra_db") or [], self.project.root)
        except (OSError, ValueError, KeyError) as exc:
            out.notes.append(f"vulnerability database could not be loaded: {exc}")
            db = load_db()
        ignore = set(self.options.get("ignore", []))
        matches = []
        for c in comps:
            if not c.version:
                continue
            for v in db:
                if v.get("component") != c.key or v["id"] in ignore:
                    continue
                if not version_affected(c.version, v.get("affected", [])):
                    continue
                cond = v.get("condition") or {}
                applicable = True
                why = ""
                if "port_regex" in cond:
                    used = self._used_ports(c)
                    port = used or c.properties.get("freertos:port", "")
                    applicable = bool(port) and re.search(cond["port_regex"], port) is not None
                    basis = "derlemede kullanılan port" if used else "kaynak ağacındaki portlar (kullanılan port belirlenemedi)"
                    why = f" Koşul: {cond.get('description', cond['port_regex'])}; {basis}: {port or 'bilinmiyor'}."
                sev = _severity_from_cvss(v.get("cvss"))
                if not applicable:
                    # version is affected but the vulnerable code path is not compiled in
                    sev = "info"
                matches.append({"component": c.name, "version": c.version, "id": v["id"], "cvss": v.get("cvss"),
                                "severity": sev, "applicable": applicable, "summary": v.get("summary", ""),
                                "fixed": [r.get("fixed") for r in v.get("affected", []) if r.get("fixed")],
                                "references": v.get("references", []), "reason": why.strip() or None})
                fixed = ", ".join(str(x) for x in matches[-1]["fixed"]) or "yok"
                out.findings.append(self._product_finding(
                    rule_id=f"esqa:vuln.{v['id']}",
                    title=f"{c.name} {c.version}: {v['id']}" + ("" if applicable else " (bu yapılandırmada uygulanamaz)"),
                    message=(f"{c.name} {c.version} ({c.path}) bilinen zafiyetten etkileniyor: {v['id']} "
                             f"(CVSS {v.get('cvss', '?')}). {v.get('summary', '')}{why}"),
                    file=c.evidence, line=1, severity=sev, kind="vulnerable-dependency",
                    cwe=[937, 1395] + list(v.get("cwe", [])),
                    standards={"IEC 62443-4-1": ["SM-9", "SVV-3"], "CWE": [f"CWE-{x}" for x in v.get("cwe", [])]},
                    recommendation=(f"{c.name} bileşenini düzeltilmiş bir sürüme ({fixed}) yükseltin veya ilgili "
                                    f"yamayı uygulayın. Referans: {', '.join(v.get('references', [])[:2])}"),
                    confidence=Confidence.HIGH if applicable else Confidence.LOW,
                    extra={"vuln_id": v["id"], "cvss": v.get("cvss"), "component": c.key, "applicable": applicable},
                ))
        if self.options.get("online"):
            out.notes.extend(self._osv(comps, matches))
        out.metrics = {
            "database_entries": len(db),
            "components_checked": sum(1 for c in comps if c.version),
            "vulnerabilities": matches,
            "applicable": sum(1 for m in matches if m["applicable"]),
        }
        return out

    def _used_ports(self, comp) -> str:
        """FreeRTOS ports the build compiles: ``portable/<compiler>/<port>`` on the include path, else
        a port.c among the analysed sources. A vendored kernel tree usually carries every port, MPU ones
        included; the advisories that only affect some ports must be judged on the port actually built."""
        if comp.key != "freertos-kernel":
            return ""
        ports: set[str] = {port for sel in self.project.rtos_ports for port in sel.ports}
        for d in self.project.all_include_dirs:
            m = re.search(r"[/\\]portable[/\\](.+)$", d.replace("\\", "/"))
            if m and "MemMang" not in m.group(1):
                ports.add(m.group(1).strip("/"))
        if not ports:
            for f in self.project.files:
                m = re.search(r"/portable/(.+)/port\.c$", "/" + f.rel)
                if m:
                    ports.add(m.group(1))
        return ";".join(sorted(ports))

    def _product_finding(self, **kw):
        f = self.finding(**kw)
        f.third_party = False  # the product ships the component: the vulnerability is the product's
        return f

    def _osv(self, comps, matches) -> list[str]:  # pragma: no cover - network
        notes = []
        try:
            import urllib.request

            for c in comps:
                if not c.purl or not c.purl.startswith("pkg:github/"):
                    continue
                body = json.dumps({"package": {"purl": c.purl}}).encode()
                req = urllib.request.Request("https://api.osv.dev/v1/query", data=body,
                                             headers={"Content-Type": "application/json"})
                with urllib.request.urlopen(req, timeout=15) as resp:
                    data = json.loads(resp.read())
                known = {m["id"] for m in matches}
                for v in data.get("vulns", []):
                    ids = {v.get("id")} | set(v.get("aliases", []))
                    if not ids & known:
                        notes.append(f"OSV: {c.name} {c.version} additionally matches {v.get('id')} "
                                     f"({v.get('summary', '')[:100]}) - review manually")
        except Exception as exc:  # noqa: BLE001
            notes.append(f"OSV query failed (offline database still used): {exc}")
        return notes
