"""Turkish rule / requirement reference of every supported standard (the "Standart Kuralları" page).

The texts are esqa's own explanations, not the official standard texts. Sources:

* MISRA C:2012 - ``misra_tr.yaml`` (via :func:`misra.misra_rule_reference`)
* SEI CERT C   - ``rules/cert_c.yaml``
* CWE          - ``rules/cwe.yaml`` (official MITRE names in ``resmi_ad``)
* process / quality standards (ISO/IEC 12207, 25010, EN 50716, EN 50126, IEC 61508, AQAP-2210, IEC 62443)
  - ``rules/surec.yaml``; every item links to the compliance checks of ``catalog.yaml`` that cover it.
"""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

import yaml

from .compliance import load_catalog
from .misra import misra_rule_reference

_HERE = Path(__file__).parent
_RULES = _HERE / "rules"

_MISRA_CHAPTERS = {
    "Dir": "Yönergeler (Directive)", "1": "Standart C ortamı", "2": "Kullanılmayan kod", "3": "Yorumlar",
    "4": "Karakter kümeleri", "5": "Tanımlayıcılar", "6": "Tipler", "7": "Sabitler", "8": "Bildirim ve tanımlar",
    "9": "Başlatma", "10": "Temel tip modeli", "11": "İşaretçi dönüşümleri", "12": "İfadeler", "13": "Yan etkiler",
    "14": "Döngü ve koşul ifadeleri", "15": "Kontrol akışı", "16": "switch", "17": "Fonksiyonlar",
    "18": "İşaretçiler ve diziler", "19": "Çakışan bellek", "20": "Ön işlemci", "21": "Standart kütüphane",
    "22": "Kaynaklar",
}

# kind of standard: which per-run data the page shows for an item
KIND = {"MISRA-C:2012": "misra", "CERT-C": "cert", "CWE": "cwe"}   # everything else: "process"


def _load(name: str) -> dict:
    p = _RULES / name
    if not p.is_file():
        return {}
    return yaml.safe_load(p.read_text(encoding="utf-8")) or {}


def _clean(d: dict) -> dict:
    return {k: (v.rstrip() if isinstance(v, str) else v) for k, v in d.items()}


@lru_cache(maxsize=1)
def cert_checked_rules() -> frozenset[str]:
    """CERT C ids that esqa can attach to a finding (knowledge base, analyzers, semgrep rules, clang-tidy cert-*)."""
    pkg = _HERE.parent
    ids: set[str] = set()
    files = [pkg / "knowledge.py", *sorted((pkg / "analyzers").glob("*.py")), *sorted((pkg / "rules").rglob("*.y*ml"))]
    for f in files:
        ids |= set(re.findall(r"\b([A-Z]{3}\d{2}-C)\b", f.read_text(encoding="utf-8", errors="ignore")))
    # clang-tidy cert-* checks that apply to C code (cert_from_check maps cert-xxxNN-c -> XXXNN-C)
    ids |= {"DCL03-C", "DCL16-C", "DCL37-C", "ENV33-C", "ERR33-C", "ERR34-C", "EXP42-C", "FIO38-C", "FLP30-C",
            "FLP37-C", "INT09-C", "MSC24-C", "MSC30-C", "MSC32-C", "MSC33-C", "POS44-C", "POS47-C", "SIG30-C",
            "STR34-C", "ARR39-C"}
    return frozenset(ids)


@lru_cache(maxsize=1)
def cwe_checked() -> frozenset[str]:
    """CWE ids that esqa can attach to a finding (knowledge base RuleInfo lists, analyzer literals, semgrep rules)."""
    pkg = _HERE.parent
    ids: set[str] = set()
    for f in [pkg / "knowledge.py", *sorted((pkg / "analyzers").glob("*.py")), *sorted((pkg / "rules").rglob("*.y*ml"))]:
        txt = f.read_text(encoding="utf-8", errors="ignore")
        ids |= set(re.findall(r"CWE-(\d+)", txt))
        for m in re.finditer(r"(?:\bR\(\"[^\"]+\",\s*|cwe\s*[=:]\s*)\[([\d,\s]+)\]", txt):
            ids |= {x.strip() for x in m.group(1).split(",") if x.strip()}
    return frozenset(ids)


def _misra_section() -> dict:
    items = []
    for r in misra_rule_reference():
        ch = "Dir" if r["directive"] else r["rule"].split(".")[0]
        items.append(_clean({
            "id": r["rule"], "grup": ch, "tur": "yonerge" if r["directive"] else "kural", "kategori": r["category"],
            "baslik": r["ozet"], "neden": r["neden"], "kotu": r["kotu"], "iyi": r["iyi"], "ipucu": r["ipucu"],
            "denetleyen": r["checked_by"], "resmi_ad": None,
        }))
    groups = [{"id": k, "baslik": (v if k == "Dir" else f"{k}. {v}")} for k, v in _MISRA_CHAPTERS.items()]
    return {"groups": groups, "items": items}


def _rule_section(data: dict, checked: set[str] | frozenset[str], checker: str) -> dict:
    items = []
    for it in data.get("items", []):
        it = _clean(dict(it))
        it["id"] = str(it["id"])
        it["denetleyen"] = checker if it["id"] in checked else None
        items.append(it)
    return {"groups": data.get("groups", []), "items": items}


@lru_cache(maxsize=1)
def rule_reference() -> dict:
    """All standards of the compliance catalogue with their Turkish rule / requirement reference."""
    catalog = load_catalog()
    cert = _load("cert_c.yaml")
    cwe = _load("cwe.yaml")
    process = {s["standard"]: s for s in _load("surec.yaml").get("standards", [])}
    out = []
    for std in catalog["standards"]:
        sid = std["id"]
        kind = KIND.get(sid, "process")
        if kind == "misra":
            sec = _misra_section()
        elif kind == "cert":
            sec = _rule_section(cert, cert_checked_rules(), "esqa (cppcheck, clang-tidy, gcc, semgrep, esqa analizleri)")
        elif kind == "cwe":
            sec = _rule_section(cwe, cwe_checked(), "esqa (bulgular CWE numarasıyla etiketlenir)")
        else:
            p = process.get(sid, {})
            checks = {c["id"]: c for c in std.get("checks", [])}
            items = []
            for it in p.get("items", []):
                it = _clean(dict(it))
                it["id"] = str(it["id"])
                it["esqa"] = [c for c in (it.get("esqa") or []) if c in checks]
                items.append(it)
            sec = {"groups": p.get("groups", []), "items": items, "tanim": (p.get("tanim") or "").rstrip() or None}
        out.append({"id": sid, "name": std["name"], "kind": kind, "edition": std.get("edition"),
                    "domain": std.get("domain"), "scope": (std.get("scope") or "").strip(),
                    "tanim": sec.get("tanim"), "groups": sec["groups"], "items": sec["items"]})
    return {"standards": out, "disclaimer": catalog.get("disclaimer")}
