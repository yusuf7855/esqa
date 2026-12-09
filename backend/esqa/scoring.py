"""Quality score (0-100) and grade.

The model is deliberately simple and documented so that a score can be
explained to an auditor:

* Every active first-party finding contributes a penalty
  ``weight(severity) x factor(confidence)``.
* Penalties are normalised by code size (per KLOC, minimum 1 KLOC) so that
  large and small code bases are comparable, then mapped to a 0-100 score per
  category with ``100 * exp(-density / scale)``. ``scale`` expresses how much
  penalty density a category tolerates (security is the strictest).
* The memory score is additionally reduced when RAM / Flash utilisation
  exceeds the configured warning / error thresholds.
* The compliance score is the average check pass rate of the selected
  standards. When no check could be decided (no standard selected, or every
  check "not evaluated") it is reported as missing and its weight is spread
  over the other categories instead of counting as 100.
* The overall score is a weighted mean. An open critical security finding
  caps the overall score at 59 (grade D) - a product with such a defect must
  not look "good" however clean the rest is.
"""

from __future__ import annotations

import math

from .config import ProjectConfig
from .models import Category, Confidence, Finding, ScoreBreakdown, Severity

SEVERITY_WEIGHT = {Severity.CRITICAL: 10.0, Severity.HIGH: 5.0, Severity.MEDIUM: 2.0, Severity.LOW: 0.5, Severity.INFO: 0.0}
CONFIDENCE_FACTOR = {Confidence.HIGH: 1.0, Confidence.MEDIUM: 0.8, Confidence.LOW: 0.4}
CATEGORY_SCALE = {Category.QUALITY: 30.0, Category.SECURITY: 12.0, Category.ARCHITECTURE: 15.0, Category.MEMORY: 12.0}
WEIGHTS = {"security": 0.30, "quality": 0.25, "memory": 0.15, "architecture": 0.15, "compliance": 0.15}
GRADES = [(90, "A"), (80, "B"), (70, "C"), (60, "D"), (40, "E")]


def grade_for(score: float) -> str:
    for limit, g in GRADES:
        if score >= limit:
            return g
    return "F"


def compute_score(findings: list[Finding], kloc: float, config: ProjectConfig, metrics: dict,
                  compliance_pct: float | None) -> ScoreBreakdown:
    kloc = max(1.0, kloc)
    penalty = {c: 0.0 for c in Category}
    for f in findings:
        if not f.is_active:
            continue
        penalty[f.category] += SEVERITY_WEIGHT[f.severity] * CONFIDENCE_FACTOR[f.confidence]
    expl: list[str] = []
    scores: dict[str, float] = {}
    for cat, pen in penalty.items():
        density = pen / kloc
        s = 100.0 * math.exp(-density / CATEGORY_SCALE[cat])
        scores[cat.value] = s
        expl.append(f"{cat.value}: ceza {pen:.1f} / {kloc:.2f} KLOC = {density:.1f} yoğunluk -> {s:.1f}")
    # memory utilisation
    th = config.thresholds
    mem = metrics.get("memory") or {}
    for kind, warn, err in (("ram", th.ram_warning_pct, th.ram_error_pct), ("flash", th.flash_warning_pct, th.flash_error_pct)):
        pct = (mem.get(kind) or {}).get("pct")
        if pct is None:
            continue
        if pct >= err:
            scores["memory"] *= 0.6
            expl.append(f"memory: {kind.upper()} %{pct:.1f} >= hata eşiği %{err} -> x0.6")
        elif pct >= warn:
            scores["memory"] *= 0.85
            expl.append(f"memory: {kind.upper()} %{pct:.1f} >= uyarı eşiği %{warn} -> x0.85")
    weights = dict(WEIGHTS)
    if compliance_pct is None:
        weights.pop("compliance")
        expl.append("compliance: değerlendirilen standart kontrolü yok -> ağırlığı diğer bileşenlere dağıtıldı")
    else:
        scores["compliance"] = compliance_pct
    total_w = sum(weights.values())
    overall = sum(w * scores[k] for k, w in weights.items()) / total_w
    crit_sec = sum(1 for f in findings if f.is_active and f.category == Category.SECURITY and f.severity == Severity.CRITICAL)
    if crit_sec and overall > 59.0:
        expl.append(f"genel skor {overall:.1f} -> 59 ile sınırlandı: {crit_sec} açık kritik güvenlik bulgusu")
        overall = 59.0
    expl.append("ağırlıklar: " + ", ".join(f"{k} %{round(100 * v / total_w)}" for k, v in weights.items()))
    return ScoreBreakdown(
        overall=round(overall, 1), grade=grade_for(overall),
        quality=round(scores["quality"], 1), security=round(scores["security"], 1),
        architecture=round(scores["architecture"], 1), memory=round(scores["memory"], 1),
        compliance=round(compliance_pct, 1) if compliance_pct is not None else None, explanation=expl,
    )
