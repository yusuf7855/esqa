"""Quality gate: decides whether a run (typically a merge request) may pass."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from .config import QualityGateConfig
from .models import RunResult, Severity


_SEV_TR = {"critical": "kritik", "high": "yüksek", "medium": "orta", "low": "düşük", "info": "bilgi"}


class GateCondition(BaseModel):
    name: str
    passed: bool
    actual: Any = None
    limit: Any = None
    message: str = ""


class GateResult(BaseModel):
    enabled: bool = True
    passed: bool = True
    mode: str = "new"  # new | total
    conditions: list[GateCondition] = Field(default_factory=list)
    blocking_findings: list[str] = Field(default_factory=list)  # fingerprints

    def summary(self) -> str:
        if not self.enabled:
            return "Kalite kapısı devre dışı."
        failed = [c for c in self.conditions if not c.passed]
        if not failed:
            return "Kalite kapısı GEÇTİ."
        return "Kalite kapısı BAŞARISIZ: " + "; ".join(c.message for c in failed)


def evaluate_gate(run: RunResult, cfg: QualityGateConfig) -> GateResult:
    res = GateResult(enabled=cfg.enabled)
    if not cfg.enabled:
        return res
    active = run.active_findings()
    has_baseline = run.baseline_run_id is not None
    use_new = cfg.only_new and has_baseline
    res.mode = "new" if use_new else "total"
    pool = [f for f in active if f.baseline_state == "new"] if use_new else active
    label = "yeni" if use_new else "toplam"

    # without a baseline every finding is "new": the max_new limits apply to all findings
    limits = dict(cfg.max_new) if use_new else {**cfg.max_new, **cfg.max_total}
    for sev_name, limit in sorted(limits.items(), key=lambda kv: -Severity.parse(kv[0]).rank):
        sev = Severity.parse(sev_name)
        hits = [f for f in pool if f.severity == sev]
        ok = len(hits) <= int(limit)
        res.conditions.append(GateCondition(
            name=f"{label}_{sev.value}", passed=ok, actual=len(hits), limit=int(limit),
            message=f"{len(hits)} {label} {_SEV_TR[sev.value]} önemli bulgu (izin verilen {limit})"))
        if not ok:
            res.blocking_findings.extend(f.fingerprint for f in hits)
    if use_new and cfg.max_total:
        for sev_name, limit in cfg.max_total.items():
            sev = Severity.parse(sev_name)
            n = sum(1 for f in active if f.severity == sev)
            res.conditions.append(GateCondition(
                name=f"total_{sev.value}", passed=n <= int(limit), actual=n, limit=int(limit),
                message=f"{n} toplam {_SEV_TR[sev.value]} önemli bulgu (izin verilen {limit})"))
    if cfg.block_on_secrets:
        secrets = [f for f in active if f.kind in ("secret", "hardcoded-credential")]
        res.conditions.append(GateCondition(
            name="secrets", passed=not secrets, actual=len(secrets), limit=0,
            message=f"{len(secrets)} gizli bilgi / sabit kimlik bilgisi (mevcutlar dahil; değerler döndürülmeli)"))
        res.blocking_findings.extend(f.fingerprint for f in secrets)
    if cfg.block_on_cycles:
        cyc = [f for f in active if f.kind == "circular-dependency"]
        res.conditions.append(GateCondition(
            name="cycles", passed=not cyc, actual=len(cyc), limit=0, message=f"{len(cyc)} döngüsel bağımlılık"))
    if cfg.min_score is not None:
        res.conditions.append(GateCondition(
            name="min_score", passed=run.score.overall >= cfg.min_score, actual=run.score.overall, limit=cfg.min_score,
            message=f"kalite skoru {run.score.overall} (en az {cfg.min_score})"))
    mem = run.metrics.get("memory") or {}
    for key, limit in (("ram", cfg.max_ram_pct), ("flash", cfg.max_flash_pct)):
        pct = (mem.get(key) or {}).get("pct")
        if limit is not None and pct is not None:
            res.conditions.append(GateCondition(
                name=f"max_{key}_pct", passed=pct <= limit, actual=pct, limit=limit,
                message=f"{key.upper()} kullanımı %{pct} (en fazla %{limit})"))
    res.passed = all(c.passed for c in res.conditions)
    res.blocking_findings = list(dict.fromkeys(res.blocking_findings))
    return res
