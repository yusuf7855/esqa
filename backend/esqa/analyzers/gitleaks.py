"""Gitleaks integration: hard-coded secrets in the working tree (and,
optionally, in the git history)."""

from __future__ import annotations

import json
from pathlib import Path

from ..core.utils import glob_any, run_cmd
from ..config import DEFAULT_EXCLUDES
from ..knowledge import advice_for
from ..models import Category, Confidence
from .base import Analyzer, AnalyzerOutput, register

CONFIG = Path(__file__).resolve().parent.parent / "rules" / "gitleaks.toml"


@register
class GitleaksAnalyzer(Analyzer):
    name = "gitleaks"
    title = "Gitleaks (secrets)"
    description = "Detects hard-coded passwords, API keys, private keys and tokens (C/C++ aware rule set)."
    category = Category.SECURITY
    executable = "gitleaks"

    def run(self) -> AnalyzerOutput:
        out = AnalyzerOutput()
        p = self.project
        work = self.ctx.work_dir / "gitleaks"
        work.mkdir(parents=True, exist_ok=True)
        report = work / "gitleaks.json"
        history = bool(self.options.get("scan_history", False)) and (p.root / ".git").exists()
        cmd = ["gitleaks", "detect", "--source", str(p.root), "--report-format", "json", "--report-path", str(report),
               "--redact", "--exit-code", "0", "--no-banner", "--config", str(CONFIG), "--max-target-megabytes", "5"]
        if not history:
            cmd.append("--no-git")
        res = run_cmd(cmd, cwd=p.root, timeout=self.timeout)
        if res.timed_out:
            raise RuntimeError("gitleaks timed out")
        try:
            data = json.loads(report.read_text() or "[]")
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"gitleaks report unreadable (rc={res.returncode}): {res.stderr[-300:]}") from exc
        excludes = DEFAULT_EXCLUDES + p.config.sources.exclude
        seen = set()
        for r in data or []:
            rel = p.rel(r.get("File", ""))
            if glob_any(rel, excludes) or rel.startswith(".esqa/"):
                continue
            key = (rel, r.get("StartLine"), r.get("RuleID"))
            if key in seen:
                continue
            seen.add(key)
            commit = r.get("Commit") or ""
            out.findings.append(self.finding(
                rule_id=f"gitleaks:{r.get('RuleID')}", title=f"Gizli bilgi sızıntısı: {r.get('Description', r.get('RuleID'))}",
                message=f"{r.get('Description')} (kural {r.get('RuleID')}, entropi {r.get('Entropy', 0):.2f}). "
                        f"Eşleşme: {r.get('Match', '')[:80]}" + (f" — commit {commit[:10]}" if commit else ""),
                file=rel, line=int(r.get("StartLine") or 0), column=int(r.get("StartColumn") or 0),
                severity="critical", kind="secret", category=Category.SECURITY, cwe=[798],
                standards={"CERT C": ["MSC41-C"], "IEC 62443-4-2": ["CR 1.5"], "CWE": ["CWE-798"]},
                recommendation=advice_for("secret"), confidence=Confidence.HIGH, tool="gitleaks",
                extra={"rule": r.get("RuleID"), "commit": commit or None},
            ))
        out.metrics = {"secrets": len(out.findings), "history_scanned": history}
        return out
