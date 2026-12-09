"""Gitleaks integration: hard-coded secrets in the working tree (and,
optionally, in the git history)."""

from __future__ import annotations

import json
import re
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
        identifier_hits = 0
        for r in data or []:
            rel = p.rel(r.get("File", ""))
            if glob_any(rel, excludes) or rel.startswith(".esqa/"):
                continue
            if (str(r.get("RuleID", "")).startswith("generic") and rel.lower().endswith(_C_EXTENSIONS)
                    and _is_identifier_reference(p.line_text(rel, int(r.get("StartLine") or 0)), r)):
                identifier_hits += 1   # e.g. "CRYP->K0LR = KeyInit->CRYP_Key0Left;": a C name, not a literal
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
        out.metrics = {"secrets": len(out.findings), "history_scanned": history,
                       "filtered_identifier_matches": identifier_hits}
        if identifier_hits:
            out.notes.append(f"{identifier_hits} genel (generic) gitleaks eşleşmesi C tanımlayıcısına/üye erişimine "
                             "işaret ettiği için elendi (sabit gizli bilgi değil)")
        return out


_C_EXTENSIONS = (".c", ".h", ".cpp", ".hpp", ".cc", ".cxx", ".hh", ".hxx", ".inc")


def _is_identifier_reference(line: str, r: dict) -> bool:
    """True when a generic-rule "secret" is a bare C identifier outside a string literal.

    gitleaks runs with ``--redact``: the value is recovered by matching the redacted pattern against the source
    line (its columns can be off by one, so the occurrence nearest the reported column is used).
    """
    match = str(r.get("Match", ""))
    if match.count("REDACTED") != 1 or not line:
        return False
    pre, _, post = match.partition("REDACTED")
    pattern = re.compile(re.escape(pre) + r"(.+?)" + re.escape(post.rstrip()))
    col = int(r.get("StartColumn") or 1) - 1
    best = min(pattern.finditer(line), key=lambda m: abs(m.start() - col), default=None)
    if best is None or abs(best.start() - col) > 3:
        return False
    secret = best.group(1)
    before = line[:best.start(1)]
    in_literal = before.count('"') % 2 == 1 or before.rstrip().endswith("'")
    return not in_literal and re.fullmatch(r"[A-Za-z_]\w*", secret.strip()) is not None
