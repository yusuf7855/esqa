"""Semgrep integration with ESQA's embedded C rule pack (taint tracking of
received frames, format strings, hard-coded credentials, ...)."""

from __future__ import annotations

import json
from pathlib import Path

from ..knowledge import SECURITY_KINDS, advice_for
from ..models import Category, Confidence
from ..core.utils import run_cmd
from .base import Analyzer, AnalyzerOutput, register

RULES_DIR = Path(__file__).resolve().parent.parent / "rules" / "semgrep"


@register
class SemgrepAnalyzer(Analyzer):
    name = "semgrep"
    title = "Semgrep (ESQA embedded rules)"
    description = "Pattern and taint based security rules: unvalidated protocol fields, format strings, credentials, weak crypto."
    category = Category.SECURITY
    executable = "semgrep"

    def run(self) -> AnalyzerOutput:
        out = AnalyzerOutput()
        p = self.project
        files = [str(f.path) for f in p.sources(headers=True)]
        if not files:
            return out
        configs = [str(RULES_DIR)] + [str((p.root / c).resolve()) if not str(c).startswith(("p/", "r/")) else str(c)
                                      for c in self.options.get("extra_configs", [])]
        work = self.ctx.work_dir / "semgrep"
        work.mkdir(parents=True, exist_ok=True)
        cmd = ["semgrep", "scan", "--json", "--metrics=off", "--disable-version-check", "--quiet",
               f"--jobs={max(1, self.ctx.jobs)}", "--timeout=60", "--max-target-bytes=2000000"]
        for c in configs:
            cmd += ["--config", c]
        cmd += files
        self.ctx.progress(self.name, 0.2, f"semgrep: {len(files)} dosya")
        res = run_cmd(cmd, cwd=p.root, timeout=self.timeout, env={"SEMGREP_SEND_METRICS": "off"})
        (work / "semgrep.json").write_text(res.stdout)
        if res.timed_out:
            raise RuntimeError("semgrep timed out")
        try:
            data = json.loads(res.stdout or "{}")
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"semgrep output not JSON (rc={res.returncode}): {res.stderr[-400:]}") from exc
        for err in data.get("errors", [])[:10]:
            out.notes.append(f"semgrep: {str(err.get('message', err))[:200]}")
        by_rule: dict[str, int] = {}
        for r in data.get("results", []):
            md = r.get("extra", {}).get("metadata", {}) or {}
            rid = r.get("check_id", "").split(".")[-1]
            kind = md.get("kind", "insecure-api")
            cwe = [int(c) for c in md.get("cwe", []) if str(c).isdigit()]
            std: dict[str, list[str]] = {}
            if md.get("cert"):
                std["CERT C"] = list(md["cert"])
            if md.get("misra"):
                std["MISRA C:2012"] = [m if str(m).startswith("Dir") else f"Rule {m}" for m in md["misra"]]
            if md.get("iec62443"):
                std["IEC 62443-4-2"] = list(md["iec62443"])
            if cwe:
                std["CWE"] = [f"CWE-{c}" for c in cwe]
            msg = " ".join(r.get("extra", {}).get("message", "").split())
            by_rule[rid] = by_rule.get(rid, 0) + 1
            out.findings.append(self.finding(
                rule_id=f"semgrep:{rid}", title=msg.split(". ")[0][:160], message=msg,
                file=r.get("path", ""), line=r.get("start", {}).get("line", 0), column=r.get("start", {}).get("col", 0),
                end_line=r.get("end", {}).get("line"), severity=md.get("severity", "medium"), kind=kind,
                category=Category.SECURITY if kind in SECURITY_KINDS else Category.QUALITY, cwe=cwe, standards=std,
                recommendation=md.get("recommendation") or advice_for(kind),
                confidence=Confidence.MEDIUM if "taint" in rid or "protocol" in rid else Confidence.HIGH,
                tool="semgrep",
            ))
        out.metrics = {"by_rule": by_rule, "rule_packs": configs}
        return out
