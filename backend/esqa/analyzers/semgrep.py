"""Semgrep integration with ESQA's embedded C rule pack (taint tracking of
received frames, format strings, hard-coded credentials, ...)."""

from __future__ import annotations

import json
from pathlib import Path

from ..knowledge import SECURITY_KINDS, advice_for
from ..models import Category, Confidence
from ..core.activeview import blank_inactive, inactive_ranges
from ..core.utils import clip_text, run_cmd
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
        sources = p.sources(headers=True)
        if not sources:
            return out
        configs = [str(RULES_DIR)] + [str((p.root / c).resolve()) if not str(c).startswith(("p/", "r/")) else str(c)
                                      for c in self.options.get("extra_configs", [])]
        work = self.ctx.work_dir / "semgrep"
        work.mkdir(parents=True, exist_ok=True)
        # files with inactive #if branches are scanned as compiled: a blanked copy under work/active/<rel>
        inactive = inactive_ranges(self.ctx)
        mirror = work / "active"
        files = []
        for f in sources:
            ranges = inactive.get(f.rel)
            if ranges:
                try:
                    text = f.path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    files.append(str(f.path))
                    continue
                dst = mirror / f.rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_text(blank_inactive(text, ranges), encoding="utf-8")
                files.append(str(dst))
            else:
                files.append(str(f.path))
        cmd = ["semgrep", "scan", "--json", "--metrics=off", "--disable-version-check", "--quiet",
               f"--jobs={max(1, self.ctx.jobs)}", "--timeout=60", "--max-target-bytes=2000000"]
        for c in configs:
            cmd += ["--config", c]
        cmd += files
        self.ctx.progress(self.name, 0.2, f"semgrep: {len(files)} dosya")
        res = run_cmd(cmd, cwd=p.root, timeout=self.timeout, env={"SEMGREP_SEND_METRICS": "off"})
        if mirror.exists():   # report the project's own paths, not the blanked copies
            res.stdout = res.stdout.replace(json.dumps(str(mirror) + "/")[1:-1], json.dumps(str(p.root) + "/")[1:-1])
        (work / "semgrep.json").write_text(res.stdout)
        if res.timed_out:
            raise RuntimeError("semgrep timed out")
        try:
            data = json.loads(res.stdout or "{}")
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"semgrep output not JSON (rc={res.returncode}): {res.stderr[-400:]}") from exc
        coverage = _parse_coverage(data.get("errors", []), p.root)
        out.notes.extend(coverage.pop("notes"))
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
                rule_id=f"semgrep:{rid}", title=msg.split(". ")[0], message=msg,
                file=r.get("path", ""), line=r.get("start", {}).get("line", 0), column=r.get("start", {}).get("col", 0),
                end_line=r.get("end", {}).get("line"), severity=md.get("severity", "medium"), kind=kind,
                category=Category.SECURITY if kind in SECURITY_KINDS else Category.QUALITY, cwe=cwe, standards=std,
                recommendation=md.get("recommendation") or advice_for(kind),
                confidence=Confidence.MEDIUM if "taint" in rid or "protocol" in rid else Confidence.HIGH,
                tool="semgrep",
            ))
        out.metrics = {"by_rule": by_rule, "rule_packs": configs, **coverage}
        return out


def _rel(path: str, root: Path) -> str:
    try:
        return Path(path).resolve().relative_to(root.resolve()).as_posix()
    except (ValueError, OSError):
        return path


def _parse_coverage(errors: list, root: Path) -> dict:
    """Summarise semgrep's parse errors as coverage information.

    A "Syntax error" means semgrep could not parse the file at all, so none of its rules ran there; a
    "PartialParsing" error means some regions (typically macro-heavy declarations) were skipped. Reporting them
    per file, instead of echoing semgrep's multi-line messages, tells the reader exactly where the security rules
    did not look.
    """
    unparsed: set[str] = set()
    partial: set[str] = set()
    other: list[str] = []
    for err in errors:
        etype = err.get("type")
        kind = etype[0] if isinstance(etype, list) and etype else etype
        path = err.get("path") or ""
        if kind == "Syntax error" and path:
            unparsed.add(_rel(path, root))
        elif kind == "PartialParsing" and path:
            partial.add(_rel(path, root))
        else:
            msg = " ".join(str(err.get("message", err)).split())
            other.append(clip_text(msg.replace(str(root.resolve()) + "/", "").replace(str(root) + "/", ""), 200))
    partial -= unparsed
    notes: list[str] = []
    if unparsed:
        names = sorted(unparsed)
        more = f" (+{len(names) - 8})" if len(names) > 8 else ""
        notes.append(f"semgrep {len(names)} dosyayı ayrıştıramadı, bu dosyalarda semgrep kuralları çalışmadı: "
                     f"{', '.join(names[:8])}{more}")
    if partial:
        notes.append(f"semgrep {len(partial)} dosyayı kısmen ayrıştırdı (ayrıştırılamayan bölgelerde kural çalışmaz)")
    notes.extend(f"semgrep: {m}" for m in other[:5])
    return {"notes": notes, "unparsed_files": sorted(unparsed), "partially_parsed_files": sorted(partial)}
