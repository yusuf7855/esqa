"""Evaluate the standards catalogue (``catalog.yaml``) against an analysis run.

Results are evidence, not certification: each check reports what was evaluated,
by which analyzers, how many findings violate it and whether a human review is
still required. See ``disclaimer`` in the catalogue.
"""

from __future__ import annotations

import functools
import operator
from pathlib import Path
from typing import Any

import yaml

from ..config import ProjectConfig
from ..core.utils import glob_match
from ..models import Finding, Severity, ToolStatus
from .misra import MISRA_ADDON_RULES, MISRA_CORE_RULES, MISRA_ESQA_RULES, MISRA_RULES, effective_category

_CATALOG = Path(__file__).resolve().parent / "catalog.yaml"

# which analyzers must have run for a finding selector to be meaningful
_KIND_PRODUCERS: dict[str, tuple[str, ...]] = {
    "misra": ("misra",),
    "vulnerable-dependency": ("dependency_vulns",),
    "secret": ("gitleaks", "semgrep"),
    "hardcoded-credential": ("gitleaks", "semgrep"),
    "task-stack-overflow": ("freertos",),
    "excessive-stack": ("stack",),
    "memory-budget": ("memory",),
    "recursion": ("architecture", "clang_tidy"),
    "circular-dependency": ("architecture",),
    "race-condition": ("concurrency",),
    "missing-volatile": ("concurrency",),
    "tainted-data": ("semgrep",),
    "unchecked-input": ("semgrep",),
    "weak-crypto": ("semgrep",),
    "timing-attack": ("semgrep",),
    "insecure-api": ("insecure_api", "clang_tidy"),
    "mismatched-dealloc": ("insecure_api", "gcc", "cppcheck"),
}
_GENERIC_PRODUCERS = ("gcc", "clang_tidy", "cppcheck")
_RULE_PRODUCERS = {
    "esqa:arch.": ("architecture",), "esqa:complexity.": ("complexity",), "esqa:conc.": ("concurrency",),
    "esqa:rtos.": ("freertos",), "esqa:stack.": ("stack",), "esqa:mem.mismatched": ("insecure_api",),
    "esqa:mem.": ("memory",), "misra-": ("misra",),
}

_OPS = {"<=": operator.le, "<": operator.lt, ">=": operator.ge, ">": operator.gt, "==": operator.eq, "!=": operator.ne}


@functools.lru_cache(maxsize=1)
def load_catalog() -> dict:
    return yaml.safe_load(_CATALOG.read_text(encoding="utf-8"))


def standard_ids() -> list[str]:
    return [s["id"] for s in load_catalog()["standards"]]


def _misra_rule_of(ref: str) -> str:
    ref = ref.strip()
    return ref[5:] if ref.startswith("Rule ") else ref


def _finding_misra_rules(f: Finding) -> list[str]:
    return [_misra_rule_of(r) for r in f.standards.get("MISRA C:2012", [])]


def match_selector(f: Finding, sel: dict) -> bool:
    if sel.get("categories") and f.category.value not in sel["categories"]:
        return False
    if sel.get("min_severity") and f.severity.rank < Severity.parse(sel["min_severity"]).rank:
        return False
    if sel.get("exclude_kinds") and f.kind in sel["exclude_kinds"]:
        return False
    if sel.get("tools") and f.tool not in sel["tools"]:
        return False
    if sel.get("misra_categories"):
        rules = _finding_misra_rules(f)
        if f.kind != "misra" or not rules:
            return False
        # the category after the project's Guideline Re-categorization Plan, when one was applied
        eff = f.extra.get("misra_category_effective")
        cats = {eff} if eff else {MISRA_RULES.get(r, {}).get("category") for r in rules}
        if not cats & set(sel["misra_categories"]):
            return False
    alternatives = []
    if sel.get("kinds"):
        alternatives.append(f.kind in sel["kinds"])
    if sel.get("cwe"):
        alternatives.append(bool(set(f.cwe) & set(sel["cwe"])))
    if sel.get("rules"):
        ids = [f.rule_id] + [m["rule_id"] for m in f.extra.get("merged", [])]
        alternatives.append(any(glob_match(i, pat) for i in ids for pat in sel["rules"]))
    # kinds / cwe / rules are alternatives (OR); the other keys restrict (AND)
    return any(alternatives) if alternatives else True


def _required_analyzers(check: dict) -> tuple[str, ...]:
    if check.get("requires"):
        return tuple(check["requires"])
    sel = check.get("select") or {}
    req: list[str] = []
    for k in sel.get("kinds", []):
        req.extend(_KIND_PRODUCERS.get(k, _GENERIC_PRODUCERS))
    if sel.get("misra_categories"):
        req.append("misra")
    for r in sel.get("rules", []):
        for prefix, prods in _RULE_PRODUCERS.items():
            if r.startswith(prefix):
                req.extend(prods)
                break
    if not req:
        req.extend(_GENERIC_PRODUCERS)
    return tuple(dict.fromkeys(req))


def _resolve_metric(path: str, ctx: dict) -> Any:
    cur: Any = ctx
    for part in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        else:
            cur = getattr(cur, part, None)
        if cur is None:
            return None
    return cur


class ComplianceEvaluator:
    def __init__(self, config: ProjectConfig, findings: list[Finding], metrics: dict, tools: list[ToolStatus],
                 git: dict | None = None, manual: dict[str, dict] | None = None):
        self.config = config
        self.findings = findings
        self.active = [f for f in findings if f.is_active]
        self.metrics = metrics
        self.ran = {t.name for t in tools if t.ran and not t.error}
        # 'misra' is an option of cppcheck rather than an analyzer of its own
        if "cppcheck" in self.ran and config.is_enabled("misra"):
            self.ran.add("misra")
        self.git = git or {}
        self.manual = manual or {}
        self.catalog = load_catalog()

    # ------------------------------------------------------------------ checks
    def _check(self, std_id: str, c: dict) -> dict:
        res: dict[str, Any] = {"id": c["id"], "title": c["title"], "clause": c.get("clause", ""), "type": c["type"],
                               "status": "not_evaluated", "evidence": "", "violations": 0, "findings": []}
        t = c["type"]
        if t == "manual":
            rev = self.manual.get(f"{std_id}/{c['id']}") or self.manual.get(c["id"])
            if rev:
                res["status"] = "pass" if rev.get("status") in ("pass", "compliant", "ok") else (
                    "not_applicable" if rev.get("status") == "not_applicable" else "fail")
                res["evidence"] = f"Manuel inceleme: {rev.get('reviewer', '?')} ({rev.get('date', '')}) – {rev.get('comment', '')}"
                res["review"] = rev
            else:
                res["status"] = "manual"
                res["evidence"] = "İnsan incelemesi gerekiyor; kayıtlı inceleme yok."
            return res
        if t == "analyzer":
            need = c.get("analyzers", [])
            done = [a for a in need if a in self.ran]
            res["status"] = "pass" if done else "fail"
            res["evidence"] = (f"Çalışan analizörler: {', '.join(done)}" if done
                               else f"Gerekli analizörlerden hiçbiri çalışmadı: {', '.join(need)}")
            return res
        if t == "metric":
            ctx = {"git": self.git, "quality_gate": self.config.quality_gate.model_dump(), **self.metrics}
            val = _resolve_metric(c["metric"], ctx)
            target = c["value"]
            if isinstance(target, str) and target.startswith("$thresholds."):
                target = getattr(self.config.thresholds, target.split(".", 1)[1])
            if val is None:
                res["evidence"] = f"Metrik mevcut değil: {c['metric']}"
                return res
            ok = _OPS[c.get("op", "<=")](val, target)
            res["status"] = "pass" if ok else c.get("severity_on_fail", "fail")
            res["evidence"] = f"{c['metric']} = {val} (hedef {c.get('op', '<=')} {target})"
            res["value"], res["target"] = val, target
            return res
        # findings
        need = _required_analyzers(c)
        if not any(a in self.ran for a in need):
            res["evidence"] = f"Değerlendirilemedi: gerekli analizörler çalışmadı ({', '.join(need)})"
            return res
        sel = c.get("select") or {}
        hits = [f for f in self.active if match_selector(f, sel)]
        limit = int(c.get("max", 0))
        res["violations"] = len(hits)
        res["findings"] = [f.fingerprint for f in hits[:200]]
        suppressed = sum(1 for f in self.findings if not f.third_party and f.suppressed and match_selector(f, sel))
        if len(hits) <= limit:
            res["status"] = "pass"
            res["evidence"] = f"Eşleşen aktif bulgu yok ({', '.join(a for a in need if a in self.ran)} ile denetlendi)"
            if suppressed:
                res["evidence"] += f"; {suppressed} bulgu gerekçeli olarak bastırılmış/sapma kaydı var"
        else:
            res["status"] = c.get("severity_on_fail", "fail")
            sev = {}
            for f in hits:
                sev[f.severity.value] = sev.get(f.severity.value, 0) + 1
            res["evidence"] = f"{len(hits)} aktif bulgu (" + ", ".join(f"{k}: {v}" for k, v in sev.items()) + ")"
        return res

    # ------------------------------------------------------------------ MISRA matrix
    def misra_matrix(self) -> dict:
        misra_ran = "misra" in self.ran
        core_ran = bool(self.ran & {"cppcheck", "gcc", "clang_tidy"})
        viol: dict[str, int] = {}
        devs: dict[str, int] = {}
        for f in self.findings:
            if f.third_party:
                continue
            for r in _finding_misra_rules(f):
                if f.is_active:
                    viol[r] = viol.get(r, 0) + 1
                elif f.extra.get("deviation") or f.suppressed:
                    devs[r] = devs.get(r, 0) + 1
        rows = []
        statuses = ("compliant", "violated", "deviated", "disapplied", "manual", "not_evaluated")
        counts = {k: 0 for k in statuses}
        by_cat: dict[str, dict[str, int]] = {}
        plan = self.config.misra.recategorization
        for rid, info in MISRA_RULES.items():
            if rid in MISRA_ADDON_RULES:
                checked_by, evaluated = "cppcheck MISRA add-on", misra_ran
            elif rid in MISRA_CORE_RULES:
                checked_by, evaluated = "cppcheck/gcc/clang-tidy", core_ran
            elif rid in MISRA_ESQA_RULES:
                checked_by, evaluated = "esqa", True
            else:
                checked_by, evaluated = None, False
            v, d = viol.get(rid, 0), devs.get(rid, 0)
            category = effective_category(rid, plan)
            if category == "Disapplied":
                status = "disapplied"      # findings of the rule are suppressed by the GRP, never "violated"
                d = 0
            elif v:
                status = "violated"
            elif checked_by is None:
                status = "manual"
            elif not evaluated:
                status = "not_evaluated"
            elif d:
                status = "deviated"
            else:
                status = "compliant"
            if status == "disapplied":
                v = 0
            counts[status] += 1
            bc = by_cat.setdefault(category, {k: 0 for k in statuses})
            bc[status] += 1
            note = self.config.misra.notes.get(rid)
            rows.append({"rule": rid, "category": category, "original_category": info["category"],
                         "summary": info["summary"], "status": status,
                         "violations": v, "deviations": d, "automated": checked_by is not None, "checked_by": checked_by,
                         "note": note.model_dump() if note else None})
        decided = counts["compliant"] + counts["violated"] + counts["deviated"]
        return {
            "rules": rows, "counts": counts, "by_category": by_cat,
            "automated_rules": sum(1 for r in rows if r["automated"]), "total_rules": len(rows),
            # disapplied guidelines are outside the project's compliance claim (MISRA Compliance:2020 section 5)
            "compliance_pct": round(100.0 * (counts["compliant"] + counts["deviated"]) / decided, 1) if decided else None,
            "mandatory_violations": sum(r["violations"] for r in rows if r["category"] == "Mandatory"),
            "required_violations": sum(r["violations"] for r in rows if r["category"] == "Required"),
            "advisory_violations": sum(r["violations"] for r in rows if r["category"] == "Advisory"),
            "recategorization": [{"rule": r["rule"], "from": r["original_category"], "to": r["category"]}
                                 for r in rows if r["category"] != r["original_category"]],
        }

    # ------------------------------------------------------------------ evaluate
    def evaluate(self) -> dict:
        wanted = set(self.config.standards)
        out_std = []
        for s in self.catalog["standards"]:
            if wanted and s["id"] not in wanted:
                continue
            checks = [self._check(s["id"], c) for c in s.get("checks", [])]
            cnt = {k: 0 for k in ("pass", "fail", "warning", "manual", "not_evaluated", "not_applicable")}
            for c in checks:
                cnt[c["status"]] = cnt.get(c["status"], 0) + 1
            scored = cnt["pass"] + cnt["fail"] + cnt["warning"]
            pct = round(100.0 * (cnt["pass"] + 0.5 * cnt["warning"]) / scored, 1) if scored else None
            if scored == 0:
                status = "not_evaluated"
            elif cnt["fail"]:
                status = "non_compliant"
            elif cnt["warning"] or cnt["manual"] or cnt["not_evaluated"]:
                status = "partial"
            else:
                status = "compliant"
            out_std.append({
                "id": s["id"], "name": s["name"], "edition": s.get("edition"), "domain": s.get("domain"),
                "scope": s.get("scope"), "applicability": s.get("applicability"), "automation": s.get("automation"),
                "automation_note": s.get("automation_note"), "status": status, "score_pct": pct, "counts": cnt,
                "checks": checks,
            })
        misra = self.misra_matrix()
        scored = [s["score_pct"] for s in out_std if s["score_pct"] is not None]
        return {
            "standards": out_std,
            "misra": misra,
            "overall_pct": round(sum(scored) / len(scored), 1) if scored else None,
            "manual_pending": sum(s["counts"]["manual"] for s in out_std),
            "failed_checks": sum(s["counts"]["fail"] for s in out_std),
            "passed_checks": sum(s["counts"]["pass"] for s in out_std),
            "disclaimer": self.catalog.get("disclaimer", "").strip(),
        }


def evaluate_compliance(config: ProjectConfig, findings: list[Finding], metrics: dict, tools: list[ToolStatus],
                        git: dict | None = None, manual: dict[str, dict] | None = None) -> dict:
    return ComplianceEvaluator(config, findings, metrics, tools, git, manual).evaluate()
