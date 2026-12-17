"""Finding post-processing shared by the CLI, API and CI integrations.

Order of operations (see :func:`postprocess`):

1. same-tool duplicates are dropped (headers analysed once per translation unit)
2. code snippets are attached
3. known false-positive patterns (``rules/false_positives.yaml``) are applied
4. findings of different tools describing the same defect are merged
   (``also_reported_by``) so that a defect is counted once
5. stable fingerprints are computed (independent of line shifts)
6. inline / configuration suppressions are applied
7. findings are compared to a baseline run (new / existing / fixed)
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Iterable

import yaml

from ..config import ProjectConfig
from ..models import Confidence, Finding, Severity, TriageState
from .project import Project
from .utils import glob_match

# kinds that describe the same defect class when reported by different tools
_KIND_CANON = {
    "out-of-bounds": "bounds", "buffer-overflow": "bounds",
    "dangling-pointer": "use-after-free", "use-after-free": "use-after-free",
    "secret": "hardcoded-credential", "hardcoded-credential": "hardcoded-credential",
    "integer-conversion": "integer-conversion", "sign-compare": "sign-compare",
    "unused-function": "dead-code", "dead-code": "dead-code",
    "always-false": "always-false",
}
# kinds whose findings are only merged with exactly the same rule (compliance evidence must stay per rule)
_NO_CROSS_MERGE = {"misra", "complexity", "duplication", "style"}

# preference when several tools report the same defect (higher = preferred primary)
_TOOL_PRIORITY = {
    "gcc-analyzer": 90, "clang-tidy": 80, "cppcheck": 70, "semgrep": 65, "gitleaks": 64, "gcc": 60,
    "insecure_api": 55, "concurrency": 50, "stack": 45, "freertos": 45, "architecture": 40, "cppcheck-misra": 30,
}

# findings about the product as a whole that are located in vendored files on purpose
# (e.g. a CVE of the bundled RTOS is reported on its version header) - never filtered as "third party"
PROJECT_LEVEL_KINDS = {"vulnerable-dependency"}

_RULES_DIR = Path(__file__).resolve().parent.parent / "rules"


def canon_kind(kind: str) -> str:
    return _KIND_CANON.get(kind, kind)


# --------------------------------------------------------------------------- snippets
def attach_snippets(project: Project, findings: Iterable[Finding], context: int = 2) -> None:
    for f in findings:
        if f.snippet is not None or not f.location.file or f.location.line <= 0:
            continue
        lines = project.lines(f.location.file)
        if not lines:
            continue
        ln = f.location.line
        start = max(1, ln - context)
        end = min(len(lines), (f.location.end_line or ln) + context)
        if start > len(lines):
            continue
        f.snippet = "\n".join(lines[start - 1:end])
        f.extra["snippet_start"] = start


# --------------------------------------------------------------------------- false positives
@dataclass
class FpRule:
    id: str
    reason: str
    action: str = "suppress"  # suppress | downgrade
    rule: str = "*"
    path: str = "**"
    message: re.Pattern | None = None
    code: re.Pattern | None = None
    function: re.Pattern | None = None

    def matches(self, f: Finding, line_text: str) -> bool:
        if not glob_match(f.rule_id, self.rule) and not glob_match(f"{f.tool}:{f.rule_id}", self.rule):
            return False
        if self.path != "**" and not glob_match(f.location.file, self.path):
            return False
        if self.message and not self.message.search(f.message):
            return False
        if self.code and not self.code.search(line_text):
            return False
        if self.function and not (f.function and self.function.search(f.function)):
            return False
        return True


def load_fp_rules(extra: list[dict] | None = None) -> list[FpRule]:
    data = yaml.safe_load((_RULES_DIR / "false_positives.yaml").read_text()) or []
    data += extra or []
    rules = []
    for d in data:
        rules.append(FpRule(
            id=d["id"], reason=d["reason"], action=d.get("action", "suppress"), rule=d.get("rule", "*"),
            path=d.get("path", "**"),
            message=re.compile(d["message"]) if d.get("message") else None,
            code=re.compile(d["code"]) if d.get("code") else None,
            function=re.compile(d["function"]) if d.get("function") else None,
        ))
    return rules


def apply_fp_rules(project: Project, findings: list[Finding], rules: list[FpRule]) -> int:
    n = 0
    for f in findings:
        text = project.line_text(f.location.file, f.location.line) if f.location.file and f.location.line else ""
        for r in rules:
            if r.matches(f, text):
                n += 1
                f.extra["fp_rule"] = r.id
                if r.action == "downgrade":
                    f.severity = Severity.LOW if f.severity.rank > Severity.LOW.rank else f.severity
                    f.confidence = Confidence.LOW
                    f.extra["fp_reason"] = r.reason
                else:
                    f.suppressed = True
                    f.suppression_reason = f"Bilinen yanlış pozitif kalıbı ({r.id}): {r.reason}"
                break
    return n


# --------------------------------------------------------------------------- de-duplication
def drop_exact_duplicates(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple] = set()
    out = []
    for f in findings:
        key = (f.tool, f.rule_id, f.location.file, f.location.line, f.location.column, f.message)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def _merge_key_compatible(a: Finding, b: Finding) -> bool:
    if a.tool == b.tool and a.rule_id != b.rule_id:
        return False
    if a.kind in _NO_CROSS_MERGE or b.kind in _NO_CROSS_MERGE:
        return a.rule_id == b.rule_id or (a.kind == b.kind == "misra" and _misra_rule(a) == _misra_rule(b))
    if canon_kind(a.kind) == canon_kind(b.kind):
        return True
    if {a.kind, b.kind} == {"double-free", "use-after-free"} and _FREE_CALL.search(_line_of(a)):
        # "pointer used after free" reported on a second free() call is the double free itself
        return True
    # different kinds but the same weakness (e.g. 'null-dereference' vs 'compiler-warning' with CWE-476)
    return bool(set(a.cwe) & set(b.cwe)) and "compiler-warning" not in (a.kind, b.kind)


_FREE_CALL = re.compile(r"\b(free|vPortFree|mem_free|k_free)\s*\(")


def _line_of(f: Finding) -> str:
    if not f.snippet:
        return ""
    idx = f.location.line - int(f.extra.get("snippet_start", f.location.line))
    lines = f.snippet.splitlines()
    return lines[idx] if 0 <= idx < len(lines) else ""


def _misra_rule(f: Finding) -> str | None:
    vals = f.standards.get("MISRA C:2012") or []
    return vals[0] if vals else None


def _priority(f: Finding) -> tuple:
    return (f.severity.rank, _TOOL_PRIORITY.get(f.tool, 10), len(f.cwe), len(f.recommendation))


def _source(f: Finding) -> tuple[str, str | None]:
    return f.tool, f.extra.get("analyzer")


def merge_cross_tool(findings: list[Finding]) -> list[Finding]:
    """Merge findings of different tools on the same location describing the same defect."""
    by_loc: dict[tuple[str, int], list[Finding]] = {}
    for f in findings:
        by_loc.setdefault((f.location.file, f.location.line), []).append(f)
    result: list[Finding] = []
    for (_file, _line), group in by_loc.items():
        if len(group) == 1 or not _file:
            result.extend(group)
            continue
        clusters: list[list[Finding]] = []
        for f in sorted(group, key=_priority, reverse=True):
            for cl in clusters:
                # one finding per source: two diagnostics of one tool on a line stay apart, but the
                # same rule of the same tool from another analyzer (GCC SARIF next to the native
                # gcc run) is the same defect
                if all(_merge_key_compatible(f, g) for g in cl) and _source(f) not in {_source(g) for g in cl}:
                    cl.append(f)
                    break
            else:
                clusters.append([f])
        for cl in clusters:
            primary = cl[0]
            for other in cl[1:]:
                # rule ids of most tools are already namespaced ("gcc:-Wnull-dereference"); cppcheck's are not
                tag = other.rule_id if ":" in other.rule_id else f"{other.tool}:{other.rule_id}"
                if other.tool == primary.tool:
                    tag += f" ({other.extra.get('analyzer') or 'ikinci kaynak'})"
                if tag not in primary.also_reported_by:
                    primary.also_reported_by.append(tag)
                primary.cwe = sorted(set(primary.cwe) | set(other.cwe))
                for std, refs in other.standards.items():
                    cur = primary.standards.setdefault(std, [])
                    for r in refs:
                        if r not in cur:
                            cur.append(r)
                if not primary.recommendation and other.recommendation:
                    primary.recommendation = other.recommendation
                if other.confidence == Confidence.HIGH or len(cl) >= 2:
                    # independent confirmation raises confidence
                    primary.confidence = Confidence.HIGH
                primary.extra.setdefault("merged", []).append(
                    {"tool": other.tool, "rule_id": other.rule_id, "message": other.message[:300],
                     "fingerprint": other.fingerprint, "analyzer": other.extra.get("analyzer"),
                     "function": other.function, "repro": other.extra.get("repro")})
                if primary.suppressed and not other.suppressed:
                    primary.suppressed, primary.suppression_reason = False, None
            result.append(primary)
    return result


# --------------------------------------------------------------------------- fingerprints
_WS = re.compile(r"\s+")


def _norm_line(text: str) -> str:
    return _WS.sub(" ", text.strip())


def compute_fingerprints(project: Project, findings: list[Finding]) -> None:
    """Fingerprints survive unrelated edits: they hash the rule, file, function and the
    normalised source line - not the line number - plus an ordinal for repeats."""
    counts: dict[str, int] = {}
    for f in sorted(findings, key=lambda x: (x.location.file, x.location.line, x.location.column, x.rule_id)):
        base = _fp_base(project, f.rule_id, f)
        n = counts.get(base, 0)
        counts[base] = n + 1
        f.fingerprint = hashlib.sha1(f"{base}|{n}".encode()).hexdigest()[:20]
        alts = []
        for m in f.extra.get("merged", []):
            # the merged finding's own function: tools differ in whether they report one, and the
            # baseline may hold that finding as the primary one (another tool was missing there)
            for func in dict.fromkeys((f.function, m.get("function", f.function))):
                alt = hashlib.sha1(f"{_fp_base(project, m['rule_id'], f, function=func)}|0".encode()).hexdigest()[:20]
                if alt not in alts:
                    alts.append(alt)
        if alts:
            f.extra["alt_fingerprints"] = alts


_KEEP = object()


def _fp_base(project: Project, rule_id: str, f: Finding, function=_KEEP) -> str:
    text = ""
    if f.location.file and f.location.line:
        text = _norm_line(project.line_text(f.location.file, f.location.line))
    if not text:
        # project-level findings (memory budget, config) - identify by title instead of line
        text = re.sub(r"\d+(\.\d+)?", "#", f.title)
    func = f.function if function is _KEEP else function
    return f"{rule_id}|{f.location.file}|{func or ''}|{text}"


# --------------------------------------------------------------------------- suppressions
_INLINE = re.compile(r"esqa-(suppress|deviation)\s*(?:[\(\[]([^\)\]]*)[\)\]])?\s*:?\s*(.*?)(?:\*/|$)", re.I)
_NOLINT = re.compile(r"NOLINT(NEXTLINE)?(?:\(([^)]*)\))?")
_CPPCHECK = re.compile(r"cppcheck-suppress\s+(\S+)")


def _rule_matches(f: Finding, pattern: str) -> bool:
    pattern = pattern.strip()
    if not pattern or pattern == "*":
        return True
    cands = [f.rule_id, f"{f.tool}:{f.rule_id}", f.kind] + list(f.cwe and [f"CWE-{c}" for c in f.cwe])
    cands += f.standards.get("MISRA C:2012", [])
    cands += [r.replace("Rule ", "MISRA ") for r in f.standards.get("MISRA C:2012", [])]
    cands += f.standards.get("CERT C", [])
    # a bare suffix ("11.4", "nullPointer", "787") must start at a separator: "1.4" is not "Rule 11.4"
    tail = re.compile(r"(?<![\w.])" + re.escape(pattern) + r"$")
    return any(glob_match(c, pattern) or tail.search(c) for c in cands)


def apply_inline_suppressions(project: Project, findings: list[Finding]) -> int:
    n = 0
    for f in findings:
        if f.suppressed or not f.location.file or f.location.line <= 0:
            continue
        cur = project.line_text(f.location.file, f.location.line)
        prev = project.line_text(f.location.file, f.location.line - 1) if f.location.line > 1 else ""
        done = False
        for text, is_prev in ((cur, False), (prev, True)):
            if not text:
                continue
            m = _INLINE.search(text)
            if m and (not is_prev or text.strip().startswith(("//", "/*", "*"))):
                rules = [r for r in re.split(r"[,\s]+", m.group(2) or "*") if r] or ["*"]
                if any(_rule_matches(f, r) for r in rules):
                    f.suppressed = True
                    kind = m.group(1).lower()
                    reason = (m.group(3) or "").strip() or "gerekçe belirtilmemiş"
                    f.suppression_reason = ("Belgelenmiş sapma (deviation): " if kind == "deviation" else
                                            "Satır içi bastırma: ") + reason
                    if kind == "deviation":
                        f.extra["deviation"] = True
                    done = True
                    break
            if f.tool == "clang-tidy":
                m = _NOLINT.search(text)
                if m and (bool(m.group(1)) == is_prev):
                    checks = m.group(2)
                    if not checks or any(glob_match(f.rule_id, c.strip()) for c in checks.split(",")):
                        f.suppressed, f.suppression_reason = True, "NOLINT yorumu ile bastırıldı"
                        done = True
                        break
            if f.tool in ("cppcheck", "cppcheck-misra"):
                m = _CPPCHECK.search(text)
                if m and is_prev and (m.group(1) == f.rule_id or f.rule_id.endswith(m.group(1))):
                    f.suppressed, f.suppression_reason = True, "cppcheck-suppress yorumu ile bastırıldı"
                    done = True
                    break
            if f.tool == "semgrep" and "nosemgrep" in text:
                f.suppressed, f.suppression_reason = True, "nosemgrep yorumu ile bastırıldı"
                done = True
                break
            if f.tool == "gitleaks" and "gitleaks:allow" in text and not is_prev:
                f.suppressed, f.suppression_reason = True, "gitleaks:allow yorumu ile bastırıldı"
                done = True
                break
        if done:
            n += 1
    return n


def apply_config_suppressions(config: ProjectConfig, findings: list[Finding], today: date | None = None) -> tuple[int, list[str]]:
    today = today or date.today()
    n, expired = 0, []
    for s in config.suppressions:
        if s.expires:
            try:
                if date.fromisoformat(str(s.expires)) < today:
                    expired.append(f"'{s.rule}' kuralı için '{s.path}' bastırmasının süresi {s.expires} tarihinde doldu; "
                                   "bulgular yeniden etkin")
                    continue
            except ValueError:
                expired.append(f"'{s.rule}' kuralı için bastırmanın bitiş tarihi geçersiz ('{s.expires}'); bastırma uygulanmadı")
                continue
        for f in findings:
            if f.suppressed:
                continue
            if not _rule_matches(f, s.rule):
                continue
            if s.path != "**" and not glob_match(f.location.file, s.path):
                continue
            if s.line is not None and f.location.line != s.line:
                continue
            f.suppressed = True
            who = f" ({s.author})" if s.author else ""
            f.suppression_reason = f"Yapılandırma ile bastırıldı{who}: {s.reason or 'gerekçe belirtilmemiş'}"
            n += 1
    return n, expired


# --------------------------------------------------------------------------- triage + baseline
def apply_misra_recategorization(config: ProjectConfig, findings: list[Finding]) -> dict[str, int]:
    """Apply the project's MISRA Compliance:2020 Guideline Re-categorization Plan to MISRA rule findings.

    Disapplied (Advisory) guidelines are suppressed, not dropped, so the audit trail shows what the plan hid;
    re-categorized guidelines take the severity of their new category.
    """
    from ..standards.misra import CATEGORY_SEVERITY, MISRA_RULES, effective_category, normalize_misra_id

    plan = config.misra.recategorization
    stats = {"disapplied": 0, "recategorized": 0}
    for f in findings:
        if f.kind != "misra":
            continue
        refs = f.standards.get("MISRA C:2012") or []
        if not refs:
            continue
        rule = normalize_misra_id(refs[0])
        original = (MISRA_RULES.get(rule) or {}).get("category")
        if original is None:
            continue
        eff = effective_category(rule, plan)
        f.extra["misra_category_effective"] = eff
        if eff == original:
            continue
        f.extra["misra_recategorized"] = f"{original} -> {eff}"
        if eff == "Disapplied":
            if not f.suppressed:
                f.suppressed = True
                f.suppression_reason = (f"MISRA Compliance:2020 GRP: {refs[0]} bu projede uygulanmıyor "
                                        f"({original} -> Disapplied)")
            stats["disapplied"] += 1
        else:
            f.severity = Severity.parse(CATEGORY_SEVERITY[eff])
            stats["recategorized"] += 1
    return stats


def apply_triage(findings: list[Finding], triage: dict[str, dict]) -> int:
    n = 0
    for f in findings:
        keys = [f.fingerprint] + f.extra.get("alt_fingerprints", [])
        for k in keys:
            t = triage.get(k)
            if t:
                f.triage = TriageState(t["state"])
                f.triage_comment = t.get("comment")
                n += 1
                break
    return n


def uncompared_analyzers(head_tools: list, base_tools: list) -> tuple[set[str], set[str]]:
    """Analyzers that ran only in the head run, and only in the base run (``ToolStatus`` lists).

    Their findings cannot be compared: without this every alert of a tool missing from the
    baseline (an imported CodeQL SARIF, a build that failed there) would count as new and
    block the merge request, and the findings of a tool that did not run in the head run
    would all be reported as fixed. Runs without a tool table compare everything."""
    if not head_tools or not base_tools:
        return set(), set()
    ran_head = {t.name for t in head_tools if t.ran}
    ran_base = {t.name for t in base_tools if t.ran}
    return ran_head - ran_base, ran_base - ran_head


def _only_from(f: Finding, analyzers: set[str]) -> bool:
    """True when every analyzer that reported ``f`` (itself and merged duplicates) is in ``analyzers``.

    Findings of runs made before analyzers were recorded carry no name and never match."""
    names = {f.extra.get("analyzer")} | {m.get("analyzer") for m in f.extra.get("merged", [])}
    names.discard(None)
    return bool(names) and names <= analyzers


def diff_baseline(findings: list[Finding], baseline: list[Finding],
                  uncompared: tuple[set[str], set[str]] = (set(), set())) -> tuple[list[Finding], dict]:
    """Mark findings new/existing/uncompared and return the baseline findings that disappeared (fixed).

    ``uncompared`` names the analyzers that ran only in this run and only in the baseline:
    findings that only those reported are not compared (state ``uncompared``) and are not
    reported as fixed."""
    new_only, base_only = uncompared
    stats = {"uncompared": 0, "not_fixed_uncompared": 0}
    base_keys: dict[str, Finding] = {}
    for b in baseline:
        base_keys[b.fingerprint] = b
        for a in b.extra.get("alt_fingerprints", []):
            base_keys.setdefault(a, b)
    matched: set[str] = set()
    for f in findings:
        if new_only and _only_from(f, new_only):
            f.baseline_state = "uncompared"
            stats["uncompared"] += 1
            continue
        keys = [f.fingerprint] + f.extra.get("alt_fingerprints", [])
        hit = next((base_keys[k] for k in keys if k in base_keys), None)
        if hit is not None:
            f.baseline_state = "existing"
            matched.add(hit.fingerprint)
        else:
            f.baseline_state = "new"
    fixed = []
    for b in baseline:
        if b.fingerprint not in matched and b.is_active:
            if base_only and _only_from(b, base_only):
                stats["not_fixed_uncompared"] += 1
                continue
            fb = b.model_copy(deep=True)
            fb.baseline_state = "fixed"
            fixed.append(fb)
    return fixed, stats


_SOURCE_SUFFIXES = (".c", ".cc", ".cpp", ".cxx", ".s", ".S")


def mark_not_in_build(project: Project, findings: list[Finding]) -> int:
    """Tag findings in source files that compile_commands.json does not list (``extra["not_in_build"]``).

    Such files (drivers disabled in Kconfig, other boards' sources) are analysed with the build's shared context
    but are not part of the analysed firmware; triage should know. The tag changes nothing else: the finding stays
    active and counts like any other. Headers are not tagged: compiled units include them."""
    built = project.built_sources
    if not built:
        return 0
    n = 0
    for f in findings:
        rel = f.location.file
        if rel and rel.endswith(_SOURCE_SUFFIXES) and rel not in built and f.kind not in PROJECT_LEVEL_KINDS:
            f.extra["not_in_build"] = True
            n += 0 if f.third_party else 1
    return n


#: tools that report on the source text, not on what the compiler built: a hard-coded secret in an #if 0 branch is
#: still in the repository, so gitleaks findings are kept
_TEXT_LEVEL_KEEP = ("gitleaks",)


def apply_inactive_regions(findings: list[Finding], inactive: dict[str, list[tuple[int, int]]]) -> int:
    """Suppress findings inside preprocessor branches the build does not compile (``#if 0``, the other side of a
    configuration switch). Text-level tools (lizard, cppcheck's other configurations, the MISRA add-on, semgrep)
    see both sides of ``#if X ... #else ... #endif``; the compiler sees one. The ranges come from libclang's
    skipped-range record of the file's own translation unit; the directive lines themselves stay analysed."""
    n = 0
    for f in findings:
        ranges = inactive.get(f.location.file or "")
        if not ranges or f.suppressed or f.tool in _TEXT_LEVEL_KEEP or f.kind in PROJECT_LEVEL_KINDS:
            continue
        line = f.location.line
        hit = next(((a, b) for a, b in ranges if a < line < b), None)
        if hit is None:
            continue
        f.suppressed = True
        f.suppression_reason = (f"Önişlemci koşuluyla derlemeye girmeyen kod (satır {hit[0]}–{hit[1]}: #if/#else "
                                "dalı bu yapılandırmada derlenmiyor)")
        n += 1
    return n


def postprocess(project: Project, findings: list[Finding], *, fp_rules: list[FpRule] | None = None,
                baseline: list[Finding] | None = None, triage: dict[str, dict] | None = None,
                uncompared: tuple[set[str], set[str]] = (set(), set()),
                inactive: dict[str, list[tuple[int, int]]] | None = None) -> tuple[list[Finding], list[Finding], dict]:
    stats: dict = {"raw": len(findings)}
    findings = drop_exact_duplicates(findings)
    stats["after_exact_dedup"] = len(findings)
    for f in findings:
        if f.location.file and not f.third_party and f.kind not in PROJECT_LEVEL_KINDS:
            f.third_party = project.is_third_party(f.location.file)
    stats["not_in_build"] = mark_not_in_build(project, findings)
    attach_snippets(project, findings)
    stats["fp_rules_applied"] = apply_fp_rules(project, findings, fp_rules if fp_rules is not None else load_fp_rules())
    findings = merge_cross_tool(findings)
    stats["after_merge"] = len(findings)
    compute_fingerprints(project, findings)
    grp = apply_misra_recategorization(project.config, findings)
    if any(grp.values()):
        stats["misra_grp"] = grp
    if inactive:
        stats["inactive_code"] = apply_inactive_regions(findings, inactive)
    stats["inline_suppressed"] = apply_inline_suppressions(project, findings)
    n, expired = apply_config_suppressions(project.config, findings)
    stats["config_suppressed"] = n
    stats["expired_suppressions"] = expired
    if triage:
        stats["triaged"] = apply_triage(findings, triage)
    fixed: list[Finding] = []
    if baseline is not None:
        fixed, diff_stats = diff_baseline(findings, baseline, uncompared)
        stats.update({k: v for k, v in diff_stats.items() if v})
    findings.sort(key=lambda f: (-f.severity.rank, f.location.file, f.location.line))
    return findings, fixed, stats
