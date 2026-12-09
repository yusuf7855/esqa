"""Import results of external analysers from SARIF 2.1.0 files.

CodeQL is the main use: its C/C++ databases must be created by tracing the real firmware
build, which belongs in the project's own CI job (`codeql database create --command make`),
and its licence allows free use on open source and research code only. ESQA therefore
does not run CodeQL itself; it takes the SARIF file that job produces and merges the
alerts with its own findings. The same path works for any tool with SARIF output
(Polyspace, Coverity, Helix QAC, PC-lint Plus, Klocwork, Parasoft, GCC 13+ ``-fdiagnostics-format=sarif-file``).

What is mapped, and how:

* rule metadata comes from ``tool.driver.rules`` *and* ``tool.extensions[].rules`` (CodeQL
  stores its query packs as extensions and points to them with ``rule.toolComponent``);
* severity: the CVSS-like ``security-severity`` property first, then the result or rule
  level, then CodeQL's ``problem.severity``;
* CWE, CERT C and MISRA C from the rule tags (``external/cwe/cwe-787``,
  ``external/cert/id/exp33-c``, ``external/misra/id/rule-17-7``) and from ``taxa``;
* ``precision`` becomes the finding's confidence;
* the CWE decides the ESQA finding kind, so an alert on the line of a cppcheck or GCC
  finding about the same defect merges with it in post-processing;
* paths: ``uriBaseId`` chains through ``originalUriBaseIds``; ``file://`` URIs and paths
  made on another machine (CI runner) are matched to the project by their longest
  existing suffix; results outside the project are counted and dropped;
* results the tool itself suppressed (``suppressions``) or reported as ``absent`` from its
  baseline are not imported;
* a SARIF file made for another commit than the analysed one is still imported, with a
  note, because its line numbers may have moved.

File names given in ``esqa.yml`` must lie inside the project: in server mode that file is
part of the (untrusted) repository. Files given on the command line (``--sarif``) come
from the operator and may be anywhere.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from ..knowledge import ARCH_KINDS, MEMORY_KINDS, SECURITY_KINDS, RuleInfo, advice_for, cppcheck_rule, gcc_rule
from ..models import Category, Confidence, Location, Severity
from ..core.utils import clip_text, glob_match, safe_relpath
from .base import Analyzer, AnalyzerOutput, register

MAX_SARIF_BYTES = 256 * 1024 * 1024
MAX_RELATED = 20

# CWE -> ESQA kind (first match in the result's CWE list wins); kinds drive
# categorisation, recommendations and the cross-tool merge.
_CWE_KIND: dict[int, str] = {
    **dict.fromkeys((119, 120, 121, 122, 131, 787, 805, 806, 193), "buffer-overflow"),
    **dict.fromkeys((125, 126, 127, 129, 788, 823), "out-of-bounds"),
    **dict.fromkeys((128, 190, 191, 680), "integer-overflow"),
    **dict.fromkeys((192, 194, 195, 196, 197, 681, 704), "integer-conversion"),
    369: "division-by-zero", 1335: "shift-overflow",
    **dict.fromkeys((476, 690), "null-dereference"),
    416: "use-after-free", 415: "double-free", 562: "dangling-pointer", 825: "dangling-pointer",
    **dict.fromkeys((590, 762, 763), "mismatched-dealloc"),
    **dict.fromkeys((401, 772, 775), "memory-leak"),
    **dict.fromkeys((457, 665, 908, 909), "uninitialized"),
    134: "format-string", 170: "unterminated-string", 467: "sizeof-pointer",
    **dict.fromkeys((259, 321, 798), "hardcoded-credential"),
    **dict.fromkeys((326, 327, 328), "weak-crypto"),
    **dict.fromkeys((330, 338), "weak-random"),
    **dict.fromkeys((362, 364, 366, 367, 667, 820, 821), "race-condition"),
    **dict.fromkeys((242, 676), "insecure-api"),
    **dict.fromkeys((77, 78), "command-injection"),
    **dict.fromkeys((20, 1284, 789, 606), "unchecked-input"),
    **dict.fromkeys((252, 253, 754), "unchecked-return"),
    **dict.fromkeys((561, 570, 571), "dead-code"),
    563: "unused-variable", 674: "recursion", 1047: "circular-dependency",
}

_TAG_CWE = re.compile(r"(?:^|/)cwe[-/](\d+)$", re.I)
_TAG_CERT = re.compile(r"external/cert/id/([a-z]{3}\d{2})-(c|cpp)$", re.I)
_TAG_MISRA = re.compile(r"external/misra(?:-c)?/id/(rule|dir)-(\d+)-(\d+)$", re.I)
_MSG_LINK = re.compile(r"\[([^\]]+)\]\(\d+\)")


def _band(score: float) -> str:
    """CVSS v3 qualitative bands (as GitHub code scanning uses them)."""
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low" if score > 0 else "info"


_LEVEL = {"error": "high", "warning": "medium", "note": "low", "none": "info"}
_PROBLEM = {"error": "high", "warning": "medium", "recommendation": "low"}
_PRECISION = {"very-high": Confidence.HIGH, "high": Confidence.HIGH, "medium": Confidence.MEDIUM,
              "low": Confidence.LOW}


def _text(obj: Any) -> str:
    if isinstance(obj, dict):
        return str(obj.get("text") or obj.get("markdown") or "")
    return ""


def _message(result: dict, rule: dict) -> str:
    msg = result.get("message") or {}
    text = _text(msg)
    if not text and msg.get("id"):
        text = _text((rule.get("messageStrings") or {}).get(msg["id"]))
    for i, arg in enumerate(msg.get("arguments") or []):
        text = text.replace("{%d}" % i, str(arg))
    return " ".join(_MSG_LINK.sub(r"\1", text).split())


def _recommendation(help_text: str) -> str:
    """The advice paragraph of a rule's help: CodeQL help is Markdown with a "Recommendation" section."""
    if not help_text:
        return ""
    m = re.search(r"^#+\s*(?:Recommendation|Fix|Remediation)\s*$\n+(.+?)(?:\n\s*\n|\n#|\Z)", help_text, re.I | re.M | re.S)
    if m:
        para = m.group(1)
    else:
        para = next((x for x in re.split(r"\n\s*\n", help_text) if x.strip() and not x.lstrip().startswith("#")), "")
    return clip_text(" ".join(para.split()), 400)


_GCC_DRIVER = re.compile(r"^GNU (?:C|C\+\+|Objective-C)", re.I)


def _known_tool(r: "_Run", rid: str) -> tuple[str, str, RuleInfo | None]:
    """(tool, rule id, ESQA rule knowledge) for a result.

    SARIF from tools ESQA also runs natively (GCC 13+ ``-fdiagnostics-format=sarif-file``,
    cppcheck ``--output-format=sarif``) gets the native tool name, rule id and rule
    knowledge, so both sources merge and the CWE/severity mapping is the same."""
    if _GCC_DRIVER.match(r.name):
        tool = "gcc-analyzer" if rid.startswith("-Wanalyzer") else "gcc"
        return tool, f"gcc:{rid or 'warning'}", gcc_rule(rid or None)
    if r.name.lower() == "cppcheck":
        if rid.startswith("misra"):
            return "cppcheck-misra", rid, None
        return "cppcheck", f"cppcheck:{rid}", cppcheck_rule(rid)
    return r.key, f"{r.key}:{rid or 'result'}", None


def _function(location: dict) -> str | None:
    """Enclosing function from ``logicalLocations`` (GCC and most compilers give it)."""
    for logical in location.get("logicalLocations") or []:
        if logical.get("kind", "function") in ("function", "member", "method"):
            name = logical.get("fullyQualifiedName") or logical.get("name")
            if name:
                return str(name)
    return None


def _within(root: Path, path: Path) -> bool:
    try:
        path.resolve().relative_to(root)
        return True
    except (ValueError, OSError):
        return False


class _Run:
    """Rule lookup and path resolution for one SARIF run."""

    def __init__(self, run: dict):
        tool = run.get("tool") or {}
        self.driver = tool.get("driver") or {}
        self.extensions = tool.get("extensions") or []
        self.name = str(self.driver.get("name") or "sarif").strip()
        self.key = re.sub(r"[^a-z0-9]+", "-", self.name.lower()).strip("-") or "sarif"
        self.base_ids = run.get("originalUriBaseIds") or {}
        self.artifacts = run.get("artifacts") or []
        self.taxa: dict[tuple[int, int], dict] = {}
        for ti, tax in enumerate(run.get("taxonomies") or []):
            for i, t in enumerate(tax.get("taxa") or []):
                self.taxa[(ti, i)] = {"id": t.get("id"), "name": tax.get("name")}
        self._by_id: dict[str, dict] = {}
        for comp in (self.driver, *self.extensions):
            for r in comp.get("rules") or []:
                if r.get("id"):
                    self._by_id.setdefault(r["id"], r)

    def rule(self, result: dict) -> tuple[str, dict]:
        ref = result.get("rule") or {}
        rid = result.get("ruleId") or ref.get("id") or ""
        comp = self.driver
        tc = ref.get("toolComponent") or {}
        if isinstance(tc.get("index"), int) and 0 <= tc["index"] < len(self.extensions):
            comp = self.extensions[tc["index"]]
        idx = ref.get("index", result.get("ruleIndex"))
        rules = comp.get("rules") or []
        if isinstance(idx, int) and 0 <= idx < len(rules):
            rule = rules[idx]
            return rid or rule.get("id", ""), rule
        return rid, self._by_id.get(rid, {})

    def uri(self, loc: dict) -> str | None:
        """Absolute or base-relative URI of an artifactLocation (uriBaseId resolved)."""
        if not loc.get("uri") and isinstance(loc.get("index"), int) and 0 <= loc["index"] < len(self.artifacts):
            loc = {**(self.artifacts[loc["index"]].get("location") or {}), **{k: v for k, v in loc.items() if k != "index"}}
        uri = loc.get("uri")
        if not uri:
            return None
        base = loc.get("uriBaseId")
        seen: set[str] = set()
        while base and base not in seen and not urlsplit(uri).scheme and not uri.startswith("/"):
            seen.add(base)
            entry = self.base_ids.get(base) or {}
            prefix = entry.get("uri")
            if not prefix:
                break
            uri = prefix.rstrip("/") + "/" + uri
            base = entry.get("uriBaseId")
        return uri


# tool chain and system locations: never mapped onto a project file of the same name
_SYSTEM_PREFIX = re.compile(r"^(?:/usr/|/opt/|/lib/|/nix/|/Library/|/Applications/|/System/|"
                            r"[A-Za-z]:/Program Files|[A-Za-z]:/msys|[A-Za-z]:/cygwin)", re.I)


class _PathMapper:
    """Map SARIF URIs to project relative paths.

    None when the file is not one the project analyses: outside the project, or left out
    by ``sources.exclude`` (generated code, build output) like for every other analyzer."""

    def __init__(self, root: Path, base: Path, known: set[str]):
        self.root = root.resolve()
        self.base = base.resolve()
        self.known = known
        self._cache: dict[str, str | None] = {}

    def __call__(self, uri: str) -> str | None:
        if uri not in self._cache:
            self._cache[uri] = self._map(uri)
        return self._cache[uri]

    def _inside(self, path: Path) -> str | None:
        try:
            rel = path.resolve().relative_to(self.root).as_posix()
        except (ValueError, OSError):
            return None
        return rel if rel in self.known else None

    def _map(self, uri: str) -> str | None:
        parts = urlsplit(uri)
        if parts.scheme and parts.scheme != "file" and not re.fullmatch(r"[a-zA-Z]", parts.scheme):
            return None  # http(s), git, ... : not a file of this checkout
        raw = unquote(parts.path if parts.scheme == "file" else uri).replace("\\", "/")
        if re.match(r"^/[A-Za-z]:/", raw):
            raw = raw[1:]  # file:///C:/src/x.c
        windows_abs = bool(re.match(r"^[A-Za-z]:/", raw))
        if not raw.startswith("/") and not windows_abs:
            hit = self._inside(self.base / raw)
            if hit:
                return hit
        elif not windows_abs:
            hit = self._inside(Path(raw))
            if hit:
                return hit
        if _SYSTEM_PREFIX.match(raw):
            return None
        # made elsewhere (CI runner, Windows workstation, repository root above the project):
        # the longest suffix that names a project file
        comps = [c for c in raw.split("/") if c and c != "." and not re.fullmatch(r"[A-Za-z]:", c)]
        for i in range(len(comps)):
            cand = "/".join(comps[i:])
            if ".." in comps[i:]:
                continue
            if cand in self.known:
                return cand
        return None


@register
class SarifImportAnalyzer(Analyzer):
    name = "sarif_import"
    title = "Harici SARIF sonuçları (CodeQL, …)"
    description = "Imports CodeQL and other SARIF 2.1.0 results and merges them with ESQA's findings."
    category = Category.SECURITY

    @classmethod
    def not_applicable(cls, project, opts) -> str | None:
        files = project.config.analyzer(cls.name).options.get("files") or []
        if not files and not getattr(opts, "sarif_files", None):
            return "SARIF dosyası tanımlı değil (analyzers.sarif_import.options.files veya --sarif)"
        return None

    # -- inputs ------------------------------------------------------------
    def _inputs(self, out: AnalyzerOutput) -> list[Path]:
        root = self.project.root.resolve()
        found: list[Path] = []
        for pattern in self.options.get("files") or []:
            pattern = str(pattern)
            if any(ch in pattern for ch in "*?["):
                try:
                    matches = sorted(m for m in root.glob(pattern) if m.is_file() and _within(root, m))
                except (NotImplementedError, ValueError, OSError):  # absolute or malformed pattern
                    matches = []
                if not matches:
                    out.notes.append(f"sarif_import: '{pattern}' ile eşleşen dosya yok")
                found.extend(matches)
                continue
            path = safe_relpath(root, pattern)
            if path is None:
                out.notes.append(f"sarif_import: '{clip_text(pattern, 80)}' proje kökü dışında, okunmadı "
                                 "(proje dışındaki dosyalar yalnız komut satırından --sarif ile verilebilir)")
            elif not path.is_file():
                out.notes.append(f"sarif_import: '{pattern}' bulunamadı")
            else:
                found.append(path)
        for p in self.ctx.get("sarif_files") or []:
            p = Path(p)
            if p.is_file():
                found.append(p.resolve())
            else:
                out.notes.append(f"sarif_import: '{p}' bulunamadı")
        uniq: list[Path] = []
        for p in found:
            if p not in uniq:
                uniq.append(p)
        return uniq

    def _display(self, path: Path) -> str:
        try:
            return path.relative_to(self.project.root.resolve()).as_posix()
        except ValueError:
            return path.name

    # -- main --------------------------------------------------------------
    def run(self) -> AnalyzerOutput:
        out = AnalyzerOutput()
        p = self.project
        known = {f.rel for f in p.files}
        base_opt = self.options.get("base_dir")
        base = (safe_relpath(p.root, str(base_opt)) if base_opt else None) or p.root
        mapper = _PathMapper(p.root, base, known)
        head = self.ctx.get("git_commit") or ""
        min_level = Severity.parse(self.options.get("min_severity", "info")).rank
        exclude_rules = [str(r) for r in self.options.get("exclude_rules", [])]
        per_file: list[dict] = []
        stats = {"imported": 0, "outside_project": 0, "suppressed_by_tool": 0, "absent": 0, "below_min_severity": 0,
                 "excluded_rule": 0}
        tools: dict[str, int] = {}
        for path in self._inputs(out):
            shown = self._display(path)
            try:
                if path.stat().st_size > MAX_SARIF_BYTES:
                    out.notes.append(f"sarif_import: {shown} {MAX_SARIF_BYTES >> 20} MB sınırını aşıyor, okunmadı")
                    continue
                doc = json.loads(path.read_text(encoding="utf-8-sig", errors="replace"))
            except (OSError, json.JSONDecodeError) as exc:
                out.notes.append(f"sarif_import: {shown} okunamadı: {clip_text(str(exc), 120)}")
                continue
            runs = doc.get("runs") if isinstance(doc, dict) else None
            if not isinstance(runs, list):
                out.notes.append(f"sarif_import: {shown} SARIF değil ('runs' dizisi yok)")
                continue
            if str(doc.get("version", "2.1.0")) != "2.1.0":
                out.notes.append(f"sarif_import: {shown} SARIF {doc.get('version')} sürümünde; 2.1.0 bekleniyordu, "
                                 "yine de okundu")
            file_count = 0
            for run in runs:
                if not isinstance(run, dict):
                    continue
                r = _Run(run)
                self._check_run(run, r, shown, head, out)
                for result in run.get("results") or []:
                    f = self._finding(result, r, mapper, stats, min_level, exclude_rules)
                    if f is not None:
                        out.findings.append(f)
                        file_count += 1
                        tools[r.name] = tools.get(r.name, 0) + 1
            per_file.append({"file": shown, "findings": file_count})
        stats["imported"] = len(out.findings)
        if stats["outside_project"]:
            out.notes.append(f"sarif_import: {stats['outside_project']} sonuç proje dışındaki ya da kapsam dışı "
                             "(sources.exclude) dosyalarda, alınmadı (göreli yolların kökü farklıysa options.base_dir)")
        if stats["suppressed_by_tool"]:
            out.notes.append(f"sarif_import: {stats['suppressed_by_tool']} sonuç aracın kendisinde bastırılmış, alınmadı")
        out.metrics = {"files": per_file, "tools": tools, **stats}
        return out

    def _check_run(self, run: dict, r: _Run, shown: str, head: str, out: AnalyzerOutput) -> None:
        for inv in run.get("invocations") or []:
            if inv.get("executionSuccessful") is False:
                out.notes.append(f"sarif_import: {shown}: {r.name} çalışması başarısız bitmiş; sonuçlar eksik olabilir")
            errs = [n for n in inv.get("toolExecutionNotifications") or [] if n.get("level") == "error"]
            if errs:
                out.notes.append(f"sarif_import: {shown}: {r.name} {len(errs)} hata bildirmiş, ör. "
                                 f"{clip_text(_text(errs[0].get('message')), 100)}")
        revs = {str(v.get("revisionId")) for v in run.get("versionControlProvenance") or [] if v.get("revisionId")}
        if head and revs and not any(head.startswith(x) or x.startswith(head) for x in revs):
            other = sorted(revs)[0][:10]
            out.notes.append(f"sarif_import: {shown} başka bir commit için üretilmiş ({other} ≠ {head[:10]}); "
                             "satır numaraları kaymış olabilir")

    def _finding(self, result: dict, r: _Run, mapper: _PathMapper, stats: dict, min_level: int,
                 exclude_rules: list[str]):
        if not isinstance(result, dict):
            return None
        if any(s.get("status", "accepted") == "accepted" for s in result.get("suppressions") or []):
            stats["suppressed_by_tool"] += 1
            return None
        if result.get("baselineState") == "absent":
            stats["absent"] += 1
            return None
        rid, rule = r.rule(result)
        tool, rule_id, info = _known_tool(r, rid)
        if any(glob_match(rid, pat) or glob_match(rule_id, pat) for pat in exclude_rules):
            stats["excluded_rule"] += 1
            return None
        props = {**(rule.get("properties") or {}), **(result.get("properties") or {})}
        # ESQA's own rule knowledge for tools it also runs natively (GCC prints "warning" for
        # every diagnostic, cppcheck SARIF carries no CWE for most checks)
        severity = info.severity if info and info.severity and not props.get("security-severity") \
            else self._severity(result, rule, props)
        if Severity.parse(severity).rank < min_level:
            stats["below_min_severity"] += 1
            return None
        locs = result.get("locations") or []
        phys = (locs[0].get("physicalLocation") if locs else None) or {}
        uri = r.uri(phys.get("artifactLocation") or {})
        rel = mapper(uri) if uri else None
        if rel is None:
            stats["outside_project"] += 1
            return None
        region = phys.get("region") or {}
        tags = [str(t) for t in props.get("tags") or []]
        cwe = sorted({int(m.group(1)) for t in tags if (m := _TAG_CWE.search(t))}
                     | {int(m.group(1)) for t in self._taxa_ids(result, rule, r) if (m := re.search(r"(\d+)$", t))}
                     | set(info.cwe if info else ()))
        cert = sorted({f"{m.group(1).upper()}-{m.group(2).upper()}" for t in tags if (m := _TAG_CERT.search(t))}
                      | set(info.cert if info else ()))
        misra = sorted({f"{'Rule' if m.group(1).lower() == 'rule' else 'Dir'} {m.group(2)}.{m.group(3)}"
                        for t in tags if (m := _TAG_MISRA.search(t))}
                       | {x if x.startswith("Dir") else f"Rule {x}" for x in (info.misra if info else ())})
        standards: dict[str, list[str]] = {}
        if cert:
            standards["CERT C"] = cert
        if misra:
            standards["MISRA C:2012"] = misra
        if cwe:
            standards["CWE"] = [f"CWE-{c}" for c in cwe]
        cwe_kind = next((_CWE_KIND[c] for c in cwe if c in _CWE_KIND), None)
        if info and info.kind not in ("general", "compiler-warning"):
            kind = info.kind
        else:
            kind = cwe_kind or ("misra" if misra else info.kind if info else "general")
        is_security = kind in SECURITY_KINDS or "security" in (t.lower() for t in tags) or bool(props.get("security-severity"))
        if kind in MEMORY_KINDS:
            category = Category.MEMORY
        elif kind in ARCH_KINDS:
            category = Category.ARCHITECTURE
        else:
            category = Category.SECURITY if is_security else Category.QUALITY
        message = _message(result, rule)
        title = _text(rule.get("shortDescription")) or rule.get("name") or message.split(". ")[0] or rid
        if tool in ("gcc", "gcc-analyzer"):
            # the native gcc analyzer's wording, so the same diagnostic from both is one finding
            title, message = message, f"{message} [{rid}]" if rid else message
        recommendation = _recommendation(_text(rule.get("help")) or _text(rule.get("fullDescription"))) \
            or advice_for(kind)
        confidence = _PRECISION.get(str(props.get("precision", "")).lower(), Confidence.MEDIUM)
        line = int(region.get("startLine") or 0)
        related = self._related(result, r, mapper, primary=(rel, line))
        return self.finding(
            rule_id=rule_id, title=title, message=message or title, file=rel,
            line=line, column=int(region.get("startColumn") or 0),
            end_line=region.get("endLine"), severity=severity, kind=kind, category=category, cwe=cwe,
            standards=standards, recommendation=recommendation, confidence=confidence, related=related,
            function=_function(locs[0]) if locs else None,
            tool=tool, extra={"sarif_tool": r.name, **({"security_severity": props["security-severity"]}
                                                      if props.get("security-severity") else {})},
        )

    @staticmethod
    def _severity(result: dict, rule: dict, props: dict) -> str:
        sec = props.get("security-severity")
        if sec not in (None, ""):
            try:
                return _band(float(sec))
            except (TypeError, ValueError):
                pass
        level = result.get("level") or (rule.get("defaultConfiguration") or {}).get("level")
        if level in _LEVEL:
            return _LEVEL[level]
        prob = str(props.get("problem.severity", "")).lower()
        if prob in _PROBLEM:
            return _PROBLEM[prob]
        return "medium"  # SARIF's default level is "warning"

    @staticmethod
    def _taxa_ids(result: dict, rule: dict, r: _Run) -> list[str]:
        ids: list[str] = []
        refs = list(result.get("taxa") or [])
        refs += [rel.get("target") or {} for rel in rule.get("relationships") or []]
        for ref in refs:
            comp = (ref.get("toolComponent") or {}).get("name", "")
            tid = ref.get("id")
            if tid is None and isinstance(ref.get("index"), int):
                tax_index = (ref.get("toolComponent") or {}).get("index", 0)
                tid = (r.taxa.get((tax_index, ref["index"])) or {}).get("id")
                comp = comp or (r.taxa.get((tax_index, ref["index"])) or {}).get("name", "")
            if tid and "cwe" in f"{comp} {tid}".lower():
                ids.append(str(tid))
        return ids

    def _related(self, result: dict, r: _Run, mapper: _PathMapper, primary: tuple[str, int]) -> list[Location]:
        out: list[Location] = []
        seen: set[tuple[str, int]] = {primary}
        cands = [(loc, _text(loc.get("message"))) for loc in result.get("relatedLocations") or []]
        for flow in (result.get("codeFlows") or [])[:1]:
            for tf in (flow.get("threadFlows") or [])[:1]:
                for step in tf.get("locations") or []:
                    loc = step.get("location") or {}
                    cands.append((loc, _text(loc.get("message")) or "veri akışı adımı"))
        for loc, note in cands:
            phys = loc.get("physicalLocation") or {}
            uri = r.uri(phys.get("artifactLocation") or {})
            rel = mapper(uri) if uri else None
            line = int((phys.get("region") or {}).get("startLine") or 0)
            if rel is None or (rel, line) in seen:
                continue
            seen.add((rel, line))
            out.append(Location(file=rel, line=line, column=int((phys.get("region") or {}).get("startColumn") or 0),
                                note=clip_text(_MSG_LINK.sub(r"\1", note), 160) or None))
            if len(out) >= MAX_RELATED:
                break
        return out

