"""GCC compiler warnings (elevated warning level) and GCC static analyzer
(``-fanalyzer``).

Each first party translation unit is compiled once with the project's own
flags plus ESQA's strict warning set; when the ``gcc_analyzer`` analyzer is
enabled the same compilation also runs the interprocedural static analyzer.
Diagnostics are read in GCC's JSON format, which carries the warning option,
CWE metadata and the analyzer's execution path. GCC 16 removed that format;
there the same information is read from ``-fdiagnostics-format=sarif-stderr``
and converted to the JSON structure.
"""

from __future__ import annotations

import functools
import json
import os
import re
from concurrent.futures import ThreadPoolExecutor

from ..core.argpolicy import gcc_warning_args, rejected_note
from ..core.linkersyms import linker_script_symbols, mentions_linker_symbol, subtracts_linker_symbols
from ..core.project import target_flags
from ..core.utils import clip_text, host_gcc, run_cmd, tool_version, which
from ..knowledge import GCC_STRICT_WARNINGS, SECURITY_KINDS, advice_for, gcc_rule, gcc_warning_level
from ..models import Category, Confidence, Location
from .base import Analyzer, AnalyzerOutput, register


# driver errors that leave no diagnostics behind (unknown option, missing compiler proper ...)
_DRIVER_ERROR = re.compile(r"^(?:\S*gcc\S*|cc1\S*|\S*g\+\+\S*): (?:fatal )?error: (.*)$", re.M)


@functools.lru_cache(maxsize=16)
def _diagnostics_format(cc: str, mtime: float) -> str:
    """'json' when the compiler still accepts -fdiagnostics-format=json (GCC <= 15), else 'sarif-stderr'."""
    res = run_cmd([cc, "-fdiagnostics-format=json", "-E", "-x", "c", "-o", os.devnull, os.devnull], timeout=60)
    return "json" if res.returncode == 0 else "sarif-stderr"


def diagnostics_format(cc: str) -> str:
    path = which(cc) or cc
    try:
        mtime = os.stat(path).st_mtime
    except OSError:
        mtime = 0.0
    return _diagnostics_format(path, mtime)


def _sarif_location(loc: dict) -> dict:
    pl = loc.get("physicalLocation") or {}
    uri = (pl.get("artifactLocation") or {}).get("uri", "")
    if uri.startswith("file://"):
        uri = uri[len("file://"):]
    region = pl.get("region") or {}
    return {"file": uri, "line": region.get("startLine", 0), "column": region.get("startColumn", 0)}


def sarif_to_gcc_json(doc: dict) -> list[dict]:
    """GCC's SARIF results in the structure of its former JSON diagnostics format."""
    diags: list[dict] = []
    for run in doc.get("runs") or []:
        for r in run.get("results") or []:
            rule = r.get("ruleId") or ""
            d: dict = {
                "kind": r.get("level", "warning"),
                "message": (r.get("message") or {}).get("text", ""),
                "option": rule if rule.startswith("-W") else "",
                "locations": [{"caret": _sarif_location(loc)} for loc in (r.get("locations") or [])[:1]],
                "children": [],
            }
            for rl in r.get("relatedLocations") or []:
                child: dict = {"kind": "note", "message": (rl.get("message") or {}).get("text", "")}
                if rl.get("physicalLocation"):
                    child["locations"] = [{"caret": _sarif_location(rl)}]
                d["children"].append(child)
            cwe = next((t.get("id") for t in r.get("taxa") or []
                        if (t.get("toolComponent") or {}).get("name") == "cwe"), None)
            if cwe and str(cwe).isdigit():
                d["metadata"] = {"cwe": int(cwe)}
            path = []
            for cf in r.get("codeFlows") or []:
                for tf in cf.get("threadFlows") or []:
                    for tl in tf.get("locations") or []:
                        loc = tl.get("location") or {}
                        funcs = [ll.get("fullyQualifiedName") for ll in loc.get("logicalLocations") or []]
                        el = _sarif_location(loc)
                        path.append({"location": el, "description": (loc.get("message") or {}).get("text", ""),
                                     "function": funcs[0] if funcs else None})
            if path:
                d["path"] = path
            diags.append(d)
    return diags


def _flags_for(project, rel: str) -> list[str]:
    e = project.flags_for(rel)
    flags: list[str] = []
    std = [a for a in e.other_flags if a.startswith("-std=")]
    flags += std[-1:] if std else ["-std=gnu11" if not rel.endswith((".cpp", ".cc", ".cxx")) else "-std=gnu++17"]
    if project.is_embedded_target():
        tf = target_flags(e.other_flags)
        flags += tf if any(a.startswith(("-mcpu", "-march")) for a in tf) else project.toolchain.target_flags + tf
    for d in e.include_dirs:
        flags.append(f"-I{d}")
    for d in e.defines:
        flags.append(f"-D{d}")
    return flags


@register
class GccAnalyzer(Analyzer):
    name = "gcc"
    title = "GCC warnings + GCC static analyzer"
    description = "Compiles every translation unit with an elevated warning set (-Wall -Wextra + strict) and optionally -fanalyzer."
    category = Category.QUALITY
    after = ("build",)

    @classmethod
    def check_available(cls):
        exe = which("arm-none-eabi-gcc") or host_gcc()
        if not exe:
            return False, None, "no GCC found"
        return True, tool_version(os.path.basename(exe)), None

    def _compile(self, rel: str, use_analyzer: bool) -> tuple[str, list[dict], str, str]:
        """Diagnostics of one translation unit, the output of a timed out run, and a driver error (if any)."""
        p = self.project
        cc = p.toolchain.cc or "gcc"
        fmt = diagnostics_format(cc)
        cmd = [cc, "-c", "-o", os.devnull, "-O2", f"-fdiagnostics-format={fmt}", "-fmax-errors=20"]
        cmd += _flags_for(p, rel)
        if self.options.get("strict", True):
            cmd += GCC_STRICT_WARNINGS
        else:
            cmd += ["-Wall", "-Wextra"]
        cmd += self._extra_warnings
        if use_analyzer:
            cmd += ["-fanalyzer", "-fanalyzer-transitivity"]
        cmd.append(str(p.root / rel))
        res = run_cmd(cmd, cwd=p.root, timeout=self.timeout)
        text = res.stderr.strip()
        diags = self._parse_sarif(text) if fmt == "sarif-stderr" else self._parse_json(text)
        driver_error = ""
        if res.returncode != 0 and not diags and not res.timed_out:
            m = _DRIVER_ERROR.search(text)
            driver_error = clip_text(m.group(1) if m else (text or f"exit status {res.returncode}"), 200)
        return rel, diags, (text if res.timed_out else ""), driver_error

    @staticmethod
    def _parse_json(text: str) -> list[dict]:
        diags: list[dict] = []
        # GCC prints one JSON array (possibly preceded by non-JSON lines)
        start = text.find("[")
        if start >= 0:
            try:
                diags = json.loads(text[start:])
            except json.JSONDecodeError:
                # several arrays on separate lines
                for line in text[start:].splitlines():
                    line = line.strip()
                    if line.startswith("["):
                        try:
                            diags += json.loads(line)
                        except json.JSONDecodeError:
                            pass
        return diags if isinstance(diags, list) else []

    @staticmethod
    def _parse_sarif(text: str) -> list[dict]:
        start = text.find("{")
        if start < 0:
            return []
        try:
            doc, _ = json.JSONDecoder().raw_decode(text[start:])
        except json.JSONDecodeError:
            return []
        return sarif_to_gcc_json(doc) if isinstance(doc, dict) else []

    @functools.cached_property
    def _linker_symbols(self) -> frozenset[str]:
        return linker_script_symbols(self.project.root)

    def _linker_symbol_access(self, diag: dict) -> bool:
        """The out-of-bounds object is a linker-defined symbol (or named like the usual section boundaries)."""
        texts = [diag.get("message", "")] + [ch.get("message", "") for ch in diag.get("children", [])]
        return mentions_linker_symbol(texts, self._linker_symbols)

    def run(self) -> AnalyzerOutput:
        out = AnalyzerOutput()
        p = self.project
        self._extra_warnings, rejected = gcc_warning_args(self.options.get("extra_warnings", []))
        if rejected:
            out.notes.append(rejected_note("gcc.extra_warnings", rejected))
        files = [f.rel for f in p.sources(headers=False) if f.language == "c" or self.options.get("cxx", True)]
        use_analyzer = p.config.is_enabled("gcc_analyzer")
        if not p.toolchain.cc:
            raise RuntimeError("no C compiler available")
        seen: set[tuple] = set()
        by_option: dict[str, int] = {}
        by_level: dict[str, int] = {"-Wall": 0, "-Wextra": 0, "strict": 0, "analyzer": 0}
        compile_errors = 0
        driver_errors: dict[str, str] = {}
        linker_oob = 0
        linker_ptrdiff = 0
        done = 0
        with ThreadPoolExecutor(max_workers=max(1, self.ctx.jobs)) as ex:
            for rel, diags, timeout_text, driver_error in ex.map(lambda f: self._compile(f, use_analyzer), files):
                done += 1
                self.ctx.progress(self.name, done / max(1, len(files)), f"gcc: {rel}")
                self.ctx.check_cancel()
                if timeout_text:
                    out.notes.append(f"{rel}: compilation timed out")
                if driver_error:
                    driver_errors[rel] = driver_error
                for d in diags:
                    kind = d.get("kind")
                    if kind == "error":
                        compile_errors += 1
                        loc = (d.get("locations") or [{}])[0].get("caret", {})
                        out.notes.append(f"compile error {loc.get('file')}:{loc.get('line')}: {clip_text(d.get('message', ''), 200)}")
                        continue
                    if kind != "warning":
                        continue
                    option = d.get("option") or ""
                    locs = d.get("locations") or []
                    if not locs:
                        continue
                    caret = locs[0].get("caret", {})
                    file = caret.get("file", "")
                    absf = file if os.path.isabs(file) else os.path.join(str(p.root), file)
                    relf = p.rel(absf)
                    if relf.startswith("/") or relf.startswith(".."):
                        continue  # system header
                    line = int(caret.get("line", 0))
                    key = (relf, line, option, d.get("message"))
                    if key in seen:
                        continue
                    seen.add(key)
                    info = gcc_rule(option)
                    cwe = list(info.cwe)
                    md = d.get("metadata") or {}
                    if md.get("cwe") and md["cwe"] not in cwe:
                        cwe.insert(0, int(md["cwe"]))
                    related: list[Location] = []
                    for ch in d.get("children", [])[:5]:
                        cl = (ch.get("locations") or [{}])[0].get("caret", {})
                        if cl.get("file"):
                            related.append(Location(file=p.rel(cl["file"]), line=int(cl.get("line", 0)), note=ch.get("message")))
                    path_events = []
                    for ev in (d.get("path") or [])[:12]:
                        el = ev.get("location", {})
                        path_events.append({"file": p.rel(el.get("file", "")), "line": el.get("line"), "description": ev.get("description"), "function": ev.get("function")})
                        if el.get("file"):
                            related.append(Location(file=p.rel(el["file"]), line=int(el.get("line", 0)), note=ev.get("description")))
                    if option == "-Wanalyzer-out-of-bounds" and self._linker_symbol_access(d):
                        linker_oob += 1
                        continue
                    if option == "-Wanalyzer-undefined-behavior-ptrdiff" and subtracts_linker_symbols(
                            p.line_text(relf, line), int(caret.get("column", 0)), self._linker_symbols):
                        linker_ptrdiff += 1
                        continue
                    is_analyzer = option.startswith("-Wanalyzer")
                    level = gcc_warning_level(option)
                    by_level[level] = by_level.get(level, 0) + 1
                    by_option[option or "(none)"] = by_option.get(option or "(none)", 0) + 1
                    standards: dict[str, list[str]] = {}
                    if info.cert:
                        standards["CERT C"] = list(info.cert)
                    if info.misra:
                        standards["MISRA C:2012"] = [r if r.startswith("Dir") else f"Rule {r}" for r in info.misra]
                    if cwe:
                        standards["CWE"] = [f"CWE-{c}" for c in cwe]
                    cat = Category.SECURITY if info.kind in SECURITY_KINDS else Category.QUALITY
                    out.findings.append(
                        self.finding(
                            rule_id=f"gcc:{option or 'warning'}",
                            title=d.get("message", ""),
                            message=d.get("message", "") + (f" [{option}]" if option else ""),
                            file=absf, line=line, column=int(caret.get("column", 0)),
                            severity=info.severity or "low", kind=info.kind, category=cat, cwe=cwe,
                            standards=standards, recommendation=advice_for(info.kind),
                            confidence=Confidence.HIGH if not is_analyzer else Confidence.MEDIUM,
                            related=related[:15], tool="gcc-analyzer" if is_analyzer else "gcc",
                            extra={"option": option, "warning_level": level, "path": path_events} if path_events else {"option": option, "warning_level": level},
                        )
                    )
        if files and len(driver_errors) == len(files):
            # the compiler ran on nothing: an empty result would read as "no warnings"
            raise RuntimeError(f"{p.toolchain.cc} failed on every translation unit: {next(iter(driver_errors.values()))}")
        for rel, err in list(driver_errors.items())[:10]:
            out.notes.append(f"{rel}: gcc failed without diagnostics: {err}")
        if linker_ptrdiff:
            out.notes.append(
                f"{linker_ptrdiff} gcc -fanalyzer işaretçi çıkarma uyarısı atlandı: iki linker sembolünün farkı "
                "(ör. &_edata - &_sdata) bölüm boyutudur ve linker yerleşimiyle tanımlıdır."
            )
        if linker_oob:
            out.notes.append(
                f"{linker_oob} gcc -fanalyzer sınır dışı erişim uyarısı atlandı: erişilen nesne linker betiğinde "
                "tanımlı bir sembol (ör. _data_start); C'de tekil değişken olarak bildirilse de bir bellek bölgesinin "
                "sınırını gösterir."
            )
        out.version = tool_version(p.toolchain.cc) if p.toolchain.cc else None
        out.metrics = {
            "compiler": p.toolchain.cc,
            "toolchain": p.toolchain.kind,
            "analyzer_enabled": use_analyzer,
            "translation_units": len(files),
            "warnings_by_option": dict(sorted(by_option.items(), key=lambda kv: -kv[1])),
            "warnings_by_level": by_level,
            "compile_errors": compile_errors,
            "driver_errors": len(driver_errors),
            "diagnostics_format": diagnostics_format(p.toolchain.cc),
            "strict_flags": GCC_STRICT_WARNINGS,
        }
        if compile_errors:
            out.notes.append(f"{compile_errors} compile error(s): check include paths / defines in esqa.yml")
        return out
