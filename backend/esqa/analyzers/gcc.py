"""GCC compiler warnings (elevated warning level) and GCC static analyzer
(``-fanalyzer``).

Each first party translation unit is compiled once with the project's own
flags plus ESQA's strict warning set; when the ``gcc_analyzer`` analyzer is
enabled the same compilation also runs the interprocedural static analyzer.
Diagnostics are read in GCC's JSON format, which carries the warning option,
CWE metadata and the analyzer's execution path.
"""

from __future__ import annotations

import functools
import json
import os
import re
from concurrent.futures import ThreadPoolExecutor

from ..core.argpolicy import gcc_warning_args, rejected_note
from ..core.project import target_flags
from ..core.utils import clip_text, run_cmd, tool_version, which
from ..knowledge import GCC_STRICT_WARNINGS, SECURITY_KINDS, advice_for, gcc_rule, gcc_warning_level
from ..models import Category, Confidence, Location
from .base import Analyzer, AnalyzerOutput, register

# symbol assignments in GNU ld scripts: "_sdata = .;", "PROVIDE(_estack = ORIGIN(RAM) + LENGTH(RAM));"
_LD_ASSIGN = re.compile(r"(?:^|[;{\s])(?:PROVIDE(?:_HIDDEN)?\s*\(\s*)?([A-Za-z_][\w$]*)\s*=(?!=)", re.M)
# usual names of section-boundary symbols when no linker script is in the tree
_LD_NAME = re.compile(r"^_{1,2}(?:[se]?(?:data|bss|stack|heap|text|rodata|idata|ram|tdata|tbss)|sidata|etext|end|"
                      r"(?:data|bss|stack|heap|text|rodata|ram)_(?:start|end|flash|load|begin|init))_{0,2}$")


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
        exe = which("arm-none-eabi-gcc") or which("gcc")
        if not exe:
            return False, None, "no GCC found"
        return True, tool_version(os.path.basename(exe)), None

    def _compile(self, rel: str, use_analyzer: bool) -> tuple[str, list[dict], str]:
        p = self.project
        cc = p.toolchain.cc or "gcc"
        cmd = [cc, "-c", "-o", os.devnull, "-O2", "-fdiagnostics-format=json", "-fmax-errors=20"]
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
        diags: list[dict] = []
        text = res.stderr.strip()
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
        return rel, diags, (text if res.timed_out else "")

    @functools.cached_property
    def _linker_symbols(self) -> set[str]:
        """Symbols assigned in the project's linker scripts (section boundaries such as _sdata, _ebss, _data_start)."""
        names: set[str] = set()
        for path in self.project.root.rglob("*"):
            if not path.is_file() or not re.search(r"\.(ld|lds|lds\.S|ld\.S|ld\.in|x)$", path.name, re.I):
                continue
            rel = path.relative_to(self.project.root).as_posix()
            if rel.startswith((".git/", ".esqa/")) or path.stat().st_size > 2_000_000:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            names.update(_LD_ASSIGN.findall(text))
        return names

    def _linker_symbol_access(self, diag: dict) -> bool:
        """The out-of-bounds object is a linker-defined symbol (or named like the usual section boundaries)."""
        texts = [diag.get("message", "")] + [ch.get("message", "") for ch in diag.get("children", [])]
        objects = {m for t in texts for m in re.findall(r"['\u2018`]([A-Za-z_]\w*)['\u2019]", t)}   # gcc may use typographic quotes
        return any(o in self._linker_symbols or _LD_NAME.match(o) for o in objects)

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
        linker_oob = 0
        done = 0
        with ThreadPoolExecutor(max_workers=max(1, self.ctx.jobs)) as ex:
            for rel, diags, timeout_text in ex.map(lambda f: self._compile(f, use_analyzer), files):
                done += 1
                self.ctx.progress(self.name, done / max(1, len(files)), f"gcc: {rel}")
                self.ctx.check_cancel()
                if timeout_text:
                    out.notes.append(f"{rel}: compilation timed out")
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
        if linker_oob:
            out.notes.append(
                f"{linker_oob} gcc -fanalyzer sınır dışı erişim uyarısı atlandı: erişilen nesne linker betiğinde "
                "tanımlı bir sembol (ör. _data_start); C'de tekil değişken olarak bildirilse de bir bellek bölgesinin "
                "sınırını gösterir."
            )
        out.metrics = {
            "compiler": p.toolchain.cc,
            "toolchain": p.toolchain.kind,
            "analyzer_enabled": use_analyzer,
            "translation_units": len(files),
            "warnings_by_option": dict(sorted(by_option.items(), key=lambda kv: -kv[1])),
            "warnings_by_level": by_level,
            "compile_errors": compile_errors,
            "strict_flags": GCC_STRICT_WARNINGS,
        }
        if compile_errors:
            out.notes.append(f"{compile_errors} compile error(s): check include paths / defines in esqa.yml")
        return out
