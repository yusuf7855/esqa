"""Function complexity metrics (cyclomatic, cognitive, nesting, size)."""

from __future__ import annotations

import re

import lizard

from ..core.activeview import blank_inactive, inactive_ranges
from ..knowledge import advice_for
from ..models import Category, Confidence
from .base import Analyzer, AnalyzerOutput, register


def count_lines(text: str) -> dict[str, int]:
    """Physical / blank / comment / code line counts for C-like text."""
    total = blank = comment = code = 0
    in_block = False
    for raw in text.splitlines():
        total += 1
        line = raw.strip()
        if not line:
            blank += 1
            continue
        has_code = False
        has_comment = in_block
        i = 0
        while i < len(line):
            if in_block:
                end = line.find("*/", i)
                if end < 0:
                    i = len(line)
                    break
                in_block = False
                i = end + 2
                continue
            if line.startswith("//", i):
                has_comment = True
                break
            if line.startswith("/*", i):
                in_block = True
                has_comment = True
                i += 2
                continue
            if not line[i].isspace():
                has_code = True
            i += 1
        if has_code:
            code += 1
        elif has_comment:
            comment += 1
    return {"total": total, "blank": blank, "comment": comment, "code": code}


_STRIP = re.compile(r"//[^\n]*|/\*.*?\*/|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|^[ \t]*#[^\n]*", re.S | re.M)


def block_nesting(text: str) -> int:
    """Deepest nesting of statement blocks inside a function's body: ``if (a && b && c)`` is one level, as is a
    flat ``else if`` chain; brace initialisers (``= {...}``) are not blocks. lizard's own depth counts every
    ``&&``/``||``/``?:`` of a condition as a level, so a single MISRA style condition looked deeply nested."""
    code = _STRIP.sub(lambda m: "\n" * m.group(0).count("\n"), text)
    start = code.find("{")
    if start < 0:
        return 0
    depth = deepest = 0
    stack: list[bool] = []          # True: a statement block, False: an initialiser
    prev = ""
    for ch in code[start + 1:]:
        if ch == "{":
            is_block = not (prev != "" and prev in "=,({" and (prev != "{" or (stack and not stack[-1])))
            stack.append(is_block)
            if is_block:
                depth += 1
                deepest = max(deepest, depth)
        elif ch == "}":
            if not stack:
                break               # the function's own closing brace
            if stack.pop():
                depth -= 1
        if not ch.isspace():
            prev = ch
    return deepest


@register
class ComplexityAnalyzer(Analyzer):
    name = "complexity"
    title = "Complexity metrics (lizard)"
    description = "Cyclomatic (McCabe) and cognitive complexity, nesting depth, function length and parameter count."
    category = Category.QUALITY

    def run(self) -> AnalyzerOutput:
        out = AnalyzerOutput()
        p = self.project
        th = p.config.thresholds
        exts = lizard.get_extensions(["nd", "cognitive"])
        analyzer = lizard.FileAnalyzer(exts)
        functions: list[dict] = []
        files: list[dict] = []
        total_lines = {"total": 0, "blank": 0, "comment": 0, "code": 0}
        sources = p.sources(headers=True)
        inactive = inactive_ranges(self.ctx)
        for i, sf in enumerate(sources):
            self.ctx.check_cancel()
            if i % 20 == 0:
                self.ctx.progress(self.name, i / max(1, len(sources)), f"complexity: {sf.rel}")
            try:
                text = sf.path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            lc = count_lines(text)
            for k in total_lines:
                total_lines[k] += lc[k]
            active = blank_inactive(text, inactive.get(sf.rel))
            active_lines = active.splitlines()
            try:
                info = analyzer.analyze_source_code(str(sf.path), active)
            except Exception as exc:  # lizard can choke on exotic macros
                out.notes.append(f"lizard failed on {sf.rel}: {exc}")
                continue
            fcount = 0
            for fn in info.function_list:
                fcount += 1
                rec = {
                    "file": sf.rel,
                    "name": fn.name,
                    "signature": fn.long_name,
                    "start_line": fn.start_line,
                    "end_line": fn.end_line,
                    "ccn": fn.cyclomatic_complexity,
                    "cognitive": getattr(fn, "cognitive_complexity", None),
                    "nloc": fn.nloc,
                    "params": fn.parameter_count,
                    "nesting": block_nesting("\n".join(active_lines[fn.start_line - 1:fn.end_line])),
                    "tokens": fn.token_count,
                    "module": p.module_of(sf.rel),
                }
                functions.append(rec)
                self._judge(out, rec, th)
            files.append({"file": sf.rel, "module": p.module_of(sf.rel), "functions": fcount, **lc,
                          "avg_ccn": round(sum(f["ccn"] for f in functions if f["file"] == sf.rel) / fcount, 2) if fcount else 0})
        ccns = [f["ccn"] for f in functions]
        hist = {"1-5": 0, "6-10": 0, "11-20": 0, "21-50": 0, ">50": 0}
        for c in ccns:
            if c <= 5:
                hist["1-5"] += 1
            elif c <= 10:
                hist["6-10"] += 1
            elif c <= 20:
                hist["11-20"] += 1
            elif c <= 50:
                hist["21-50"] += 1
            else:
                hist[">50"] += 1
        out.metrics = {
            "functions": functions,
            "files": files,
            "lines": total_lines,
            "function_count": len(functions),
            "avg_ccn": round(sum(ccns) / len(ccns), 2) if ccns else 0.0,
            "max_ccn": max(ccns) if ccns else 0,
            "avg_nloc": round(sum(f["nloc"] for f in functions) / len(functions), 1) if functions else 0.0,
            "ccn_histogram": hist,
            "over_threshold": sum(1 for c in ccns if c > th.ccn_warning),
            "comment_ratio": round(total_lines["comment"] / max(1, total_lines["code"] + total_lines["comment"]), 3),
        }
        return out

    def _judge(self, out: AnalyzerOutput, f: dict, th) -> None:
        std = {"IEC 61508-3": ["Table B.9 (modular approach: limited module size/complexity)"],
               "EN 50716": ["Table A.12 (limited size and complexity of functions)"]}
        if f["ccn"] > th.ccn_warning:
            sev = "high" if f["ccn"] > th.ccn_error else "medium"
            out.findings.append(self.finding(
                rule_id="esqa:complexity.ccn", title=f"Yüksek döngüsel karmaşıklık: {f['name']} (CCN={f['ccn']})",
                message=f"'{f['name']}' fonksiyonunun cyclomatic complexity değeri {f['ccn']} (eşik {th.ccn_warning}/{th.ccn_error}); "
                        f"bilişsel karmaşıklık {f['cognitive']}, {f['nloc']} satır.",
                file=f["file"], line=f["start_line"], end_line=f["end_line"], severity=sev, kind="complexity",
                function=f["name"], standards=std, recommendation=advice_for("complexity"), confidence=Confidence.HIGH,
                extra={"ccn": f["ccn"], "cognitive": f["cognitive"], "nloc": f["nloc"]},
            ))
        if f["nloc"] > th.nloc_warning:
            out.findings.append(self.finding(
                rule_id="esqa:complexity.length", title=f"Uzun fonksiyon: {f['name']} ({f['nloc']} satır)",
                message=f"'{f['name']}' {f['nloc']} satır kod içeriyor (eşik {th.nloc_warning}).",
                file=f["file"], line=f["start_line"], end_line=f["end_line"], severity="low", kind="complexity",
                function=f["name"], standards=std, recommendation=advice_for("complexity"), confidence=Confidence.HIGH,
            ))
        if f["params"] > th.params_warning:
            out.findings.append(self.finding(
                rule_id="esqa:complexity.params", title=f"Çok fazla parametre: {f['name']} ({f['params']})",
                message=f"'{f['name']}' {f['params']} parametre alıyor (eşik {th.params_warning}).",
                file=f["file"], line=f["start_line"], severity="low", kind="complexity", function=f["name"],
                standards={"EN 50716": ["Table A.12 (limited number of subroutine parameters)"],
                           "IEC 61508-3": ["Table B.9 (parameter number limit)"]},
                recommendation="Parametreleri bir yapı (struct) içinde gruplayın.", confidence=Confidence.HIGH,
            ))
        if (f["nesting"] or 0) > th.nesting_warning:
            out.findings.append(self.finding(
                rule_id="esqa:complexity.nesting", title=f"Derin iç içe yapı: {f['name']} (derinlik {f['nesting']})",
                message=f"'{f['name']}' içinde iç içe kontrol yapısı derinliği {f['nesting']} (eşik {th.nesting_warning}).",
                file=f["file"], line=f["start_line"], severity="low", kind="complexity", function=f["name"],
                recommendation="Erken dönüş (guard clause) veya yardımcı fonksiyonlarla iç içeliği azaltın.",
                confidence=Confidence.HIGH,
            ))


_ = re  # keep import for potential future use
