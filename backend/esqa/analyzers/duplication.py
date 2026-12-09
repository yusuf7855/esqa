"""Token based code clone detection (type-1 and type-2 clones).

Source files are tokenised (comments and preprocessor directives removed);
identifiers and literals are optionally normalised so that copy-pasted code
with renamed variables is still found. Clones are located with a rolling hash
over a sliding window of ``duplication_min_tokens`` tokens and then extended
to their maximal length.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..knowledge import advice_for
from ..models import Category, Confidence, Location
from .base import Analyzer, AnalyzerOutput, register

C_KEYWORDS = {
    "auto", "break", "case", "char", "const", "continue", "default", "do", "double", "else", "enum", "extern",
    "float", "for", "goto", "if", "inline", "int", "long", "register", "restrict", "return", "short", "signed",
    "sizeof", "static", "struct", "switch", "typedef", "union", "unsigned", "void", "volatile", "while", "_Bool",
    "bool", "true", "false", "NULL", "class", "public", "private", "protected", "template", "typename", "new",
    "delete", "this", "namespace", "using", "virtual", "override", "nullptr", "try", "catch", "throw",
}

_TOKEN_RE = re.compile(
    r"""(?P<ws>[ \t\r\f\v]+)|(?P<nl>\n)|(?P<lc>//[^\n]*)|(?P<bc>/\*.*?\*/)|(?P<str>"(?:\\.|[^"\\\n])*")|"""
    r"""(?P<chr>'(?:\\.|[^'\\\n])*')|(?P<num>\.?\d[\w.]*)|(?P<id>[A-Za-z_]\w*)|"""
    r"""(?P<op>->|\+\+|--|<<=|>>=|<<|>>|<=|>=|==|!=|&&|\|\||[-+*/%&|^]=|\S)""",
    re.S,
)
_PP_RE = re.compile(r"^[ \t]*#.*?(?<!\\)$", re.M | re.S)


@dataclass
class Tok:
    norm: str
    line: int


def tokenize(text: str, normalize: bool = True) -> list[Tok]:
    # blank out preprocessor directives but keep line numbering
    def _blank(m: re.Match) -> str:
        return "\n" * m.group(0).count("\n")

    text = re.sub(r"^[ \t]*#(?:[^\n]*\\\n)*[^\n]*", _blank, text, flags=re.M)
    toks: list[Tok] = []
    line = 1
    for m in _TOKEN_RE.finditer(text):
        kind = m.lastgroup
        val = m.group(0)
        if kind == "nl":
            line += 1
            continue
        if kind in ("ws",):
            continue
        if kind in ("lc", "bc"):
            line += val.count("\n")
            continue
        if kind == "id":
            norm = val if (val in C_KEYWORDS or not normalize) else "$id"
        elif kind in ("num",):
            norm = "$num" if normalize else val
        elif kind in ("str", "chr"):
            norm = "$str" if normalize else val
        else:
            norm = val
        toks.append(Tok(norm, line))
        line += val.count("\n")
    return toks


@register
class DuplicationAnalyzer(Analyzer):
    name = "duplication"
    title = "Code duplication"
    description = "Detects copy-pasted code blocks (renamed identifiers included) with a rolling-hash clone detector."
    category = Category.QUALITY

    def run(self) -> AnalyzerOutput:
        out = AnalyzerOutput()
        p = self.project
        th = p.config.thresholds
        win = int(self.options.get("min_tokens", th.duplication_min_tokens))
        min_lines = int(self.options.get("min_lines", th.duplication_min_lines))
        normalize = bool(self.options.get("normalize", True))
        files = [f for f in p.sources(headers=True)]
        tokens: list[list[Tok]] = []
        names: list[str] = []
        vocab: dict[str, int] = {}
        ids: list[list[int]] = []
        code_lines = 0
        for f in files:
            try:
                text = f.path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            t = tokenize(text, normalize)
            tokens.append(t)
            names.append(f.rel)
            ids.append([vocab.setdefault(x.norm, len(vocab) + 1) for x in t])
            code_lines += len({x.line for x in t})
        base, mod = 1_000_003, (1 << 61) - 1
        power = pow(base, win - 1, mod)
        buckets: dict[int, list[tuple[int, int]]] = {}
        for fi, seq in enumerate(ids):
            if len(seq) < win:
                continue
            h = 0
            for k in range(win):
                h = (h * base + seq[k]) % mod
            buckets.setdefault(h, []).append((fi, 0))
            for i in range(1, len(seq) - win + 1):
                h = ((h - seq[i - 1] * power) * base + seq[i + win - 1]) % mod
                buckets.setdefault(h, []).append((fi, i))
        clones: list[dict] = []
        seen_pairs: set[tuple] = set()
        for occ in buckets.values():
            if len(occ) < 2 or len(occ) > 60:
                continue
            for a_idx in range(len(occ)):
                for b_idx in range(a_idx + 1, len(occ)):
                    (fa, ia), (fb, ib) = occ[a_idx], occ[b_idx]
                    sa, sb = ids[fa], ids[fb]
                    if sa[ia:ia + win] != sb[ib:ib + win]:
                        continue  # hash collision
                    # only maximal clones: skip if the previous tokens also match
                    if ia > 0 and ib > 0 and sa[ia - 1] == sb[ib - 1]:
                        continue
                    if fa == fb and abs(ia - ib) < win:
                        continue  # overlapping self repetition
                    length = win
                    while ia + length < len(sa) and ib + length < len(sb) and sa[ia + length] == sb[ib + length]:
                        if fa == fb and ia + length >= ib:
                            break
                        length += 1
                    key = (fa, ia, fb, ib)
                    if key in seen_pairs:
                        continue
                    seen_pairs.add(key)
                    ta, tb = tokens[fa], tokens[fb]
                    a_start, a_end = ta[ia].line, ta[ia + length - 1].line
                    b_start, b_end = tb[ib].line, tb[ib + length - 1].line
                    nlines = min(a_end - a_start, b_end - b_start) + 1
                    if nlines < min_lines:
                        continue
                    exact = [x.norm for x in ta[ia:ia + length]] == [x.norm for x in tb[ib:ib + length]]
                    clones.append({
                        "a": {"file": names[fa], "start": a_start, "end": a_end},
                        "b": {"file": names[fb], "start": b_start, "end": b_end},
                        "tokens": length, "lines": nlines, "exact": exact,
                    })
        # duplicated line set
        dup_lines: dict[str, set[int]] = {}
        for c in clones:
            for side in ("a", "b"):
                s = c[side]
                dup_lines.setdefault(s["file"], set()).update(range(s["start"], s["end"] + 1))
        total_dup = sum(len(v) for v in dup_lines.values())
        pct = round(100.0 * total_dup / code_lines, 2) if code_lines else 0.0
        clones.sort(key=lambda c: -c["tokens"])
        for c in clones:
            a, b = c["a"], c["b"]
            out.findings.append(self.finding(
                rule_id="esqa:duplication", title=f"Kod tekrarı: {c['lines']} satır ({c['tokens']} token)",
                message=f"{a['file']}:{a['start']}-{a['end']} ile {b['file']}:{b['start']}-{b['end']} aynı/benzer kod içeriyor.",
                file=a["file"], line=a["start"], end_line=a["end"],
                severity="medium" if c["lines"] >= 30 else "low", kind="duplication",
                cwe=[1041], recommendation=advice_for("duplication"), confidence=Confidence.HIGH,
                related=[Location(file=b["file"], line=b["start"], end_line=b["end"], note="tekrar eden blok")],
                extra=c,
            ))
        per_file = [{"file": f, "duplicated_lines": len(v)} for f, v in sorted(dup_lines.items(), key=lambda kv: -len(kv[1]))]
        out.metrics = {"clones": clones[:500], "clone_count": len(clones), "duplicated_lines": total_dup,
                       "code_lines": code_lines, "duplication_pct": pct, "per_file": per_file,
                       "min_tokens": win, "normalized": normalize}
        return out
