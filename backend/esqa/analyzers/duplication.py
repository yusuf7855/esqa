"""Token based code clone detection (type-1 and type-2 clones).

Source files are tokenised (comments and preprocessor directives removed);
identifiers and literals are optionally normalised so that copy-pasted code
with renamed variables is still found. Clones are located with a rolling hash
over a sliding window of ``duplication_min_tokens`` tokens and then extended
to their maximal length.

Data tables get special treatment, because normalisation would make any two
initialiser lists of the same shape look identical (a sensor firmware blob and
a CRC table are both ``$num , $num , ...``):

* literals inside a run of at least ``_TABLE_RUN`` comma separated literals keep
  their raw value, so only genuinely identical tables match;
* a clone without any executable construct (no parenthesis, no statement
  keyword) is a *data* clone - e.g. per-pin hardware configuration structures
  written with designated initialisers. Data clones are reported at info
  severity and are not counted in the duplication percentage, which measures
  duplicated *code*.

The percentage is computed over code lines (lines that carry at least one
token), not over the raw line span of a clone, so comments and blank lines
inside a clone do not inflate it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..core.activeview import blank_inactive, inactive_ranges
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


_TABLE_RUN = 4          # comma separated literals that make a data table
_LITERAL_KINDS = {"num", "str", "chr"}
_CODE_TOKENS = {"(", "if", "else", "for", "while", "do", "switch", "case", "return", "goto", "break", "continue"}


@dataclass
class Tok:
    norm: str
    line: int
    kind: str = ""
    raw: str = ""


def _keep_table_literals(toks: list[Tok]) -> None:
    """Undo literal normalisation inside data tables (runs of comma separated literals)."""
    i, n = 0, len(toks)
    while i < n:
        if toks[i].kind not in _LITERAL_KINDS:
            i += 1
            continue
        run = [i]
        j = i
        while j + 2 < n and toks[j + 1].norm == "," and toks[j + 2].kind in _LITERAL_KINDS:
            j += 2
            run.append(j)
        if len(run) >= _TABLE_RUN:
            for k in run:
                toks[k].norm = toks[k].raw
        i = j + 1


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
        toks.append(Tok(norm, line, kind, val))
        line += val.count("\n")
    if normalize:
        _keep_table_literals(toks)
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
        inactive = inactive_ranges(self.ctx)
        tokens: list[list[Tok]] = []
        names: list[str] = []
        vocab: dict[str, int] = {}
        ids: list[list[int]] = []
        token_lines: list[set[int]] = []
        code_lines = 0
        for f in files:
            try:
                text = f.path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            t = tokenize(blank_inactive(text, inactive.get(f.rel)), normalize)
            tokens.append(t)
            names.append(f.rel)
            ids.append([vocab.setdefault(x.norm, len(vocab) + 1) for x in t])
            token_lines.append({x.line for x in t})
            code_lines += len(token_lines[-1])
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
                    exact = [x.raw for x in ta[ia:ia + length]] == [x.raw for x in tb[ib:ib + length]]
                    data = not any(x.norm in _CODE_TOKENS for x in ta[ia:ia + length])
                    clones.append({
                        "a": {"file": names[fa], "start": a_start, "end": a_end, "_f": fa},
                        "b": {"file": names[fb], "start": b_start, "end": b_end, "_f": fb},
                        "tokens": length, "lines": nlines, "exact": exact, "data": data,
                    })
        # duplicated code lines (lines carrying tokens inside a code clone)
        dup_lines: dict[str, set[int]] = {}
        data_lines: dict[str, set[int]] = {}
        for c in clones:
            for side in ("a", "b"):
                s = c[side]
                covered = token_lines[s.pop("_f")] & set(range(s["start"], s["end"] + 1))
                (data_lines if c["data"] else dup_lines).setdefault(s["file"], set()).update(covered)
        total_dup = sum(len(v) for v in dup_lines.values())
        total_data = sum(len(v - dup_lines.get(f, set())) for f, v in data_lines.items())
        pct = round(100.0 * total_dup / code_lines, 2) if code_lines else 0.0
        clones.sort(key=lambda c: (c["data"], -c["tokens"]))
        # one finding per file pair: overlapping / repeated alignments of the same copied region are a single
        # duplication problem, not hundreds (the individual clones stay available in the metrics)
        groups: dict[tuple, list[dict]] = {}
        for c in clones:
            key = (c["a"]["file"], c["b"]["file"], c["data"])
            groups.setdefault(key, []).append(c)
        lines_of = {n: tl for n, tl in zip(names, token_lines)}
        for (fa_name, fb_name, data), group in sorted(groups.items(), key=lambda kv: (kv[0][2], -max(c["tokens"] for c in kv[1]))):
            a_cov: set[int] = set()
            b_cov: set[int] = set()
            for c in group:
                a_cov |= lines_of[fa_name] & set(range(c["a"]["start"], c["a"]["end"] + 1))
                b_cov |= lines_of[fb_name] & set(range(c["b"]["start"], c["b"]["end"] + 1))
            biggest = max(group, key=lambda c: c["tokens"])
            a, b = biggest["a"], biggest["b"]
            nlines = min(len(a_cov), len(b_cov)) if fa_name != fb_name else len(a_cov | b_cov) // 2
            blocks = f" ({len(group)} blok)" if len(group) > 1 else ""
            same = "aynı dosya içinde" if fa_name == fb_name else f"{fa_name} ile {fb_name} arasında"
            where = f"En büyük blok: {a['file']}:{a['start']}-{a['end']} ↔ {b['file']}:{b['start']}-{b['end']}"
            if data:
                title = f"Veri/yapılandırma tablosu tekrarı: {same} {nlines} satır{blocks}"
                message = (f"{where}. Bloklar aynı yapıda veri tanımları içeriyor (çalıştırılabilir kod yok); kod "
                           "tekrarı yüzdesine dahil edilmez. Tablolar bir kaynaktan üretiliyorsa veya ortak bir "
                           "şablona dönüştürülebiliyorsa birleştirilmesi değerlendirilebilir.")
                severity = "info"
            else:
                title = f"Kod tekrarı: {same} {nlines} satır{blocks}"
                message = f"{where} ({biggest['tokens']} token). Bloklar aynı/benzer kod içeriyor."
                severity = "medium" if nlines >= 30 else "low"
            related = [Location(file=c["b"]["file"], line=c["b"]["start"], end_line=c["b"]["end"],
                                note=f"tekrar eden blok ({c['a']['file']}:{c['a']['start']}-{c['a']['end']})")
                       for c in group[:10]]
            out.findings.append(self.finding(
                rule_id="esqa:duplication", title=title, message=message,
                file=a["file"], line=a["start"], end_line=a["end"],
                severity=severity, kind="duplication",
                cwe=[1041], recommendation=advice_for("duplication"), confidence=Confidence.HIGH,
                related=related,
                extra={"blocks": len(group), "duplicated_lines": nlines, "data": data,
                       "largest": biggest, "clones": group[:20]},
            ))
        per_file = [{"file": f, "duplicated_lines": len(v)} for f, v in sorted(dup_lines.items(), key=lambda kv: -len(kv[1]))]
        out.metrics = {"clones": clones[:500], "clone_count": sum(1 for c in clones if not c["data"]),
                       "data_clone_count": sum(1 for c in clones if c["data"]),
                       "duplicated_lines": total_dup, "data_table_duplicated_lines": total_data,
                       "code_lines": code_lines, "duplication_pct": pct, "per_file": per_file,
                       "min_tokens": win, "normalized": normalize}
        return out
