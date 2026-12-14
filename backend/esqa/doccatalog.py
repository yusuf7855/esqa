"""Generate the check catalogue of docs/08 from the knowledge base.

The "why it matters" (core.evidence.KIND_WHY) and "what to do" (knowledge.KIND_ADVICE) texts are the
ones the UI shows on a finding; the guide quotes them from here so that the two cannot drift.
Turkish labels come from the UI (frontend/src/lib/format.ts, KIND_TR).

    python -m esqa.doccatalog          # rewrite the block in docs/08
    python -m esqa.doccatalog --check  # exit 1 if the block is stale
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

from .core.evidence import KIND_WHY
from .knowledge import ARCH_KINDS, KIND_ADVICE, MEMORY_KINDS, SECURITY_KINDS

REPO = Path(__file__).resolve().parents[2]
DOC = REPO / "docs" / "08-arayuz-ve-kontroller-rehberi.md"
LABELS = REPO / "frontend" / "src" / "lib" / "format.ts"
BEGIN, END = "<!-- kontrol-katalogu:başla -->", "<!-- kontrol-katalogu:bitir -->"

_GROUPS = [
    ("Güvenlik", lambda k: k in SECURITY_KINDS),
    ("Bellek", lambda k: k in MEMORY_KINDS),
    ("Mimari", lambda k: k in ARCH_KINDS),
    ("Kod kalitesi ve standartlar", lambda k: True),
]


def ui_labels(text: str) -> dict[str, str]:
    """KIND_TR entries of format.ts: `key: "label"` or `"key-x": "label"`."""
    m = re.search(r"KIND_TR[^{]*\{(.*?)\n\};", text, re.S)
    body = m.group(1) if m else ""
    return {k: v for k, v in re.findall(r'^\s*"?([a-z][a-z0-9-]*)"?\s*:\s*"([^"]*)"', body, re.M)}


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render(labels: dict[str, str]) -> str:
    kinds = sorted(set(KIND_WHY) | set(KIND_ADVICE))
    out: list[str] = []
    seen: set[str] = set()
    for title, member in _GROUPS:
        rows = [k for k in kinds if k not in seen and member(k)]
        if not rows:
            continue
        seen.update(rows)
        out += [f"#### {title}", "", "| Bulgu türü | Neden önemli | Ne yapılmalı |", "|---|---|---|"]
        for k in rows:
            name = labels.get(k, k.replace("-", " "))
            why = KIND_WHY.get(k, "–")
            advice = KIND_ADVICE.get(k, "–")
            out.append(f"| **{_cell(name)}** (`{k}`) | {_cell(why)} | {_cell(advice)} |")
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def block(labels: dict[str, str]) -> str:
    return f"{BEGIN}\n\n{render(labels)}\n{END}"


def current(doc: str) -> str | None:
    m = re.search(re.escape(BEGIN) + r".*?" + re.escape(END), doc, re.S)
    return m.group(0) if m else None


def main(argv: list[str]) -> int:
    labels = ui_labels(LABELS.read_text(encoding="utf-8"))
    doc = DOC.read_text(encoding="utf-8")
    old, new = current(doc), block(labels)
    if old is None:
        print(f"{DOC}: {BEGIN} … {END} block not found", file=sys.stderr)
        return 1
    if "--check" in argv:
        if old != new:
            print(f"{DOC}: check catalogue is stale; run python -m esqa.doccatalog", file=sys.stderr)
            return 1
        return 0
    DOC.write_text(doc.replace(old, new), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
