"""The compiled view of a source file: code in preprocessor branches the build does not compile is blanked.

Text-level tools (lizard, semgrep) read ``#if X ... #else ... #endif`` as if both sides were code. A configuration
switch then doubles a function's complexity or hides a pattern from semgrep's parser. Blanking the lines libclang
skipped, and the conditional directives of such a file (lizard counts ``#if``/``#elif`` as decisions), gives them
what the compiler sees, with every line number unchanged."""
from __future__ import annotations

import logging
import re

_CONDITIONAL = re.compile(r"^\s*#\s*(if|ifdef|ifndef|elif|elifdef|elifndef|else|endif)\b")

log = logging.getLogger(__name__)


def blank_inactive(text: str, ranges: list[tuple[int, int]] | None) -> str:
    """Empty the lines strictly between each skipped range's directive lines and every conditional directive line
    of the file; newlines are kept (a continued directive keeps its continuation lines, which hold no code)."""
    if not ranges:
        return text
    lines = text.splitlines(keepends=True)
    drop = {i for a, b in ranges for i in range(max(a, 0), min(b - 1, len(lines)))}   # 0-based of lines a+1..b-1
    drop.update(i for i, line in enumerate(lines) if _CONDITIONAL.match(line))
    for idx in drop:
        line = lines[idx]
        lines[idx] = "\r\n" if line.endswith("\r\n") else ("\n" if line.endswith("\n") else "")
    return "".join(lines)


def inactive_ranges(ctx) -> dict[str, list[tuple[int, int]]]:
    """Skipped ranges per project-relative file from the shared code model ({} when it cannot be built)."""
    p = ctx.project
    if not p.config.is_enabled("architecture"):
        return {}
    try:
        from .codemodel import get_code_model
        return dict(getattr(get_code_model(ctx), "inactive_lines", {}) or {})
    except Exception as exc:  # libclang missing or the model failed: analyse the text as it is
        log.debug("inactive ranges unavailable: %s", exc)
        return {}
