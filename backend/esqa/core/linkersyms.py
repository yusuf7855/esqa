"""Linker-defined section symbols (_sdata, _ebss, _sidata, __data_start__ ...).

Startup code declares them as single objects ('extern uint32_t _sidata;') and walks the memory between two of them.
Path-sensitive analyzers (gcc -fanalyzer, the clang static analyzer's ArrayBound checker) model each symbol as a
4-byte object and report every access past it as out of bounds. The symbol is a section boundary assigned by the
linker, so these reports are false positives; an overflow of any other object is still reported.
"""

from __future__ import annotations

import re
from pathlib import Path

# symbol assignments in GNU ld scripts: "_sdata = .;", "PROVIDE(_estack = ORIGIN(RAM) + LENGTH(RAM));"
_LD_ASSIGN = re.compile(r"(?:^|[;{\s])(?:PROVIDE(?:_HIDDEN)?\s*\(\s*)?([A-Za-z_][\w$]*)\s*=(?!=)", re.M)
# usual names of section-boundary symbols when no linker script is in the tree
_LD_NAME = re.compile(r"^_{1,2}(?:[se]?(?:data|bss|stack|heap|text|rodata|idata|ram|tdata|tbss)|sidata|etext|end|"
                      r"(?:data|bss|stack|heap|text|rodata|ram)_(?:start|end|flash|load|begin|init))_{0,2}$")
_LD_SCRIPT = re.compile(r"\.(ld|lds|lds\.S|ld\.S|ld\.in|x)$", re.I)
# object names quoted in a diagnostic; gcc may use typographic quotes
_QUOTED = re.compile(r"['‘`]([A-Za-z_]\w*)['’]")


def linker_script_symbols(base: Path) -> frozenset[str]:
    """Symbols assigned in the project's linker scripts (read on each call: callers cache it per run)."""
    names: set[str] = set()
    for path in base.rglob("*"):
        if not path.is_file() or not _LD_SCRIPT.search(path.name):
            continue
        rel = path.relative_to(base).as_posix()
        if rel.startswith((".git/", ".esqa/")) or path.stat().st_size > 2_000_000:
            continue
        names.update(_LD_ASSIGN.findall(path.read_text(encoding="utf-8", errors="replace")))
    return frozenset(names)


def is_linker_symbol(name: str, script_symbols: frozenset[str] | set[str]) -> bool:
    return name in script_symbols or bool(_LD_NAME.match(name))


def mentions_linker_symbol(texts: list[str], script_symbols: frozenset[str] | set[str]) -> bool:
    """One of the objects quoted in the diagnostic texts is a linker-defined section symbol."""
    return any(is_linker_symbol(o, script_symbols) for t in texts for o in _QUOTED.findall(t))
