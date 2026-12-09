"""Allow-lists for tool arguments that come from ``esqa.yml``.

The configuration file lives in the analysed repository, so anyone who can push
a branch controls it. Arguments that make a tool load or execute code
(``gcc -fplugin=``, ``-wrapper``, ``-specs=``, ``cppcheck --addon=script.py``)
or write files outside the work directory must therefore never be passed
through. Options are accepted only when they match an explicit allow-list;
everything else is dropped and reported in the analyzer's notes.

The project build itself (``build.command``) is governed separately by the
server's ``ESQA_BUILD_POLICY``.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

# -W<warning>, -Wno-<warning>, -W<warning>=<n>; but not -Wl, / -Wa, / -Wp, (options for the linker,
# assembler and preprocessor, which can carry -fplugin, -specs or arbitrary files).
_GCC_WARNING = re.compile(r"^-W(?![lap],)[A-Za-z0-9][A-Za-z0-9_+\-.=]*$")
_GCC_EXACT = {"-pedantic", "-pedantic-errors", "-w"}

# cppcheck: analysis tuning only. Addons are Python scripts, so only the ones shipped with cppcheck are allowed,
# and only by name (a name is resolved in cppcheck's own addons directory).
_CPPCHECK_EXACT = {"--inconclusive", "--force", "--inline-suppr", "--check-library", "--enable-checkers"}
_CPPCHECK_PREFIX = ("--enable=", "--disable=", "--suppress=", "--std=", "--platform=", "--max-configs=",
                    "--check-level=", "--max-ctu-depth=", "--library=", "--language=", "--suppressions-list=",
                    "--include=", "-D", "-U", "-I")
_CPPCHECK_ADDONS = {"cert", "threadsafety", "y2038", "naming", "findcasts", "misc"}
_SAFE_VALUE = re.compile(r"^[^\s;|&`$<>]*$")


def _split(values: Iterable[object]) -> list[str]:
    return [str(v).strip() for v in values if str(v).strip()]


def gcc_warning_args(values: Iterable[object]) -> tuple[list[str], list[str]]:
    """Return (accepted, rejected) for ``analyzers.gcc.options.extra_warnings``."""
    ok, bad = [], []
    for a in _split(values):
        (ok if a in _GCC_EXACT or _GCC_WARNING.match(a) else bad).append(a)
    return ok, bad


def cppcheck_args(values: Iterable[object]) -> tuple[list[str], list[str]]:
    """Return (accepted, rejected) for ``analyzers.cppcheck.options.extra_args``."""
    ok, bad = [], []
    for a in _split(values):
        if a in _CPPCHECK_EXACT:
            ok.append(a)
        elif a.startswith("--addon="):
            (ok if a.split("=", 1)[1] in _CPPCHECK_ADDONS else bad).append(a)
        elif a.startswith(_CPPCHECK_PREFIX) and _SAFE_VALUE.match(a):
            ok.append(a)
        else:
            bad.append(a)
    return ok, bad


def rejected_note(option: str, rejected: list[str]) -> str:
    return (f"{option}: güvenlik politikası gereği yok sayılan argümanlar: {', '.join(rejected)} "
            "(yalnızca izin listesindeki analiz seçenekleri kullanılır; bkz. docs/04-teknik-mimari.md)")
