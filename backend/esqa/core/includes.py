"""Include reachability under the analysed preprocessor configuration.

cppcheck (simplecpp) loads every header named by an ``#include`` in *any* branch of a conditional, although it then
checks only the configuration given with ``-D``. In multi-target code bases a dispatcher header such as

    #if CONFIG_MACH_STM32F0
    #include "stm32f0xx.h"
    #elif CONFIG_MACH_STM32H7
    #include "stm32h7xx.h"
    ...

pulls in the register headers of every device family (hundreds of MB of tokens per translation unit) when all their
directories are on the include path: several GB of memory per cppcheck worker for headers the analysed configuration
never uses. This module evaluates the conditionals the way the analysed configuration does (configured defines plus
the ``#define``s met on the way, unknown macros are 0) and reports which include directories an active ``#include``
actually resolves through, so the others can be left off the include path without changing what is analysed.

It also estimates the text a tool that loads every branch would read per translation unit (memory planning).
Evaluation is conservative: a condition it cannot evaluate keeps its branch active, and a computed include it cannot
resolve disables the pruning altogether.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

_DIRECTIVE = re.compile(r"^[ \t]*#[ \t]*(\w+)[ \t]*(.*)$")
_INCLUDE_ARG = re.compile(r'^\s*(?:"([^"]+)"|<([^>]+)>)')
_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.S)
_LINE_COMMENT = re.compile(r"//[^\n]*")
_MAX_DEPTH = 60
_FUNC = object()   # marker: function-like macro


class _Unknown(Exception):
    pass


@dataclass
class _Parsed:
    directives: list[tuple[str, str]]
    size: int
    guard: str | None = None
    once: bool = False


@dataclass
class ActiveIncludes:
    used_dirs: set[str] = field(default_factory=set)
    exact: bool = True                      # False: a computed include could not be resolved, keep every directory
    reason: str = ""
    max_load_bytes: int = 0                 # largest per-TU text a load-every-branch preprocessor reads
    heavy_unit: str | None = None
    active_files: set[Path] = field(default_factory=set)   # every file an active #include reaches


def _strip_comments(text: str) -> str:
    text = _BLOCK_COMMENT.sub(lambda m: "\n" * m.group(0).count("\n"), text)
    return _LINE_COMMENT.sub("", text)


def _parse_file(path: Path) -> _Parsed:
    try:
        raw = path.read_bytes()
    except OSError:
        return _Parsed([], 0)
    text = raw.decode("utf-8", errors="replace")
    if "#" not in text:
        return _Parsed([], len(raw))
    text = _strip_comments(text.replace("\\\r\n", "").replace("\\\n", ""))
    dirs: list[tuple[str, str]] = []
    for line in text.splitlines():
        if "#" not in line:
            continue
        m = _DIRECTIVE.match(line)
        if m:
            kind = m.group(1)
            if kind in ("if", "ifdef", "ifndef", "elif", "else", "endif", "define", "undef", "include",
                        "include_next", "import", "pragma", "elifdef", "elifndef"):
                dirs.append((kind, m.group(2).strip()))
    parsed = _Parsed(dirs, len(raw))
    parsed.once = any(k == "pragma" and a.split()[:1] == ["once"] for k, a in dirs)
    # classic include guard: #ifndef G / #define G ... #endif enclosing the whole file
    if len(dirs) >= 3 and dirs[0][0] == "ifndef" and dirs[1][0] == "define" and dirs[-1][0] == "endif":
        g = dirs[0][1].split()[0] if dirs[0][1] else ""
        if g and dirs[1][1].split()[:1] == [g]:
            depth = 0
            for i, (k, _) in enumerate(dirs):
                depth += k in ("if", "ifdef", "ifndef")
                depth -= k == "endif"
                if depth == 0 and i < len(dirs) - 1:
                    break
            else:
                parsed.guard = g
    return parsed


# ------------------------------------------------------------------ expressions
_TOKEN = re.compile(r"\s*(?:(0[xX][0-9a-fA-F]+|0[bB][01]+|\d+)[uUlL]*|('(?:\\.|[^'\\])')|([A-Za-z_]\w*)"
                    r"|(\|\||&&|==|!=|<=|>=|<<|>>|[-+*/%<>!~&|^?:(),]))")
_BINARY = {
    "||": 1, "&&": 2, "|": 3, "^": 4, "&": 5, "==": 6, "!=": 6, "<": 7, ">": 7, "<=": 7, ">=": 7,
    "<<": 8, ">>": 8, "+": 9, "-": 9, "*": 10, "/": 10, "%": 10,
}
_MASK = (1 << 64) - 1


def _signed(v: int) -> int:
    v &= _MASK
    return v - (1 << 64) if v >> 63 else v


def _tokens(expr: str) -> list[str]:
    out, pos = [], 0
    expr = expr.strip()
    while pos < len(expr):
        m = _TOKEN.match(expr, pos)
        if not m or m.end() == pos:
            raise _Unknown(expr[pos:pos + 20])
        pos = m.end()
        if m.group(1):
            t = m.group(1)
            out.append(str(int(t, 0) if not (t.startswith("0") and len(t) > 1 and t[1].isdigit()) else int(t, 8)))
        elif m.group(2):
            body = m.group(2)[1:-1]
            esc = {"n": 10, "t": 9, "r": 13, "0": 0, "\\": 92, "'": 39}
            out.append(str(esc.get(body[1], 0) if body.startswith("\\") else ord(body[0])))
        else:
            out.append(m.group(3) or m.group(4))
    return out


def _expand(tokens: list[str], macros: dict, depth: int = 0) -> list[str]:
    if depth > 16:
        raise _Unknown("macro recursion")
    out: list[str] = []
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t == "defined":
            if i + 1 < len(tokens) and tokens[i + 1] == "(":
                if i + 3 >= len(tokens) or tokens[i + 3] != ")":
                    raise _Unknown("defined")
                name, i = tokens[i + 2], i + 4
            elif i + 1 < len(tokens):
                name, i = tokens[i + 1], i + 2
            else:
                raise _Unknown("defined")
            out.append("1" if name in macros else "0")
            continue
        if t in ("__has_include", "__has_include_next", "__has_attribute", "__has_builtin", "__has_feature"):
            raise _Unknown(t)
        if t[0].isalpha() or t[0] == "_":
            if t in macros:
                val = macros[t]
                if val is _FUNC:
                    raise _Unknown(f"function-like macro {t}")
                out.extend(_expand(_tokens(val) if val else [], {k: v for k, v in macros.items() if k != t}, depth + 1))
            else:
                out.append("1" if t == "true" else "0")    # C: identifiers left after expansion are 0
            i += 1
            continue
        out.append(t)
        i += 1
    return out


def _evaluate(expr: str, macros: dict) -> bool:
    toks = _expand(_tokens(expr), macros)
    if not toks:
        raise _Unknown("empty")
    pos = 0

    def peek():
        return toks[pos] if pos < len(toks) else None

    def take():
        nonlocal pos
        if pos >= len(toks):
            raise _Unknown("truncated")
        pos += 1
        return toks[pos - 1]

    def unary() -> int:
        t = take()
        if t == "(":
            v = ternary()
            if take() != ")":
                raise _Unknown(")")
            return v
        if t == "!":
            return int(not unary())
        if t == "~":
            return _signed(~unary())
        if t == "-":
            return _signed(-unary())
        if t == "+":
            return unary()
        if t.isdigit():
            return _signed(int(t))
        raise _Unknown(t)

    def binary(min_prec: int) -> int:
        lhs = unary()
        while (op := peek()) in _BINARY and _BINARY[op] >= min_prec:
            take()
            rhs = binary(_BINARY[op] + 1)
            if op == "||":
                lhs = int(bool(lhs) or bool(rhs))
            elif op == "&&":
                lhs = int(bool(lhs) and bool(rhs))
            elif op in ("/", "%"):
                if rhs == 0:
                    raise _Unknown("division by zero")
                q = abs(lhs) // abs(rhs) * (1 if (lhs >= 0) == (rhs >= 0) else -1)
                lhs = q if op == "/" else lhs - q * rhs
            elif op in ("<<", ">>"):
                if not 0 <= rhs < 64:
                    raise _Unknown("shift")
                lhs = _signed(lhs << rhs) if op == "<<" else lhs >> rhs
            else:
                lhs = _signed({
                    "|": lambda a, b: a | b, "^": lambda a, b: a ^ b, "&": lambda a, b: a & b,
                    "==": lambda a, b: int(a == b), "!=": lambda a, b: int(a != b), "<": lambda a, b: int(a < b),
                    ">": lambda a, b: int(a > b), "<=": lambda a, b: int(a <= b), ">=": lambda a, b: int(a >= b),
                    "+": lambda a, b: a + b, "-": lambda a, b: a - b, "*": lambda a, b: a * b,
                }[op](lhs, rhs))
        return lhs

    def ternary() -> int:
        cond = binary(1)
        if peek() == "?":
            take()
            a = ternary()
            if take() != ":":
                raise _Unknown(":")
            b = ternary()
            return a if cond else b
        return cond

    value = ternary()
    if pos != len(toks):
        raise _Unknown("trailing tokens")
    return bool(value)


def _define(arg: str, macros: dict) -> None:
    m = re.match(r"([A-Za-z_]\w*)(\()?\s*(.*)$", arg)
    if not m:
        return
    macros[m.group(1)] = _FUNC if m.group(2) else m.group(3).strip()


def parse_defines(defines: list[str]) -> dict:
    macros: dict = {}
    for d in defines:
        name, _, val = d.partition("=")
        name = name.strip()
        if "(" in name:
            macros[name.split("(", 1)[0]] = _FUNC
        elif name:
            macros[name] = val.strip() if "=" in d else "1"
    return macros


# ------------------------------------------------------------------ scanner
class IncludeScanner:
    def __init__(self, include_dirs: list[str], defines: list[str]):
        self.dirs = [Path(d) for d in include_dirs]
        self.base_macros = parse_defines(defines)
        self._parsed: dict[Path, _Parsed] = {}
        self._resolved: dict[tuple, tuple[Path, str | None] | None] = {}
        self._closure: dict[Path, frozenset[Path]] = {}

    def parsed(self, path: Path) -> _Parsed:
        p = self._parsed.get(path)
        if p is None:
            p = self._parsed[path] = _parse_file(path)
        return p

    def resolve(self, name: str, quoted: bool, includer: Path, next_after: str | None = None):
        key = (name, quoted, includer.parent if quoted else None, next_after)
        if key in self._resolved:
            return self._resolved[key]
        hit = None
        if quoted and next_after is None:
            cand = includer.parent / name
            if cand.is_file():
                hit = (cand, None)
        if hit is None:
            dirs = self.dirs
            if next_after is not None:
                idx = next((i for i, d in enumerate(dirs) if str(d) == next_after), -1)
                dirs = dirs[idx + 1:]
            for d in dirs:
                cand = d / name
                if cand.is_file():
                    hit = (cand, str(d))
                    break
        self._resolved[key] = hit
        return hit

    def _include_target(self, arg: str, macros: dict) -> tuple[str, bool]:
        m = _INCLUDE_ARG.match(arg)
        if not m:
            # computed include: #include HEADER where HEADER expands to "x.h" or <x.h>
            name = arg.split()[0] if arg else ""
            val = macros.get(name)
            if isinstance(val, str):
                m = _INCLUDE_ARG.match(val)
            if not m:
                raise _Unknown(f"computed include {arg}")
        return (m.group(1), True) if m.group(1) is not None else (m.group(2), False)

    def scan_unit(self, source: Path, result: ActiveIncludes) -> None:
        macros = dict(self.base_macros)
        once: set[Path] = set()
        self._visit(source, macros, once, result, 0, None)

    def _visit(self, path: Path, macros: dict, once: set, result: ActiveIncludes, depth: int, via: str | None) -> None:
        parsed = self.parsed(path)
        if depth > _MAX_DEPTH or (parsed.once and path in once) or (parsed.guard and parsed.guard in macros):
            return
        once.add(path)
        result.active_files.add(path)
        stack: list[list] = []     # [parent_active, active, done]
        active = True
        for kind, arg in parsed.directives:
            if kind in ("if", "ifdef", "ifndef"):
                if not active:
                    stack.append([False, False, True])
                else:
                    v = self._cond(kind, arg, macros)
                    stack.append([True, v is not False, v is True])
            elif kind in ("elif", "elifdef", "elifndef"):
                if not stack:
                    continue
                fr = stack[-1]
                if not fr[0] or fr[2]:
                    fr[1] = False
                else:
                    v = self._cond({"elif": "if", "elifdef": "ifdef", "elifndef": "ifndef"}[kind], arg, macros)
                    fr[1], fr[2] = v is not False, v is True
            elif kind == "else":
                if stack:
                    fr = stack[-1]
                    fr[1], fr[2] = fr[0] and not fr[2], True
            elif kind == "endif":
                if stack:
                    stack.pop()
            elif not active:
                pass
            elif kind == "define":
                _define(arg, macros)
            elif kind == "undef":
                macros.pop(arg.split()[0] if arg else "", None)
            elif kind in ("include", "import", "include_next"):
                try:
                    name, quoted = self._include_target(arg, macros)
                except _Unknown as exc:
                    result.exact = False
                    result.reason = f"{path.name}: {exc}"
                    continue
                hit = self.resolve(name, quoted, path, via if kind == "include_next" else None)
                if hit:
                    target, d = hit
                    if d:
                        result.used_dirs.add(d)
                    self._visit(target, macros, once, result, depth + 1, d or via)
            active = all(fr[1] for fr in stack)

    @staticmethod
    def _cond(kind: str, arg: str, macros: dict) -> bool | None:
        if kind == "ifdef":
            return (arg.split()[0] in macros) if arg else None
        if kind == "ifndef":
            return (arg.split()[0] not in macros) if arg else None
        try:
            return _evaluate(arg, macros)
        except (_Unknown, RecursionError, ValueError, IndexError):
            return None

    # every-branch load estimate (what simplecpp reads for one translation unit)
    def load_closure(self, path: Path) -> frozenset[Path]:
        done = self._closure.get(path)
        if done is not None:
            return done
        seen: set[Path] = set()
        stack = [path]
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            for kind, arg in self.parsed(cur).directives:
                if kind not in ("include", "include_next", "import"):
                    continue
                m = _INCLUDE_ARG.match(arg)
                if not m:
                    continue
                hit = self.resolve(m.group(1) or m.group(2), m.group(1) is not None, cur)
                if hit and hit[0] not in seen:
                    stack.append(hit[0])
        out = frozenset(seen)
        self._closure[path] = out
        return out


def active_include_dirs(sources: list[Path], include_dirs: list[str], defines: list[str],
                        estimate: bool = True) -> ActiveIncludes:
    """Include directories reached by active ``#include``s of ``sources`` (see module docstring)."""
    scanner = IncludeScanner(include_dirs, defines)
    result = ActiveIncludes()
    for src in sources:
        scanner.scan_unit(src, result)
    if estimate:
        pruned = IncludeScanner([d for d in include_dirs if d in result.used_dirs] if result.exact else include_dirs, [])
        pruned._parsed = scanner._parsed
        for src in sources:
            total = sum(pruned.parsed(f).size for f in pruned.load_closure(src))
            if total > result.max_load_bytes:
                result.max_load_bytes, result.heavy_unit = total, str(src)
    return result


def max_unit_load(sources: list[Path], include_dirs: list[str]) -> tuple[int, Path | None]:
    """Largest text a load-every-branch preprocessor reads for one of ``sources`` with this include path."""
    scanner = IncludeScanner(include_dirs, [])
    best, unit = 0, None
    for src in sources:
        total = sum(scanner.parsed(f).size for f in scanner.load_closure(src))
        if total > best:
            best, unit = total, src
    return best, unit


def build_overlay(include_dirs: list[str], reach: ActiveIncludes, sources: list[Path], overlay_root: Path,
                  min_saving: int = 1 << 20) -> tuple[list[str], int]:
    """Replace include directories holding headers that only inactive branches name by a mirror of their active files.

    A device pack keeps every part header of a family in one directory (stm32f4xx.h dispatches to ~25 of them), so
    leaving directories off the path does not help there. The mirror (``overlay_root`` + absolute path, symbolic
    links) holds every active file, so relative includes between active headers still resolve, while the
    inactive ones are missing. Returns the new directory list and the bytes no longer loaded per unit (estimate).
    Findings reported under ``overlay_root`` must be mapped back by stripping the prefix.
    """
    scanner = IncludeScanner(include_dirs, [])
    loaded: set[Path] = set()
    for src in sources:
        loaded |= scanner.load_closure(src)
    hidden_by_dir: dict[str, int] = {}
    for f in loaded - reach.active_files:
        for d in include_dirs:
            if str(f).startswith(d.rstrip("/") + "/"):
                hidden_by_dir[d] = hidden_by_dir.get(d, 0) + scanner.parsed(f).size
                break
    targets = {d for d, n in hidden_by_dir.items() if n >= min_saving}
    if not targets:
        return include_dirs, 0
    if overlay_root.exists():
        import shutil

        shutil.rmtree(overlay_root)
    try:
        for f in reach.active_files:
            if f in sources:
                continue
            link = overlay_root / str(f.resolve()).lstrip("/")
            link.parent.mkdir(parents=True, exist_ok=True)
            if not link.exists():
                link.symlink_to(f.resolve())
        for d in targets:
            (overlay_root / str(Path(d).resolve()).lstrip("/")).mkdir(parents=True, exist_ok=True)
    except OSError:
        return include_dirs, 0
    new = [str(overlay_root / str(Path(d).resolve()).lstrip("/")) if d in targets else d for d in include_dirs]
    return new, sum(hidden_by_dir[d] for d in targets)


def available_memory_bytes() -> int | None:
    """MemAvailable (Linux), honouring a cgroup memory limit when one is set."""
    avail = None
    try:
        with open("/proc/meminfo", encoding="ascii") as fh:
            for line in fh:
                if line.startswith("MemAvailable:"):
                    avail = int(line.split()[1]) * 1024
                    break
    except OSError:
        return None
    for limit_file, usage_file in (("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory.current"),
                                   ("/sys/fs/cgroup/memory/memory.limit_in_bytes",
                                    "/sys/fs/cgroup/memory/memory.usage_in_bytes")):
        try:
            limit = open(limit_file, encoding="ascii").read().strip()
            usage = int(open(usage_file, encoding="ascii").read().strip())
        except (OSError, ValueError):
            continue
        if limit.isdigit() and int(limit) < (1 << 60):
            room = max(0, int(limit) - usage)
            avail = room if avail is None else min(avail, room)
        break
    return avail


def human_bytes(n: float) -> str:
    if n < 1024 ** 2:
        return f"{n / 1024:.0f} KB"
    if n < 1024 ** 3:
        return f"{n / 1024 ** 2:.0f} MB"
    return f"{n / 1024 ** 3:.1f} GB"
