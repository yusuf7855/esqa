"""Tiny C preprocessor helpers: collect object-like ``#define`` macros and
evaluate integer constant expressions (used for stack sizes, heap sizes and
FreeRTOS configuration values)."""

from __future__ import annotations

import ast
import operator
import re
from pathlib import Path

_DEFINE_RE = re.compile(r"^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)(?![\w(])[ \t]*(.*?)$", re.M)
_COMMENT_RE = re.compile(r"/\*.*?\*/|//[^\n]*", re.S)
_CAST_RE = re.compile(
    r"\(\s*(?:const\s+)?(?:unsigned\s+|signed\s+)?(?:u?int(?:8|16|32|64)_t|size_t|uint|int|long|short|char|"
    r"UBaseType_t|BaseType_t|TickType_t|StackType_t|configSTACK_DEPTH_TYPE|uint32|uint16|uint8|u32|u16|u8)\s*\)"
)
_SUFFIX_RE = re.compile(r"\b(0[xX][0-9a-fA-F]+|\d+)(?:[uU][lL]{0,2}|[lL]{1,2}[uU]?)\b")


def strip_comments(text: str) -> str:
    return _COMMENT_RE.sub(lambda m: "\n" * m.group(0).count("\n"), text)


def collect_macros(files: list[Path]) -> dict[str, str]:
    macros: dict[str, str] = {}
    for f in files:
        try:
            text = strip_comments(f.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        text = re.sub(r"\\\n", " ", text)
        for m in _DEFINE_RE.finditer(text):
            name, val = m.group(1), m.group(2).strip()
            if val and name not in macros:
                macros[name] = val
    return macros


_OPS = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.FloorDiv: operator.floordiv,
    ast.Div: operator.floordiv, ast.Mod: operator.mod, ast.LShift: operator.lshift, ast.RShift: operator.rshift,
    ast.BitOr: operator.or_, ast.BitAnd: operator.and_, ast.BitXor: operator.xor,
}


def _eval_node(node: ast.AST) -> int:
    if isinstance(node, ast.Expression):
        return _eval_node(node.body)
    if isinstance(node, ast.Constant) and isinstance(node.value, int):
        return node.value
    if isinstance(node, ast.BinOp) and type(node.op) in _OPS:
        return _OPS[type(node.op)](_eval_node(node.left), _eval_node(node.right))
    if isinstance(node, ast.UnaryOp):
        v = _eval_node(node.operand)
        if isinstance(node.op, ast.USub):
            return -v
        if isinstance(node.op, ast.UAdd):
            return v
        if isinstance(node.op, ast.Invert):
            return ~v
    raise ValueError("unsupported expression")


def eval_int(expr: str, macros: dict[str, str] | None = None, depth: int = 0) -> int | None:
    """Evaluate a C integer constant expression, expanding object-like macros."""
    if expr is None or depth > 25:
        return None
    macros = macros or {}
    e = strip_comments(str(expr)).strip()
    e = _CAST_RE.sub(" ", e)
    e = re.sub(r"\bsizeof\s*\(\s*(?:StackType_t|uint32_t|int32_t|int|long|unsigned\s+long|portSTACK_TYPE)\s*\)", "4", e)
    e = re.sub(r"\bsizeof\s*\(\s*(?:uint16_t|int16_t|short)\s*\)", "2", e)
    e = re.sub(r"\bsizeof\s*\(\s*(?:uint8_t|int8_t|char)\s*\)", "1", e)
    e = re.sub(r"\bsizeof\s*\(\s*(?:uint64_t|int64_t|double|long\s+long)\s*\)", "8", e)

    def repl(m: re.Match) -> str:
        name = m.group(0)
        if name in macros:
            v = eval_int(macros[name], macros, depth + 1)
            if v is not None:
                return str(v)
        return name

    e = re.sub(r"\b[A-Za-z_]\w*\b", repl, e)
    e = _SUFFIX_RE.sub(lambda m: str(int(m.group(1), 0)), e)
    e = e.replace("/", "//").replace("////", "//")
    if re.search(r"[A-Za-z_]", re.sub(r"0[xX][0-9a-fA-F]+", "0", e)):
        return None
    try:
        return int(_eval_node(ast.parse(e, mode="eval")))
    except (ValueError, SyntaxError, ZeroDivisionError, TypeError, RecursionError):
        return None


# --------------------------------------------------------------------------- function-like macros
_FDEFINE_RE = re.compile(r"^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)\(([^)]*)\)[ \t]*(.*?)$", re.M)


def collect_function_macros(files: list[Path]) -> dict[str, tuple[list[str], str]]:
    """name -> (parameters, body) of function-like macros (line continuations joined, first definition wins)."""
    out: dict[str, tuple[list[str], str]] = {}
    for f in files:
        try:
            text = strip_comments(f.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        if "#" not in text:
            continue
        text = re.sub(r"\\\r?\n", " ", text)
        for m in _FDEFINE_RE.finditer(text):
            name = m.group(1)
            if name not in out:
                params = [p.strip() for p in m.group(2).split(",") if p.strip()]
                out[name] = (params, m.group(3).strip())
    return out


def split_args(text: str) -> list[str]:
    """Split a macro / call argument list at top-level commas."""
    args, depth, cur, quote = [], 0, [], ""
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            cur.append(ch)
            if ch == "\\" and i + 1 < len(text):
                cur.append(text[i + 1])
                i += 1
            elif ch == quote:
                quote = ""
        elif ch in "\"'":
            quote = ch
            cur.append(ch)
        elif ch in "([{":
            depth += 1
            cur.append(ch)
        elif ch in ")]}":
            depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    if cur or args:
        args.append("".join(cur).strip())
    return args


def find_calls(text: str, name: str) -> list[tuple[int, int, list[str]]]:
    """(start, end, args) of every ``name(...)`` in text, with balanced parentheses."""
    out = []
    for m in re.finditer(rf"\b{re.escape(name)}\s*\(", text):
        depth, j = 1, m.end()
        while j < len(text) and depth:
            if text[j] == "(":
                depth += 1
            elif text[j] == ")":
                depth -= 1
            j += 1
        if depth == 0:
            out.append((m.start(), j, split_args(text[m.end():j - 1])))
    return out


def _substitute(params: list[str], body: str, args: list[str]) -> str:
    if params and params[-1] == "...":
        fixed = params[:-1]
        mapping = dict(zip(fixed, args))
        mapping["__VA_ARGS__"] = ", ".join(args[len(fixed):])
    else:
        mapping = dict(zip(params, args))
    if not mapping:
        return body
    names = "|".join(re.escape(p) for p in sorted(mapping, key=len, reverse=True))
    body = re.sub(rf"(?<!#)#\s*({names})\b", lambda m: '"' + mapping[m.group(1)].replace('"', '\\"') + '"', body)
    body = re.sub(rf"\b({names})\b", lambda m: mapping[m.group(1)], body)
    return re.sub(r"\s*##\s*", "", body)


def expand_function_macros(text: str, fmacros: dict[str, tuple[list[str], str]], depth: int = 3) -> str:
    """Expand invocations of the given function-like macros (a few levels, no recursion into itself).

    Each expansion keeps the number of newlines of the invocation so that line numbers stay valid.
    """
    for _ in range(depth):
        present = [n for n in fmacros if re.search(rf"\b{re.escape(n)}\s*\(", text)]
        if not present:
            break
        for name in present:
            params, body = fmacros[name]
            calls = find_calls(text, name)
            for start, end, args in reversed(calls):
                if text[max(0, start - 1)] in ".>" or re.match(r"\s*#\s*define", text[text.rfind("\n", 0, start) + 1:start]):
                    continue
                repl = _substitute(params, body, args) + "\n" * text.count("\n", start, end)
                text = text[:start] + repl + text[end:]
    return text
