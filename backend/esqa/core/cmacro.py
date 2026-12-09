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
