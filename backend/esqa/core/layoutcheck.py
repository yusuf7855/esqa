"""Compiler-accurate check of a reported buffer overrun in a memcpy-like call.

cppcheck computes ``sizeof`` of some types itself and gets it wrong for a struct whose anonymous union holds an
anonymous struct (cppcheck 2.22 counts the members of the union as if they followed each other). It then reports
``memcpy(dst, src8, sizeof(T))`` with an 8-byte ``T`` as an overrun of ``src8`` - a critical finding. The layout
clang computes for the target is the compiler's, so when the copied size and the size of the named buffer are both
compile-time constants and the size fits, the report is disproved. Everything else (non-constant sizes, pointers
to objects of unknown size, other functions) is left to the reporting tool.
"""

from __future__ import annotations

from .codemodel import HAVE_LIBCLANG, clang_args
from .project import Project

if HAVE_LIBCLANG:  # pragma: no branch
    import clang.cindex as ci

    _CK = ci.CursorKind

# function -> index of the size argument; every pointer argument before it is a buffer
_SIZED_CALLS = {"memcpy": 2, "memmove": 2, "memset": 2, "memcmp": 2, "__builtin_memcpy": 2, "__builtin_memmove": 2,
                "__builtin_memset": 2, "__builtin___memcpy_chk": 2, "__builtin___memmove_chk": 2,
                "__builtin___memset_chk": 2}


def _strip(cur):
    while cur is not None and cur.kind in (_CK.UNEXPOSED_EXPR, _CK.PAREN_EXPR, _CK.CSTYLE_CAST_EXPR):
        ch = list(cur.get_children())
        if not ch:
            break
        cur = ch[-1]
    return cur


def _text(cur) -> str:
    return "".join(t.spelling for t in cur.get_tokens())


def _constant_size(cur) -> int | None:
    """Value of a size argument that is 'sizeof(type)', 'sizeof expr' or an integer literal."""
    cur = _strip(cur)
    if cur.kind == _CK.INTEGER_LITERAL:
        toks = [t.spelling for t in cur.get_tokens()]
        try:
            return int(toks[0].rstrip("uUlL"), 0) if toks else None
        except ValueError:
            return None
    if cur.kind == _CK.CXX_UNARY_EXPR:
        toks = [t.spelling for t in cur.get_tokens()]
        if not toks or toks[0] != "sizeof":
            return None
        ch = list(cur.get_children())
        if len(ch) != 1:
            return None
        node = ch[0]
        size = node.referenced.type.get_size() if node.kind == _CK.TYPE_REF and node.referenced else node.type.get_size()
        return size if size > 0 else None
    return None


def _object_size(cur) -> int | None:
    """Size of the object a buffer argument designates: an array, or '&object'."""
    cur = _strip(cur)
    if cur.kind == _CK.UNARY_OPERATOR:
        toks = [t.spelling for t in cur.get_tokens()]
        ch = list(cur.get_children())
        if toks and toks[0] == "&" and len(ch) == 1:
            size = _strip(ch[0]).type.get_size()
            return size if size > 0 else None
        return None
    if cur.kind in (_CK.DECL_REF_EXPR, _CK.MEMBER_REF_EXPR) and cur.type.kind == ci.TypeKind.CONSTANTARRAY:
        size = cur.type.get_size()
        return size if size > 0 else None
    return None


class LayoutChecker:
    """Parses each file once (with the project's flags) and answers overrun questions about its calls."""

    def __init__(self, project: Project):
        self.project = project
        self._units: dict[str, object] = {}
        self._implicit: dict[str, frozenset[int] | None] = {}

    def implicit_declaration_lines(self, rel: str) -> frozenset[int] | None:
        """Lines of *rel* where clang, with the project's flags and the toolchain's system headers, reports an
        implicitly declared function. None when the unit does not parse cleanly (a missing header would hide
        declarations, so absence of the diagnostic proves nothing). Only the line numbers are kept, not the AST."""
        if not HAVE_LIBCLANG:
            return None
        if rel not in self._implicit:
            lines: frozenset[int] | None = None
            try:
                # clang_args silences warnings (-Wno-everything); turn this one back on after it
                args = [*clang_args(self.project, rel), "-Wimplicit-function-declaration"]
                tu = ci.Index.create().parse(str(self.project.root / rel), args=args)
                implicit = set()
                clean = True
                for d in tu.diagnostics:
                    if d.option == "-Wimplicit-function-declaration" or "implicit declaration" in d.spelling \
                            or "undeclared function" in d.spelling:
                        if d.location.file is not None and self.project.rel(str(d.location.file.name)) == rel:
                            implicit.add(d.location.line)
                    elif d.severity >= ci.Diagnostic.Error:
                        clean = False
                lines = frozenset(implicit) if clean else None
                del tu
            except Exception:  # noqa: BLE001 - libclang raises its own error types
                lines = None
            self._implicit[rel] = lines
        return self._implicit[rel]

    def call_is_declared(self, rel: str, line: int) -> bool:
        """True when clang parsed *rel* cleanly and reports no implicitly declared function on *line*."""
        lines = self.implicit_declaration_lines(rel)
        return lines is not None and line not in lines

    def _unit(self, rel: str):
        if rel not in self._units:
            tu = None
            try:
                tu = ci.Index.create().parse(str(self.project.root / rel), args=clang_args(self.project, rel))
                if any(d.severity >= ci.Diagnostic.Error for d in tu.diagnostics):
                    tu = None     # sizes of types clang could not complete are not evidence
            except Exception:  # noqa: BLE001 - libclang raises its own error types
                tu = None
            self._units[rel] = tu
        return self._units[rel]

    def copy_fits(self, rel: str, line: int, buffer: str) -> bool:
        """True when a sized memory call on *line* passes *buffer* (as written in the report) and clang's layout
        shows the copied size fits in it. False when that cannot be shown."""
        if not HAVE_LIBCLANG:
            return False
        tu = self._unit(rel)
        if tu is None:
            return False
        want = buffer.replace(" ", "").lstrip("&")
        for cur in tu.cursor.walk_preorder():
            if cur.kind != _CK.CALL_EXPR or cur.location.line != line or cur.location.file is None:
                continue
            if self.project.rel(str(cur.location.file.name)) != rel:
                continue
            size_at = _SIZED_CALLS.get(cur.spelling)
            if size_at is None:
                continue
            args = list(cur.get_arguments())
            if len(args) <= size_at:
                continue
            size = _constant_size(args[size_at])
            if size is None:
                continue
            for arg in args[:size_at]:
                if _text(arg).replace(" ", "").lstrip("&") != want:
                    continue
                obj = _object_size(arg)
                if obj is not None and size <= obj:
                    return True
        return False
