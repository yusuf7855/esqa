"""Semantic code model built from the Clang AST (via libclang).

The model contains function definitions, the direct/indirect call graph,
global (and function-static) variables with every read/write access, the
include graph, and which header declarations every translation unit really
uses. It is built once per run and shared by the architecture, concurrency,
insecure-API and stack analyzers.
"""

from __future__ import annotations

import ctypes
import functools
import os
import re
import sys
import threading
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from .project import Project, target_flags
from .utils import log, run_cmd, which

try:  # pragma: no cover - import guard
    import clang.cindex as ci

    _CK = ci.CursorKind
    HAVE_LIBCLANG = True
except Exception:  # pragma: no cover
    ci = None
    HAVE_LIBCLANG = False

LOCK_ENTER = {
    "vPortEnterCritical", "vTaskSuspendAll", "xQueueSemaphoreTake", "xQueueTakeMutexRecursive",
    "ulPortRaiseBASEPRI", "vPortRaiseBASEPRI", "__disable_irq", "osMutexWait", "osMutexAcquire",
    "osKernelLock", "taskENTER_CRITICAL", "portDISABLE_INTERRUPTS", "xSemaphoreTake", "pthread_mutex_lock",
    "k_mutex_lock", "irq_lock", "__set_BASEPRI_MAX", "tx_mutex_get", "chSysLock", "chMtxLock",
}
LOCK_EXIT = {
    "vPortExitCritical", "xTaskResumeAll", "xQueueGiveMutexRecursive", "vPortSetBASEPRI", "__enable_irq",
    "osMutexRelease", "osKernelUnlock", "osKernelRestoreLock", "taskEXIT_CRITICAL", "portENABLE_INTERRUPTS",
    "xSemaphoreGive", "pthread_mutex_unlock", "k_mutex_unlock", "irq_unlock", "tx_mutex_put", "chSysUnlock",
    "chMtxUnlock",
}
LOCK_EXIT_AFTER_TAKE = {"xQueueGenericSend"}  # xSemaphoreGive expands to this
# xSemaphoreTakeFromISR(s, pxWoken) expands to xQueueReceiveFromISR(s, NULL, pxWoken): a semaphore take only
# when the buffer argument is NULL (a queue receive passes a buffer); xSemaphoreGiveFromISR is xQueueGiveFromISR
LOCK_ENTER_NULL_BUFFER = {"xQueueReceiveFromISR"}
LOCK_EXIT_FROM_ISR = {"xQueueGiveFromISR"}
# library functions whose first argument is written (destination buffers)
DEST_WRITERS = {
    "memcpy", "memmove", "memset", "strcpy", "strncpy", "strcat", "strncat", "sprintf", "snprintf", "vsprintf",
    "vsnprintf", "strlcpy", "strlcat", "gets", "fgets", "read", "sscanf", "__builtin_memcpy", "__builtin_memset",
}

# Compiler builtins that stand for a C library function. Fortified headers (_FORTIFY_SOURCE: macOS SDK, Android
# bionic, some glibc configurations) turn 'strcpy(d, s)' into '__builtin___strcpy_chk(d, s, bos(d))'; GCC and
# clang code also calls '__builtin_memcpy' directly. The call model records the library name, so analyzers that
# look for a function (banned APIs, destination buffers, allocators) see the call however the headers spell it.
_FORTIFIED = re.compile(r"__builtin___(\w+)_chk")
_BUILTIN_LIB = re.compile(
    r"__builtin_((?:mem|str|wcs|stp)\w+|v?s?n?printf|v?f?printf|v?sscanf|v?scanf|gets|fgets|alloca|malloc|calloc|"
    r"realloc|free)")


def library_name(name: str) -> str:
    """Library function a compiler builtin stands for ('__builtin___strcpy_chk' -> 'strcpy'), else the name."""
    m = _FORTIFIED.fullmatch(name) or _BUILTIN_LIB.fullmatch(name)
    return m.group(1) if m else name


@dataclass
class Access:
    var: str  # USR
    function: str  # function key
    file: str
    line: int
    column: int
    kind: str  # read | write | rmw | addr
    protected: bool = False


@dataclass
class CallSite:
    caller: str  # function key
    callee: str  # function name (or <indirect:expr>)
    file: str
    line: int
    column: int
    indirect: bool = False
    arg_funcs: list[str] = field(default_factory=list)
    arg_texts: list[str] = field(default_factory=list)
    targets: list[str] = field(default_factory=list)  # resolved indirect targets
    table_usr: str | None = None  # function pointer table used by an indirect call
    table_field: str | None = None  # struct member called through (``table[i].update()``)
    #: argument index -> integer value, for arguments that are integer constant expressions (enum constants, literals)
    const_args: dict[int, int] = field(default_factory=dict)
    #: argument index -> index of the caller's parameter passed unchanged as that argument
    param_args: dict[int, int] = field(default_factory=dict)
    #: conditions on the caller's parameters under which the call runs: (parameter index, "==" | "!=", value),
    #: from enclosing ``if (param == CONST && ...)`` statements
    guards: list[tuple[int, str, int]] = field(default_factory=list)


@dataclass
class FunctionInfo:
    key: str
    name: str
    file: str
    line: int
    end_line: int
    is_static: bool
    module: str
    third_party: bool = False
    address_taken: bool = False
    calls: list[CallSite] = field(default_factory=list)
    lock_events: list[tuple[int, int, str]] = field(default_factory=list)  # (line, col, enter|exit)
    #: exits that leave the function: a give in a block that ends with ``return`` releases the lock only up to the
    #: end of that block (``if (!ok) { give(m); return; }``). (line, col) of the exit -> end (line, col) of the block
    scoped_exits: dict[tuple[int, int], tuple[int, int]] = field(default_factory=dict)
    accesses: list[Access] = field(default_factory=list)
    #: local variable -> functions whose return value was assigned to it
    local_calls: dict[str, list[str]] = field(default_factory=dict)
    #: returned values: "call:<fn>" or "var:<local>"
    returns: list[str] = field(default_factory=list)


@dataclass
class GlobalVar:
    usr: str
    name: str
    file: str
    line: int
    is_static: bool
    is_volatile: bool
    is_const: bool
    type: str
    size: int
    module: str
    owner_function: str | None = None  # function-static variables
    func_refs: list[str] = field(default_factory=list)  # functions referenced in the initializer
    #: struct member -> functions its initializers assign (designated or positional); a member listed with no
    #: functions is only ever initialised with something else (NULL, a cast constant)
    field_func_refs: dict[str, list[str]] = field(default_factory=dict)
    third_party: bool = False


@dataclass
class IncludeEdge:
    src: str
    line: int
    dst: str


@dataclass
class CodeModel:
    functions: dict[str, FunctionInfo] = field(default_factory=dict)
    globals: dict[str, GlobalVar] = field(default_factory=dict)
    includes: list[IncludeEdge] = field(default_factory=list)
    used_headers: dict[str, dict[str, int]] = field(default_factory=dict)  # tu -> header -> refs
    module_refs: dict[tuple[str, str], int] = field(default_factory=dict)  # (from_module, to_module) -> refs
    parse_errors: list[str] = field(default_factory=list)
    #: source file -> line ranges (first, last) the preprocessor skipped in that file's translation unit
    #: (#if/#ifdef branches not compiled in this configuration)
    inactive_lines: dict[str, list[tuple[int, int]]] = field(default_factory=dict)
    error_units: set[str] = field(default_factory=set)   # translation units clang parsed with errors
    tu_count: int = 0
    lock_held_functions: int = 0  # functions only ever called with a lock held (their accesses count as protected)
    backend: str = "libclang"
    #: sources compile_commands.json lists (empty without a database): call resolution prefers their definitions
    built_sources: frozenset[str] = frozenset()

    def by_name(self, name: str) -> list[FunctionInfo]:
        return [f for f in self.functions.values() if f.name == name]

    @functools.cached_property
    def name_index(self) -> dict[str, list[str]]:
        idx: dict[str, list[str]] = {}
        for k, f in self.functions.items():
            idx.setdefault(f.name, []).append(k)
        return idx

    def resolve(self, caller_file: str, callee: str) -> str | None:
        keys = self.name_index.get(callee, [])
        if not keys:
            return None
        if len(keys) == 1:
            return keys[0]
        for k in keys:  # prefer the static function of the same file
            if self.functions[k].file == caller_file:
                return k
        # several definitions of one name (per board / per platform implementations): the one the build compiles
        # is the one the linker uses (Crazyflie: powerDistribution of power_distribution_quadrotor.c, not _flapper.c)
        in_build = [k for k in keys if self.functions[k].file in self.built_sources]
        if in_build:
            keys = in_build
        for k in keys:
            if not self.functions[k].is_static:
                return k
        return keys[0]

    def call_edges(self) -> list[tuple[str, str, CallSite]]:
        """(caller_key, callee_key_or_external_name, site) including resolved indirect targets."""
        out = []
        for f in self.functions.values():
            for c in f.calls:
                if c.indirect:
                    for t in c.targets:
                        k = self.resolve(f.file, t)
                        out.append((f.key, k or t, c))
                    continue
                k = self.resolve(f.file, c.callee)
                out.append((f.key, k or c.callee, c))
        return out


@functools.lru_cache(maxsize=1)
def clang_resource_include() -> str | None:
    if which("clang"):
        r = run_cmd(["clang", "-print-resource-dir"], timeout=30)
        d = r.stdout.strip()
        if d and os.path.isdir(os.path.join(d, "include")):
            return os.path.join(d, "include")
    for base in ("/usr/lib/llvm-18", "/usr/lib/llvm-17", "/usr/lib/llvm-16", "/usr/lib/llvm-15", "/usr/lib/llvm-14"):
        if os.path.isdir(base + "/lib/clang"):
            for v in sorted(os.listdir(base + "/lib/clang"), reverse=True):
                inc = f"{base}/lib/clang/{v}/include"
                if os.path.isdir(inc):
                    return inc
    return None


def clang_args(project: Project, rel: str) -> list[str]:
    e = project.flags_for(rel)
    args: list[str] = []
    std = [a for a in e.other_flags if a.startswith("-std=")]
    args += std[-1:] or ["-std=gnu11"]
    res = clang_resource_include()
    tc = project.toolchain
    if project.is_embedded_target():
        args.append(f"--target={tc.clang_target}")
        tf = target_flags(e.other_flags, for_clang=True)
        args += tf if any(a.startswith(("-mcpu", "-march")) for a in tf) else target_flags(tc.target_flags, for_clang=True) + tf
    if res:
        args += ["-isystem", res]
    for inc in tc.system_includes:
        if res and "/lib/gcc/" in inc.replace("\\", "/"):
            continue
        args += ["-isystem", inc]
    for d in e.include_dirs:
        args.append(f"-I{d}")
    for d in e.defines:
        args.append(f"-D{d}")
    args += ["-ferror-limit=0", "-Wno-everything"]
    return args


_TRANSPARENT = None


def _transparent_kinds():
    global _TRANSPARENT
    if _TRANSPARENT is None:
        _TRANSPARENT = {_CK.UNEXPOSED_EXPR, _CK.PAREN_EXPR, _CK.CSTYLE_CAST_EXPR}
    return _TRANSPARENT


def _strip(cur):
    """Skip casts, parentheses and implicit conversions around an expression."""
    while cur is not None and cur.kind in (_CK.UNEXPOSED_EXPR, _CK.CSTYLE_CAST_EXPR, _CK.PAREN_EXPR):
        ch = list(cur.get_children())
        if not ch:
            break
        cur = ch[-1]
    return cur


def _called_function(cur) -> str | None:
    cur = _strip(cur)
    if cur is not None and cur.kind == _CK.CALL_EXPR and cur.referenced is not None \
            and cur.referenced.kind == _CK.FUNCTION_DECL:
        return cur.referenced.spelling
    return None


def _is_local_var(ref) -> bool:
    return (ref is not None and ref.kind in (_CK.VAR_DECL, _CK.PARM_DECL)
            and ref.semantic_parent is not None and ref.semantic_parent.kind != _CK.TRANSLATION_UNIT
            and ref.storage_class != ci.StorageClass.STATIC)


_CAPI: dict | None = None
#: CXBinaryOperatorKind values used here (stable since libclang 17, where the entry point appeared). Spelling them
#: through clang_getBinaryOperatorKindSpelling is avoided: an out-of-range kind crashes libclang on Linux.
_BINOPS = {15: "==", 16: "!=", 20: "&&", 22: "="}


def _capi() -> dict:
    """libclang entry points the Python bindings do not wrap (binary operator kind, constant evaluation).
    Empty when this libclang lacks them: then no constants or guards are recorded."""
    global _CAPI
    if _CAPI is None:
        import ctypes

        lib = ci.conf.lib
        try:
            api = {"binop": lib.clang_getCursorBinaryOperatorKind, "eval": lib.clang_Cursor_Evaluate, "kind": lib.clang_EvalResult_getKind,
                   "is_unsigned": lib.clang_EvalResult_isUnsignedInt,
                   "as_unsigned": lib.clang_EvalResult_getAsUnsigned, "as_signed": lib.clang_EvalResult_getAsLongLong,
                   "dispose": lib.clang_EvalResult_dispose}
            api["binop"].argtypes, api["binop"].restype = [ci.Cursor], ctypes.c_int
            api["eval"].argtypes, api["eval"].restype = [ci.Cursor], ctypes.c_void_p
            for n, r in (("kind", ctypes.c_int), ("is_unsigned", ctypes.c_uint), ("as_unsigned", ctypes.c_ulonglong),
                         ("as_signed", ctypes.c_longlong)):
                api[n].argtypes, api[n].restype = [ctypes.c_void_p], r
            api["dispose"].argtypes, api["dispose"].restype = [ctypes.c_void_p], None
        except (AttributeError, TypeError):
            api = {}
        _CAPI = api
    return _CAPI


def _int_constant(cur) -> int | None:
    """Value of an integer constant expression (enum constant, literal, constant arithmetic), else None."""
    cur = _strip(cur)
    if cur is None:
        return None
    if cur.kind == _CK.DECL_REF_EXPR:
        ref = cur.referenced
        if ref is not None and ref.kind == _CK.ENUM_CONSTANT_DECL:
            return ref.enum_value
        return None
    if cur.kind not in (_CK.INTEGER_LITERAL, _CK.BINARY_OPERATOR, _CK.UNARY_OPERATOR, _CK.CHARACTER_LITERAL):
        return None
    api = _capi()
    if not api:
        return None
    res = api["eval"](cur)
    if not res:
        return None
    try:
        if api["kind"](res) != 1:  # CXEval_Int
            return None
        return int(api["as_unsigned"](res)) if api["is_unsigned"](res) else int(api["as_signed"](res))
    finally:
        api["dispose"](res)


def _is_null(cur) -> bool:
    """A null pointer constant: 0, NULL, ((void *)0)."""
    c = cur
    while c is not None and c.kind in (_CK.UNEXPOSED_EXPR, _CK.PAREN_EXPR, _CK.CSTYLE_CAST_EXPR):
        kids = list(c.get_children())
        c = kids[-1] if kids else None
    if c is None:
        return False
    if c.kind == _CK.GNU_NULL_EXPR or c.kind == _CK.CXX_NULL_PTR_LITERAL_EXPR:
        return True
    return c.kind == _CK.INTEGER_LITERAL and _int_constant(c) == 0


def _binop(cur) -> str | None:
    api = _capi()
    return _BINOPS.get(api["binop"](cur)) if api else None


def _param_index(cur, params: dict[str, int]) -> int | None:
    cur = _strip(cur)
    if cur is not None and cur.kind == _CK.DECL_REF_EXPR and cur.referenced is not None \
            and cur.referenced.kind == _CK.PARM_DECL:
        return params.get(cur.referenced.get_usr() or cur.referenced.spelling)
    return None


def _param_conditions(cond, params: dict[str, int]) -> list[tuple[int, str, int]] | None:
    """``p == C``, ``p != C`` and their ``&&`` conjunctions over parameters; None when the condition has another
    form (a disjunction, a call, ...). Conjuncts about anything else are left out: they only narrow the branch."""
    cond = _strip(cond)
    if cond is None or cond.kind != _CK.BINARY_OPERATOR:
        return []
    op = _binop(cond)
    ch = list(cond.get_children())
    if len(ch) != 2:
        return []
    if op == "&&":
        out = []
        for c in ch:
            sub = _param_conditions(c, params)
            out += sub or []
        return out
    if op in ("==", "!="):
        for a, b in ((ch[0], ch[1]), (ch[1], ch[0])):
            i = _param_index(a, params)
            if i is not None:
                v = _int_constant(b)
                if v is not None:
                    return [(i, op, v)]
    return []


def _functions_in(cur) -> set[str]:
    return {c.referenced.spelling for c in cur.walk_preorder()
            if c.kind == _CK.DECL_REF_EXPR and c.referenced is not None and c.referenced.kind == _CK.FUNCTION_DECL}


def _initializer_field_funcs(var) -> dict[str, set[str]]:
    """Functions each struct member is initialised with, over every struct initializer list of *var*
    (``{ .init = a, .update = b }`` and positional ``{ a, 0, b }``). Members of nested structs are listed under
    their own names. Empty when an initializer cannot be mapped to members (then callers fall back to all
    functions of the initializer)."""
    out: dict[str, set[str]] = {}
    for il in var.walk_preorder():
        if il.kind != _CK.INIT_LIST_EXPR or il.type.get_canonical().kind != ci.TypeKind.RECORD:
            continue
        fields = [f.spelling for f in il.type.get_canonical().get_fields()]
        pos = 0
        for el in il.get_children():
            name, value = None, el
            kids = list(el.get_children()) if el.kind == _CK.UNEXPOSED_EXPR else []
            if len(kids) == 2 and kids[0].kind == _CK.MEMBER_REF:
                name, value = kids[0].spelling, kids[1]
                if name in fields:
                    pos = fields.index(name) + 1
            elif pos < len(fields):
                name = fields[pos]
                pos += 1
            if not name:
                return {}
            if _strip(value) is not None and _strip(value).kind == _CK.INIT_LIST_EXPR:
                continue  # a nested aggregate: its own initializer list maps its members
            out.setdefault(name, set()).update(_functions_in(value))
    return out


def _split_call_args(call) -> list[str] | None:
    """Arguments of a call exactly as written in the source (macro names preserved)."""
    toks = [t.spelling for t in call.get_tokens()]
    if "(" not in toks:
        return None
    i = toks.index("(")
    depth, cur, out = 0, [], []
    for t in toks[i + 1:]:
        if t in ("(", "[", "{"):
            depth += 1
        elif t in (")", "]", "}"):
            if depth == 0:
                if cur:
                    out.append(" ".join(cur))
                return out
            depth -= 1
        if t == "," and depth == 0:
            out.append(" ".join(cur))
            cur = []
            continue
        cur.append(t)
    return None


class _TUWalker:
    def __init__(self, project: Project, model: CodeModel, lock: threading.Lock):
        self.p = project
        self.model = model
        self.lock = lock
        self._file_cache: dict[str, str | None] = {}
        self._taken_names: set[str] = set()

    def relfile(self, f) -> str | None:
        if f is None:
            return None
        name = f.name
        if name not in self._file_cache:
            r = self.p.rel(name)
            self._file_cache[name] = None if (r.startswith("/") or r.startswith("..")) else r
        return self._file_cache[name]

    def is_first_party(self, rel: str | None) -> bool:
        return rel is not None and (not self.p.is_third_party(rel) or self.p.config.sources.analyze_third_party)

    # ------------------------------------------------------------------
    def walk_tu(self, tu, main_rel: str) -> None:
        used: dict[str, int] = {}
        local_globals: dict[str, GlobalVar] = {}
        local_funcs: dict[str, FunctionInfo] = {}
        for inc in tu.get_includes():
            src = self.relfile(inc.source)
            dst = self.relfile(inc.include)
            if src and dst:
                with self.lock:
                    self.model.includes.append(IncludeEdge(src, inc.location.line, dst))
        for cur in tu.cursor.get_children():
            rel = self.relfile(cur.location.file)
            if rel is None:
                continue
            kind = cur.kind
            if kind == _CK.MACRO_INSTANTIATION:
                if rel == main_rel:
                    ref = cur.referenced
                    if ref is not None and ref.location.file is not None:
                        hf = self.relfile(ref.location.file)
                        if hf and hf != main_rel:
                            used[hf] = used.get(hf, 0) + 1
                continue
            if not self.is_first_party(rel):
                continue
            if kind == _CK.FUNCTION_DECL and cur.is_definition():
                self._function(cur, rel, main_rel, used, local_globals, local_funcs)
                self._count_prior_declaration(cur, main_rel, used)
            elif kind == _CK.VAR_DECL:
                self._global_var(cur, rel, None, local_globals)
                if rel == main_rel:
                    self._collect_refs(cur, main_rel, used)
                    if cur.is_definition():
                        self._count_prior_declaration(cur, main_rel, used)
            elif rel == main_rel:
                self._collect_refs(cur, main_rel, used)
        with self.lock:
            for k, g in local_globals.items():
                existing = self.model.globals.get(k)
                if existing is None or (existing.file != g.file and not g.file.endswith(".h")
                                        and not self._keeps(existing.file, g.file)):
                    self.model.globals[k] = g
            for k, f in local_funcs.items():
                existing = self.model.functions.get(k)
                if existing is None or self._replaces(existing.file, f.file):
                    self.model.functions[k] = f
            prev = self.model.used_headers.setdefault(main_rel, {})
            for h, n in used.items():
                prev[h] = prev.get(h, 0) + n

    def _count_prior_declaration(self, cur, main_rel: str, used: dict[str, int]) -> None:
        """A definition uses the header holding its earlier declaration: a module includes its own header so that
        the compiler checks the definition against the prototype (MISRA C Rule 8.4), not because it calls anything."""
        try:
            canon = cur.canonical
        except Exception:  # noqa: BLE001 - libclang raises on broken cursors
            return
        if canon is None or canon.location.file is None:
            return
        hf = self.relfile(canon.location.file)
        if hf and hf != main_rel:
            used[hf] = used.get(hf, 0) + 1

    def _replaces(self, existing: str, new: str) -> bool:
        """A second definition of an external name replaces the first only when the build compiles the new one
        and not the old one (per-board implementations: the linker uses the compiled definition)."""
        built = self.model.built_sources
        return new in built and existing not in built

    def _keeps(self, existing: str, new: str) -> bool:
        """The existing definition is the compiled one and the new one is not."""
        built = self.model.built_sources
        return existing in built and new not in built

    def _collect_refs(self, cur, main_rel: str, used: dict[str, int]) -> None:
        stack = [cur]
        while stack:
            c = stack.pop()
            k = c.kind
            if k in (_CK.DECL_REF_EXPR, _CK.TYPE_REF, _CK.MEMBER_REF_EXPR, _CK.CALL_EXPR):
                ref = c.referenced
                if ref is not None and ref.location.file is not None:
                    hf = self.relfile(ref.location.file)
                    if hf and hf != main_rel:
                        used[hf] = used.get(hf, 0) + 1
            stack.extend(c.get_children())

    def _global_var(self, cur, rel: str, owner: str | None, sink: dict[str, GlobalVar]) -> None:
        sc = cur.storage_class
        if owner is None and sc == ci.StorageClass.EXTERN and not cur.is_definition():
            return  # pure extern declaration (e.g. linker symbols); tentative definitions are kept
        t = cur.type
        is_vol = t.is_volatile_qualified()
        is_const = t.is_const_qualified()
        et = t
        while et.kind in (ci.TypeKind.CONSTANTARRAY, ci.TypeKind.INCOMPLETEARRAY):
            et = et.element_type
            is_vol = is_vol or et.is_volatile_qualified()
            is_const = is_const or et.is_const_qualified()
        try:
            size = t.get_size()
        except Exception:
            size = -1
        usr = cur.get_usr() or f"{rel}:{cur.spelling}"
        func_refs = []
        for ch in cur.walk_preorder():
            if ch.kind == _CK.DECL_REF_EXPR and ch.referenced is not None and ch.referenced.kind == _CK.FUNCTION_DECL:
                func_refs.append(ch.referenced.spelling)
        field_refs = _initializer_field_funcs(cur) if func_refs else {}
        sink[usr] = GlobalVar(
            usr=usr, name=cur.spelling, file=rel, line=cur.location.line,
            is_static=(sc == ci.StorageClass.STATIC), is_volatile=is_vol, is_const=is_const,
            type=t.spelling, size=size if size and size > 0 else 0, module=self.p.module_of(rel),
            owner_function=owner, func_refs=sorted(set(func_refs)), third_party=self.p.is_third_party(rel),
            field_func_refs={k: sorted(v) for k, v in field_refs.items()},
        )

    def _function(self, cur, rel, main_rel, used, local_globals, local_funcs) -> None:
        name = cur.spelling
        is_static = cur.linkage == ci.LinkageKind.INTERNAL
        key = f"{rel}::{name}" if is_static else name
        if key in local_funcs:
            return
        existing = self.model.functions.get(key)
        if existing is not None and not self._replaces(existing.file, rel):
            return
        fi = FunctionInfo(
            key=key, name=name, file=rel, line=cur.location.line, end_line=cur.extent.end.line,
            is_static=is_static, module=self.p.module_of(rel), third_party=self.p.is_third_party(rel),
        )
        local_funcs[key] = fi
        self._params = {(a.get_usr() or a.spelling): i for i, a in enumerate(cur.get_arguments())}
        self._walk_body(cur, fi, rel, main_rel, used, local_globals, "read")
        if any(k != "enter" for _, _, k in fi.lock_events):
            self._scope_early_exits(cur, fi)
        if self._params and fi.calls:
            written = self._written_params(cur)
            for c in fi.calls:
                for i in [i for i, j in c.param_args.items() if j in written]:
                    del c.param_args[i]
            self._guard_calls(cur, fi, written)
        self._compute_protection(fi)

    @staticmethod
    def _scope_early_exits(cur, fi: FunctionInfo) -> None:
        exits = [(ln, col) for ln, col, k in fi.lock_events if k != "enter"]
        body = next((c for c in cur.get_children() if c.kind == _CK.COMPOUND_STMT), None)
        if body is None:
            return
        for st in body.walk_preorder():  # outer blocks first: an inner block overrides
            if st.kind != _CK.COMPOUND_STMT or st == body:
                continue
            kids = list(st.get_children())
            if not kids or kids[-1].kind != _CK.RETURN_STMT:
                continue
            s0, e0 = st.extent.start, st.extent.end
            for pos in exits:
                if (s0.line, s0.column) <= pos <= (e0.line, e0.column):
                    fi.scoped_exits[pos] = (e0.line, e0.column)

    def _written_params(self, cur) -> set[int]:
        """Parameters the function assigns, increments or takes the address of: their value inside the body is not
        the caller's argument."""
        out: set[int] = set()
        for c in cur.walk_preorder():
            k = c.kind
            if k in (_CK.BINARY_OPERATOR, _CK.COMPOUND_ASSIGNMENT_OPERATOR):
                ch = list(c.get_children())
                if len(ch) == 2 and (k == _CK.COMPOUND_ASSIGNMENT_OPERATOR or _binop(c) == "="):
                    i = _param_index(ch[0], self._params)
                    if i is not None:
                        out.add(i)
            elif k == _CK.UNARY_OPERATOR:
                toks = [t.spelling for t in c.get_tokens()]
                if toks and (toks[0] in ("++", "--", "&") or toks[-1] in ("++", "--")):
                    for ch in c.get_children():
                        i = _param_index(ch, self._params)
                        if i is not None:
                            out.add(i)
        return out

    def _guard_calls(self, cur, fi: FunctionInfo, written: set[int]) -> None:
        """Record the ``if (param == CONST)`` conditions each call of *fi* runs under (then branch only; an else
        branch only for a single comparison, negated). The call graph uses them to drop a call that cannot run for
        the constant arguments a caller passes (Crazyflie: fault handlers reach ledSetForce(LED_GREEN_L, ...), whose
        syslink branch only runs for LED_BLUE_NRF)."""
        by_pos = {(c.line, c.column): c for c in fi.calls}
        for st in cur.walk_preorder():
            if st.kind != _CK.IF_STMT:
                continue
            ch = list(st.get_children())
            if len(ch) < 2:
                continue
            conds = [g for g in _param_conditions(ch[0], self._params) if g[0] not in written]
            if not conds:
                continue
            branches = [(ch[1], conds)]
            if len(ch) >= 3 and len(conds) == 1 and _strip(ch[0]).kind == _CK.BINARY_OPERATOR \
                    and _binop(_strip(ch[0])) in ("==", "!="):
                i, op, v = conds[0]
                branches.append((ch[2], [(i, "!=" if op == "==" else "==", v)]))
            for body, gs in branches:
                for c in body.walk_preorder():
                    if c.kind == _CK.CALL_EXPR:
                        site = by_pos.get((c.location.line, c.location.column))
                        if site is not None:
                            site.guards.extend(g for g in gs if g not in site.guards)

    def _walk_body(self, root, fi: FunctionInfo, rel, main_rel, used, local_globals, mode) -> None:
        # explicit stack: (cursor, mode, parent_kind)
        stack = [(c, "read") for c in root.get_children()]
        transparent = _transparent_kinds()
        while stack:
            c, mode = stack.pop()
            k = c.kind
            if main_rel == rel and k in (_CK.DECL_REF_EXPR, _CK.TYPE_REF, _CK.MEMBER_REF_EXPR):
                ref = c.referenced
                if ref is not None and ref.location.file is not None:
                    hf = self.relfile(ref.location.file)
                    if hf and hf != main_rel:
                        used[hf] = used.get(hf, 0) + 1
            if k == _CK.VAR_DECL:
                if c.storage_class == ci.StorageClass.STATIC:
                    self._global_var(c, rel, fi.key, local_globals)
                else:
                    kids = list(c.get_children())
                    fn = _called_function(kids[-1]) if kids else None
                    if fn:
                        fi.local_calls.setdefault(c.spelling, []).append(fn)
                stack.extend((ch, "read") for ch in c.get_children())
                continue
            if k == _CK.RETURN_STMT:
                kids = list(c.get_children())
                if kids:
                    e = _strip(kids[0])
                    if e is not None and e.kind == _CK.CALL_EXPR and e.referenced is not None:
                        fi.returns.append("call:" + e.referenced.spelling)
                    elif e is not None and e.kind == _CK.DECL_REF_EXPR and _is_local_var(e.referenced):
                        fi.returns.append("var:" + e.referenced.spelling)
                stack.extend((ch, "read") for ch in kids)
                continue
            if k == _CK.CALL_EXPR:
                self._call(c, fi, rel, stack, main_rel, used)
                continue
            if k in (_CK.ASM_STMT, _CK.MS_ASM_STMT) or k.name == "GCC_ASM_STMT":
                toks = " ".join(t.spelling for t in c.get_tokens()).lower()
                if "cpsid" in toks:
                    fi.lock_events.append((c.location.line, c.location.column, "enter"))
                elif "cpsie" in toks:
                    fi.lock_events.append((c.location.line, c.location.column, "exit"))
                continue
            if k == _CK.DECL_REF_EXPR:
                ref = c.referenced
                if ref is None:
                    continue
                if ref.kind == _CK.VAR_DECL:
                    is_global = ref.semantic_parent is not None and ref.semantic_parent.kind == _CK.TRANSLATION_UNIT
                    is_fstatic = ref.storage_class == ci.StorageClass.STATIC and not is_global
                    if is_global or is_fstatic:
                        acc = mode
                        if mode == "arg":
                            acc = "addr" if ref.type.kind in (ci.TypeKind.CONSTANTARRAY, ci.TypeKind.INCOMPLETEARRAY) else "read"
                        fi.accesses.append(Access(ref.get_usr() or ref.spelling, fi.key, self.relfile(c.location.file) or rel,
                                                  c.location.line, c.location.column, acc))
                elif ref.kind == _CK.FUNCTION_DECL:
                    # function used as a value (address taken, e.g. callback / task entry)
                    self._taken_names.add(ref.spelling)
                continue
            if k == _CK.BINARY_OPERATOR:
                ch = list(c.get_children())
                if len(ch) == 2:
                    op = self._op_token(c, ch[0])
                    if op == "=":
                        lhs = _strip(ch[0])
                        if lhs is not None and lhs.kind == _CK.DECL_REF_EXPR and _is_local_var(lhs.referenced):
                            fn = _called_function(ch[1])
                            if fn:
                                fi.local_calls.setdefault(lhs.referenced.spelling, []).append(fn)
                        stack.append((ch[0], "write"))
                        stack.append((ch[1], "read"))
                    else:
                        stack.append((ch[0], "read"))
                        stack.append((ch[1], "read"))
                    continue
            if k == _CK.COMPOUND_ASSIGNMENT_OPERATOR:
                ch = list(c.get_children())
                if len(ch) == 2:
                    stack.append((ch[0], "rmw"))
                    stack.append((ch[1], "read"))
                    continue
            if k == _CK.UNARY_OPERATOR:
                toks = [t.spelling for t in c.get_tokens()]
                ch = list(c.get_children())
                if toks and (toks[0] in ("++", "--") or toks[-1] in ("++", "--")):
                    stack.extend((x, "rmw") for x in ch)
                    continue
                if toks and toks[0] == "&":
                    stack.extend((x, "addr") for x in ch)
                    continue
                stack.extend((x, "read") for x in ch)
                continue
            if k == _CK.ARRAY_SUBSCRIPT_EXPR:
                ch = list(c.get_children())
                if len(ch) == 2:
                    stack.append((ch[0], mode))
                    stack.append((ch[1], "read"))
                    continue
            if k == _CK.MEMBER_REF_EXPR:
                ch = list(c.get_children())
                arrow = any(t.spelling == "->" for t in c.get_tokens())
                stack.extend((x, "read" if arrow else mode) for x in ch)
                continue
            if k in transparent:
                stack.extend((x, mode) for x in c.get_children())
                continue
            stack.extend((x, "read") for x in c.get_children())

    @staticmethod
    def _op_token(cur, lhs) -> str | None:
        end = lhs.extent.end.offset
        for t in cur.get_tokens():
            if t.extent.start.offset >= end and t.kind == ci.TokenKind.PUNCTUATION:
                return t.spelling
        return None

    def _call(self, c, fi: FunctionInfo, rel, stack, main_rel, used) -> None:
        ref = c.referenced
        children = list(c.get_children())
        args = list(c.get_arguments())
        line, col = c.location.line, c.location.column
        site_file = self.relfile(c.location.file) or rel
        if ref is not None and ref.kind == _CK.FUNCTION_DECL:
            callee = library_name(ref.spelling)
            indirect = False
            if main_rel == rel and ref.location.file is not None:
                hf = self.relfile(ref.location.file)
                if hf and hf != main_rel:
                    used[hf] = used.get(hf, 0) + 1
        else:
            toks = [t.spelling for t in (children[0].get_tokens() if children else [])]
            callee = "<indirect:" + "".join(toks)[:60] + ">"
            indirect = True
            # callee expression accesses (e.g. table[idx]())
            if children:
                stack.append((children[0], "read"))
        arg_funcs, arg_texts = [], []
        written = _split_call_args(c)
        if written is not None and len(written) != len(args):
            written = None  # call produced by a function-like macro: fall back to per-argument tokens
        for i, a in enumerate(args):
            if written is not None:
                txt = written[i][:120]
            else:
                txt = " ".join(t.spelling for t in a.get_tokens())[:120]
                if ";" in txt or "#" in txt:  # argument extent resolved into a macro definition
                    txt = ""
            arg_texts.append(txt)
            for ch in a.walk_preorder():
                if ch.kind == _CK.DECL_REF_EXPR and ch.referenced is not None and ch.referenced.kind == _CK.FUNCTION_DECL:
                    arg_funcs.append(ch.referenced.spelling)
            stack.append((a, "write" if (i == 0 and not indirect and callee in DEST_WRITERS) else "arg"))
        site = CallSite(fi.key, callee, site_file, line, col, indirect, arg_funcs, arg_texts)
        params = getattr(self, "_params", {})
        for i, a in enumerate(args):
            v = _int_constant(a)
            if v is not None:
                site.const_args[i] = v
            elif params:
                j = _param_index(a, params)
                if j is not None:
                    site.param_args[i] = j
        if indirect and children:
            # resolve calls through constant function pointer tables
            callee_expr = _strip(children[0])
            if callee_expr is not None and callee_expr.kind == _CK.MEMBER_REF_EXPR:
                site.table_field = callee_expr.spelling
            for ch in children[0].walk_preorder():
                if ch.kind == _CK.DECL_REF_EXPR and ch.referenced is not None and ch.referenced.kind == _CK.VAR_DECL:
                    usr = ch.referenced.get_usr()
                    site.table_usr = usr
        fi.calls.append(site)
        if callee in LOCK_ENTER:
            fi.lock_events.append((line, col, "enter"))
        elif callee in LOCK_EXIT:
            fi.lock_events.append((line, col, "exit"))
        elif callee in LOCK_EXIT_AFTER_TAKE or callee in LOCK_EXIT_FROM_ISR:
            # a give only when the function takes a lock somewhere; decided after the whole body was walked
            # (the walk is not in source order), see _finish_lock_events
            fi.lock_events.append((line, col, "exit?"))
        elif callee in LOCK_ENTER_NULL_BUFFER and len(args) > 1 and _is_null(args[1]):
            fi.lock_events.append((line, col, "enter"))

    @staticmethod
    def _compute_protection(fi: FunctionInfo) -> None:
        _finish_lock_events(fi)
        if not fi.lock_events:
            return
        for a in fi.accesses:
            a.protected = _locked_at(fi, a.line, a.column)


def _finish_lock_events(fi: FunctionInfo) -> None:
    """xQueueGenericSend (xSemaphoreGive) and xQueueGiveFromISR release a lock only in a function that takes one;
    elsewhere they are queue sends."""
    if any(k == "exit?" for _, _, k in fi.lock_events):
        taken = any(k == "enter" for _, _, k in fi.lock_events)
        fi.lock_events = [(ln, col, "exit" if k == "exit?" else k) for ln, col, k in fi.lock_events
                          if k != "exit?" or taken]


def _locked_at(fi: FunctionInfo, line: int, column: int) -> bool:
    """True when a lock taken in *fi* is held at (line, column). A give in a block that returns ends the locked
    region only inside that block."""
    depth = 0
    for (eline, ecol, kind) in sorted(fi.lock_events):
        if (eline, ecol) > (line, column):
            break
        if kind == "enter":
            depth += 1
            continue
        end = fi.scoped_exits.get((eline, ecol))
        if end is not None and (line, column) > end:
            continue
        depth = max(0, depth - 1)
    return depth > 0


def _propagate_caller_locks(model: "CodeModel") -> int:
    """Mark the accesses of a function protected when every call to it runs with a lock held: inside a locked region
    of the caller, or from a function that is itself only called that way (Crazyflie console.c: consoleSendMessage()
    is called only between xSemaphoreTake(synch) and xSemaphoreGive(synch)). A function whose address is taken,
    or that has no resolved call at all (an entry point, a callback), is never marked. Returns the number marked."""
    sites: dict[str, list[tuple[FunctionInfo, CallSite]]] = defaultdict(list)
    for f in model.functions.values():
        for c in f.calls:
            if c.indirect:
                for t in c.targets:
                    k = model.resolve(f.file, t)
                    if k is not None:
                        sites[k].append((f, c))
            else:
                k = model.resolve(f.file, c.callee)
                if k is not None:
                    sites[k].append((f, c))
    held: set[str] = set()
    changed = True
    while changed:
        changed = False
        for k, ss in sites.items():
            f = model.functions.get(k)
            if k in held or f is None or f.address_taken:
                continue
            if all(caller.key in held or (caller.key != k and _locked_at(caller, c.line, c.column))
                   for caller, c in ss):
                held.add(k)
                changed = True
    for k in held:
        for a in model.functions[k].accesses:
            a.protected = True
    return len(held)


def _bounded_map(ex, fn, items, window: int):
    """``ex.map`` in input order, with at most ``window`` items submitted ahead of the result being consumed.

    The walker visits one translation unit at a time; with ``ex.map`` every unit is submitted at once and parsed
    TUs the walker has not reached pile up in libclang's native memory (Crazyflie: 1.7 GB)."""
    pending: deque = deque()
    it = iter(items)
    for item in it:
        pending.append(ex.submit(fn, item))
        if len(pending) >= window:
            break
    while pending:
        result = pending.popleft().result()
        nxt = next(it, _END)
        if nxt is not _END:
            pending.append(ex.submit(fn, nxt))
        yield result


_END = object()


class _SourceRangeList(ctypes.Structure):
    _fields_ = [("count", ctypes.c_uint), ("ranges", ctypes.c_void_p)]


def _skipped_lines(tu, main_path: str) -> list[tuple[int, int]]:
    """Line ranges of the main file the preprocessor skipped (inactive #if branches), from libclang.

    Only the translation unit's own source file is recorded: a header can be compiled in several configurations
    by different units. Returns [] when the libclang build does not export clang_getAllSkippedRanges."""
    try:
        lib = ci.conf.lib
        get = lib.clang_getAllSkippedRanges
        dispose = lib.clang_disposeSourceRangeList
    except AttributeError:
        return []
    get.argtypes = [ci.TranslationUnit]
    get.restype = ctypes.POINTER(_SourceRangeList)
    dispose.argtypes = [ctypes.POINTER(_SourceRangeList)]
    dispose.restype = None
    lst = get(tu)
    if not lst:
        return []
    out: list[tuple[int, int]] = []
    try:
        arr = ctypes.cast(lst.contents.ranges, ctypes.POINTER(ci.SourceRange))
        main = os.path.realpath(main_path)
        for i in range(lst.contents.count):
            r = arr[i]
            start, end = r.start, r.end
            if start.file is None or os.path.realpath(start.file.name) != main:
                continue
            out.append((start.line, end.line))
    finally:
        dispose(lst)
    return out


def build_code_model(project: Project, jobs: int = 4, progress=None, cancel=None) -> CodeModel:
    model = CodeModel(built_sources=project.built_sources)
    if not HAVE_LIBCLANG:
        model.backend = "unavailable"
        model.parse_errors.append("libclang python bindings are not installed")
        return model
    sys.setrecursionlimit(max(sys.getrecursionlimit(), 20000))
    files = [f.rel for f in project.sources(headers=False)]
    lock = threading.Lock()
    local = threading.local()

    def parse(rel: str):
        if cancel is not None and cancel.is_set():
            return rel, None, []
        if not hasattr(local, "index"):
            local.index = ci.Index.create()
        try:
            tu = local.index.parse(
                str(project.root / rel), args=clang_args(project, rel),
                options=ci.TranslationUnit.PARSE_DETAILED_PROCESSING_RECORD,
            )
        except ci.TranslationUnitLoadError as exc:
            return rel, None, [f"{rel}: {exc}"]
        errs = [f"{d.location.file}:{d.location.line}: {d.spelling}" for d in tu.diagnostics if d.severity >= ci.Diagnostic.Error][:5]
        skipped = _skipped_lines(tu, str(project.root / rel))
        if skipped:
            with lock:
                model.inactive_lines[rel] = skipped
        return rel, tu, errs

    walker = _TUWalker(project, model, lock)
    workers = max(1, jobs)
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for i, (rel, tu, errs) in enumerate(_bounded_map(ex, parse, files, window=2 * workers)):
            if progress:
                progress(i / max(1, len(files)), f"AST: {rel}")
            model.parse_errors.extend(errs)
            if errs:
                model.error_units.add(rel)
            if tu is None:
                continue
            model.tu_count += 1
            walker.walk_tu(tu, rel)
            del tu
    # address-taken functions (references can appear before the definition was walked)
    for f in model.functions.values():
        if f.name in walker._taken_names:
            f.address_taken = True
    for g in model.globals.values():
        for fn in g.func_refs:
            for k in model.name_index.get(fn, []):
                model.functions[k].address_taken = True
    # resolve indirect calls through function pointer tables
    for f in model.functions.values():
        for c in f.calls:
            usr = c.table_usr
            if c.indirect and usr and usr in model.globals:
                g = model.globals[usr]
                if c.table_field and c.table_field in g.field_func_refs:
                    # only what the called member is initialised with (estimatorFunctions[e].deinit() does not
                    # call the .update functions of the same table)
                    c.targets = list(g.field_func_refs[c.table_field])
                else:
                    c.targets = list(g.func_refs)
    model.lock_held_functions = _propagate_caller_locks(model)
    # module reference graph
    for tu_file, headers in model.used_headers.items():
        src_mod = project.module_of(tu_file)
        for h, n in headers.items():
            dst_mod = project.module_of(h)
            if dst_mod != src_mod and (not project.is_third_party(h)):
                model.module_refs[(src_mod, dst_mod)] = model.module_refs.get((src_mod, dst_mod), 0) + n
    log.info("code model: %d functions, %d globals, %d TUs", len(model.functions), len(model.globals), model.tu_count)
    return model


_MODEL_LOCK = threading.Lock()


def get_code_model(ctx) -> CodeModel:
    """Build the code model once per analysis run (thread safe, lazy)."""
    with _MODEL_LOCK:
        model = ctx.shared.get("code_model")
        if model is None:
            model = build_code_model(
                ctx.project, jobs=ctx.jobs,
                progress=lambda pct, msg: ctx.progress("architecture", pct * 0.5, msg),
                cancel=ctx.cancel_event,
            )
            ctx.shared["code_model"] = model
        return model
