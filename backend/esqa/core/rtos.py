"""RTOS task discovery (FreeRTOS native API and CMSIS-RTOS v1/v2 wrappers)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .cmacro import collect_function_macros, collect_macros, eval_int, expand_function_macros, find_calls, strip_comments
from .codemodel import CodeModel
from .project import Project

TASK_CREATE_APIS = {
    # api: (entry arg index, name arg index, stack arg index, priority arg index, stack unit)
    "xTaskCreate": (0, 1, 2, 4, "words"),
    "xTaskCreateStatic": (0, 1, 2, 4, "words"),
    "xTaskCreateRestricted": (None, None, None, None, "words"),
    "xTaskCreateAffinitySet": (0, 1, 2, 4, "words"),
}
TIMER_APIS = {"xTimerCreate": 4, "xTimerCreateStatic": 4}


@dataclass
class TaskDef:
    entry: str
    name: str
    api: str
    file: str
    line: int
    stack_expr: str
    stack_bytes: int | None
    priority_expr: str = ""
    priority: int | None = None
    notes: list[str] = field(default_factory=list)


def _macro_files(project: Project) -> list:
    return [f.path for f in project.files if f.is_header or f.rel.endswith((".c", ".cpp"))]


def _macros(project: Project) -> dict[str, str]:
    return collect_macros(_macro_files(project))


_CREATE_RE = re.compile(r"\b(" + "|".join(sorted(TASK_CREATE_APIS, key=len, reverse=True)) + r")\s*\(")
_IDENT_RE = re.compile(r"[A-Za-z_]\w*")


def _unparen(expr: str) -> str:
    expr = expr.strip()
    while expr.startswith("(") and expr.endswith(")"):
        depth = 0
        for i, ch in enumerate(expr):
            depth += ch == "("
            depth -= ch == ")"
            if depth == 0 and i < len(expr) - 1:
                return expr
        expr = expr[1:-1].strip()
    return expr


def _string_value(expr: str, macros: dict[str, str], depth: int = 4) -> str | None:
    """Value of a string literal, or of a macro that expands to one."""
    expr = _unparen(expr)
    for _ in range(depth):
        m = re.fullmatch(r'"((?:[^"\\]|\\.)*)"', expr)
        if m:
            return m.group(1)
        if expr in macros:
            expr = _unparen(macros[expr])
            continue
        return None
    return None


_STATEMENT_KEYWORDS = {"return", "else", "do"}


def _is_declaration(text: str, start: int) -> bool:
    """True when the call at ``start`` is the name of a declaration ("BaseType_t xTaskCreate(...)").

    The identifier written before the name decides, unless it is a statement keyword or belongs to a
    preprocessor line (``#endif`` directly above a call is not a return type).
    """
    window_start = max(0, start - 80)
    prev = re.search(r"([A-Za-z_]\w*)\s*$", text[window_start:start])
    if not prev or prev.group(1) in _STATEMENT_KEYWORDS:
        return False
    pos = window_start + prev.start(1)
    line = text[text.rfind("\n", 0, pos) + 1:pos]
    return not line.lstrip().startswith("#")


def _textual_tasks(project: Project, macros: dict[str, str], word_size: int) -> list[TaskDef]:
    """Find task creations in the source text, expanding project macros that wrap xTaskCreate*.

    Wrappers such as ``STATIC_MEM_TASK_CREATE(NAME, FN, ...)`` hide the stack depth in a variable whose
    name is built with ``##``; libclang reports the call but not the written arguments. Expanding the
    wrapper (and the token-pasting allocation macros) recovers the stack depth expression.
    """
    fmacros = collect_function_macros(_macro_files(project))
    wrappers = {n for n, (_, body) in fmacros.items() if _CREATE_RE.search(body)}
    pasting = {n for n, (_, body) in fmacros.items() if "##" in body}
    out: list[TaskDef] = []
    for sf in project.first_party_files(headers=False):
        try:
            text = strip_comments(sf.path.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        used = {n for n in wrappers if n in text}
        if not used and not _CREATE_RE.search(text):
            continue
        if used:
            names = used | {n for n in pasting if n in text}
            text = expand_function_macros(text, {n: fmacros[n] for n in names})
        for api, (ei, ni, si, pi, _unit) in TASK_CREATE_APIS.items():
            if ei is None:
                continue
            for start, _end, args in find_calls(text, api):
                line_start = text.rfind("\n", 0, start) + 1
                before = text[line_start:start]
                if re.match(r"\s*#", before):
                    continue  # inside a macro definition
                if _is_declaration(text, start):
                    continue  # declaration / prototype: "BaseType_t xTaskCreate(...)"
                if len(args) <= max(si, pi):
                    continue
                idents = _IDENT_RE.findall(_unparen(args[ei]))
                entry = idents[-1] if idents else args[ei]
                stack_expr = _unparen(args[si])
                if _IDENT_RE.fullmatch(stack_expr) and stack_expr not in macros:
                    dm = re.search(rf"\b{re.escape(stack_expr)}\s*=\s*([^;,]+)[;,]", text)
                    if dm:
                        stack_expr = _unparen(dm.group(1))
                val = eval_int(stack_expr, macros)
                name_expr = _unparen(args[ni])
                pr_expr = _unparen(args[pi])
                out.append(TaskDef(
                    entry=entry, name=_string_value(name_expr, macros) or name_expr, api=api,
                    file=sf.rel, line=text.count("\n", 0, start) + 1, stack_expr=stack_expr,
                    stack_bytes=val * word_size if val is not None else None,
                    priority_expr=pr_expr, priority=eval_int(pr_expr, macros),
                    notes=["makro genişletilerek çözümlendi"] if used else [],
                ))
    return out


def discover_tasks(project: Project, model: CodeModel | None, word_size: int = 4) -> tuple[list[TaskDef], list[str]]:
    """Return (tasks, timer_callbacks)."""
    macros = _macros(project)
    tasks: list[TaskDef] = []
    timers: list[str] = []
    seen: set[tuple[str, str, int]] = set()
    if model is not None:
        for f in model.functions.values():
            for c in f.calls:
                if c.callee in TASK_CREATE_APIS:
                    ei, ni, si, pi, unit = TASK_CREATE_APIS[c.callee]
                    if ei is None or len(c.arg_texts) <= si:
                        continue
                    entry = c.arg_funcs[0] if c.arg_funcs else c.arg_texts[ei].replace(" ", "")
                    stack_expr = c.arg_texts[si]
                    val = eval_int(stack_expr, macros)
                    pr_expr = c.arg_texts[pi] if len(c.arg_texts) > pi else ""
                    key = (entry, c.file, c.line)
                    if key in seen:
                        continue
                    seen.add(key)
                    tasks.append(TaskDef(
                        entry=entry, name=c.arg_texts[ni].strip('" ') if len(c.arg_texts) > ni else entry, api=c.callee,
                        file=c.file, line=c.line, stack_expr=stack_expr,
                        stack_bytes=val * word_size if val is not None else None,
                        priority_expr=pr_expr, priority=eval_int(pr_expr, macros),
                    ))
                elif c.callee in TIMER_APIS:
                    idx = TIMER_APIS[c.callee]
                    if c.arg_funcs:
                        timers.append(c.arg_funcs[-1])
                    elif len(c.arg_texts) > idx:
                        timers.append(c.arg_texts[idx].replace(" ", ""))
    # Textual pass: fills arguments hidden by wrapper macros, finds tasks in files the model lacks.
    model_files = {f.file for f in model.functions.values()} if model is not None else set()
    for t in _textual_tasks(project, macros, word_size):
        match = next((m for m in tasks if m.file == t.file and m.entry == t.entry and abs(m.line - t.line) <= 2), None)
        if match is None:
            if t.file in model_files:
                continue  # the compiled model saw this file: a call it did not report is not compiled in
            key = (t.entry, t.file, t.line)
            if key not in seen:
                seen.add(key)
                if model is not None:
                    t.notes.append("derleme modelinde yok; metinsel keşif")
                tasks.append(t)
            continue
        if not match.stack_expr and t.stack_expr:
            match.stack_expr, match.stack_bytes = t.stack_expr, t.stack_bytes
            match.notes.extend(n for n in t.notes if n not in match.notes)
        if match.priority is None and t.priority is not None:
            match.priority_expr, match.priority = t.priority_expr, t.priority
        if not match.name or match.name == match.entry:
            match.name = t.name
    for t in tasks:
        resolved = _string_value(t.name, macros) if t.name else None
        if resolved is not None:
            t.name = resolved
    # CMSIS-RTOS wrappers: textual analysis (they are macros / struct initialisers)
    for sf in project.first_party_files(headers=False):
        try:
            text = strip_comments(sf.path.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        if "osThread" not in text:
            continue
        for m in re.finditer(r"osThreadDef\s*\(\s*(\w+)\s*,\s*(\w+)\s*,\s*([^,]+),\s*([^,]+),\s*([^)]+)\)", text):
            line = text.count("\n", 0, m.start()) + 1
            val = eval_int(m.group(5), macros)
            key = (m.group(2), sf.rel, line)
            if key not in seen:
                seen.add(key)
                tasks.append(TaskDef(entry=m.group(2), name=m.group(1), api="osThreadDef", file=sf.rel, line=line,
                                     stack_expr=m.group(5).strip(), stack_bytes=val * word_size if val is not None else None,
                                     priority_expr=m.group(3).strip()))
        attrs: dict[str, tuple[str, int]] = {}
        for m in re.finditer(r"(\w+)\s*=\s*\{([^{}]*\.stack_size\s*=\s*[^,}]+[^{}]*)\}", text):
            sm = re.search(r"\.stack_size\s*=\s*([^,}]+)", m.group(2))
            if sm:
                attrs[m.group(1)] = (sm.group(1).strip(), text.count("\n", 0, m.start()) + 1)
        for m in re.finditer(r"osThreadNew\s*\(\s*(\w+)\s*,\s*[^,]+,\s*&\s*(\w+)\s*\)", text):
            line = text.count("\n", 0, m.start()) + 1
            expr, _ = attrs.get(m.group(2), ("", 0))
            val = eval_int(expr, macros) if expr else None
            key = (m.group(1), sf.rel, line)
            if key not in seen:
                seen.add(key)
                tasks.append(TaskDef(entry=m.group(1), name=m.group(2).replace("_attributes", ""), api="osThreadNew",
                                     file=sf.rel, line=line, stack_expr=expr or "?", stack_bytes=val,
                                     notes=[] if expr else ["stack_size not found in thread attributes"]))
    tasks.sort(key=lambda t: (t.file, t.line, t.entry))
    return tasks, sorted(set(timers))
