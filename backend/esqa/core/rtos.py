"""RTOS task discovery (FreeRTOS native API and CMSIS-RTOS v1/v2 wrappers)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .cmacro import collect_macros, eval_int, strip_comments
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


def _macros(project: Project) -> dict[str, str]:
    files = [f.path for f in project.files if f.is_header or f.rel.endswith((".c", ".cpp"))]
    return collect_macros(files)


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
    return tasks, timers
