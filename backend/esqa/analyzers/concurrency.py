"""Concurrency analysis for bare-metal / RTOS firmware.

Execution contexts are derived from the call graph:
  * interrupt service routines (``*_IRQHandler``, Cortex-M exception handlers)
  * RTOS tasks (entry functions passed to xTaskCreate / osThreadNew / ...)
  * the timer daemon task (callbacks passed to xTimerCreate)
  * ``main`` before the scheduler starts (single threaded, ignored)

Every access to a global or function-static variable is attributed to the
contexts that can reach the accessing function. Shared data that is written
in one context and accessed in another without a critical section / mutex is
reported as a data race; ISR-written variables polled by tasks without
``volatile`` are reported separately. ISRs calling blocking or non-ISR-safe
RTOS APIs are flagged as well.
"""

from __future__ import annotations

from collections import defaultdict

from ..core.codemodel import get_code_model
from ..core.graph import reachable
from ..core.rtos import discover_tasks
from ..knowledge import advice_for
from ..models import Category, Confidence, Location
from .architecture import is_isr
from .base import Analyzer, AnalyzerOutput, register

NON_ISR_SAFE = {
    "vTaskDelay", "vTaskDelayUntil", "xQueueSend", "xQueueGenericSend", "xQueueReceive", "xQueueSemaphoreTake",
    "xSemaphoreTake", "xSemaphoreGive", "xTaskNotify", "xTaskGenericNotify", "xTaskNotifyGive",
    "xEventGroupSetBits", "xStreamBufferSend", "xStreamBufferReceive", "xMessageBufferSend", "vTaskSuspend",
    "vTaskResume", "xTimerGenericCommand", "pvPortMalloc", "vPortFree", "malloc", "free", "printf", "sprintf",
    "HAL_Delay", "osDelay", "osMutexWait", "osMutexAcquire", "osSemaphoreWait", "osSemaphoreAcquire",
    "vPortEnterCritical", "vPortExitCritical", "ulTaskNotifyTake", "xTaskNotifyWait",
}


@register
class ConcurrencyAnalyzer(Analyzer):
    name = "concurrency"
    title = "Race condition & shared data analysis"
    description = "Detects unprotected data shared between ISRs and RTOS tasks, missing volatile and non ISR-safe API calls."
    category = Category.SECURITY
    after = ("architecture",)

    def run(self) -> AnalyzerOutput:
        out = AnalyzerOutput()
        p = self.project
        model = get_code_model(self.ctx)
        funcs = model.functions
        adj: dict[str, list[str]] = defaultdict(list)
        for a, b, _site in model.call_edges():
            if b in funcs:
                adj[a].append(b)
        tasks, timers = discover_tasks(p, model, p.config.memory.stack_type_size)
        self.ctx.put("rtos_tasks", tasks)
        extra_isr = list(self.options.get("isr_patterns", []))
        roots: dict[str, str] = {}  # context -> root function key
        for k, f in funcs.items():
            if f.name != "Reset_Handler" and is_isr(f.name, extra_isr):
                roots[f"isr:{f.name}"] = k
        for t in tasks:
            k = model.resolve(t.file, t.entry)
            if k:
                roots[f"task:{t.entry}"] = k
        timer_keys = [model.resolve("", t) for t in timers]
        for extra in self.options.get("task_entries", []):
            k = model.resolve("", extra)
            if k:
                roots[f"task:{extra}"] = k
        reach: dict[str, set[str]] = {ctx: reachable(k, adj) for ctx, k in roots.items()}
        timer_reach: set[str] = set()
        for k in timer_keys:
            if k:
                timer_reach |= reachable(k, adj)
        if timer_reach:
            reach["task:timer-daemon"] = timer_reach
        ctx_of: dict[str, set[str]] = defaultdict(set)
        for ctx, fs in reach.items():
            for fk in fs:
                ctx_of[fk].add(ctx)

        # ---------------------------------------- non ISR-safe calls in ISRs
        for ctx, fs in reach.items():
            if not ctx.startswith("isr:"):
                continue
            for fk in fs:
                for c in funcs[fk].calls:
                    if c.callee in NON_ISR_SAFE:
                        out.findings.append(self.finding(
                            rule_id="esqa:conc.isr-unsafe-call",
                            title=f"ISR içinde ISR-güvenli olmayan çağrı: {c.callee}",
                            message=f"'{c.callee}' {ctx[4:]} kesme bağlamından (via {funcs[fk].name}) çağrılıyor; "
                                    "FreeRTOS'ta ISR içinde yalnızca ...FromISR API'leri kullanılmalı, bloklayan çağrılar yapılmamalıdır.",
                            file=c.file, line=c.line, severity="high", kind="race-condition", cwe=[667, 828],
                            recommendation="ISR içinde xQueueSendFromISR / xSemaphoreGiveFromISR gibi FromISR varyantlarını kullanın; işi bir göreve devredin.",
                            confidence=Confidence.HIGH, function=funcs[fk].name,
                        ))

        # ------------------------------------------------------ shared data
        by_var: dict[str, list] = defaultdict(list)
        for f in funcs.values():
            for a in f.accesses:
                by_var[a.var].append(a)
        shared_report = []
        for usr, accs in by_var.items():
            g = model.globals.get(usr)
            if g is None or g.is_const or g.third_party:
                continue
            # merge read+write on the same line into read-modify-write
            by_line: dict[tuple[str, str, int], set[str]] = defaultdict(set)
            for a in accs:
                by_line[(a.function, a.file, a.line)].add(a.kind)
            enriched = []
            for a in accs:
                kinds = by_line[(a.function, a.file, a.line)]
                kind = "rmw" if ("read" in kinds and "write" in kinds) or a.kind == "rmw" else a.kind
                ctxs = {c for c in ctx_of.get(a.function, set())}
                enriched.append((a, kind, ctxs))
            isr_ctx = {c for _, _, cs in enriched for c in cs if c.startswith("isr:")}
            task_ctx = {c for _, _, cs in enriched for c in cs if c.startswith("task:")}
            if not task_ctx or (not isr_ctx and len(task_ctx) < 2):
                continue
            isr_writes = [(a, k) for a, k, cs in enriched if k in ("write", "rmw") and any(c.startswith("isr:") for c in cs)]
            isr_any = [(a, k) for a, k, cs in enriched if any(c.startswith("isr:") for c in cs)]
            task_side = [(a, k, cs) for a, k, cs in enriched if any(c.startswith("task:") for c in cs)]
            entry = {"variable": g.name, "file": g.file, "line": g.line, "volatile": g.is_volatile, "size": g.size,
                     "isr_contexts": sorted(c[4:] for c in isr_ctx), "task_contexts": sorted(c[5:] for c in task_ctx),
                     "issues": []}
            reported_lines: set[tuple[str, int]] = set()

            def related_from(items):
                rel = []
                for a, k, *_ in items[:12]:
                    rel.append(Location(file=a.file, line=a.line, note=f"{funcs[a.function].name}: {k}"))
                return rel

            # ISR <-> task races
            if isr_writes:
                unprot = [(a, k, cs) for a, k, cs in task_side if not a.protected and k in ("rmw", "write")]
                if unprot:
                    a, k, cs = sorted(unprot, key=lambda x: (x[1] != "rmw", x[0].line))[0]
                    sev = "high" if k == "rmw" or any(kk == "rmw" for _, kk in isr_writes) else "medium"
                    vol = "" if g.is_volatile else " Değişken ayrıca 'volatile' değil."
                    out.findings.append(self.finding(
                        rule_id="esqa:conc.isr-task-race", title=f"Veri yarışı (ISR ↔ görev): {g.name}",
                        message=f"'{g.name}' kesme bağlamında ({', '.join(sorted(c[4:] for c in isr_ctx))}) değiştiriliyor ve "
                                f"görev bağlamında ({', '.join(sorted(c[5:] for c in cs if c.startswith('task:')))}) kritik bölge olmadan "
                                f"{'oku-değiştir-yaz' if k == 'rmw' else 'yazma'} işlemi yapılıyor; güncellemeler kaybolabilir.{vol}",
                        file=a.file, line=a.line, severity=sev, kind="race-condition", cwe=[362, 366],
                        standards={"CERT C": ["CON43-C"], "IEC 62443-4-1": ["SI-1 (secure implementation)"]},
                        recommendation=advice_for("race-condition"), confidence=Confidence.MEDIUM,
                        function=funcs[a.function].name, related=related_from([(x, kk) for x, kk in isr_writes]),
                        extra={"variable": g.name},
                    ))
                    entry["issues"].append("isr-task-race")
                    reported_lines.add((a.file, a.line))
                if not g.is_volatile:
                    reads = [(a, k, cs) for a, k, cs in task_side if k in ("read", "rmw") and (a.file, a.line) not in reported_lines]
                    if reads:
                        a, k, cs = sorted(reads, key=lambda x: x[0].line)[-1]
                        out.findings.append(self.finding(
                            rule_id="esqa:conc.missing-volatile", title=f"ISR ile paylaşılan değişken volatile değil: {g.name}",
                            message=f"'{g.name}' kesme içinde yazılıyor fakat 'volatile' tanımlı değil; derleyici görev tarafındaki "
                                    "okumayı optimize edip (register'da tutarak) değişikliği hiç görmeyebilir.",
                            file=a.file, line=a.line, severity="medium", kind="missing-volatile", cwe=[1037, 366],
                            standards={"CERT C": ["CON02-C"]}, recommendation=advice_for("missing-volatile"),
                            confidence=Confidence.HIGH, function=funcs[a.function].name,
                            related=[Location(file=g.file, line=g.line, note="tanım")] + related_from([(x, kk) for x, kk in isr_writes]),
                            extra={"variable": g.name},
                        ))
                        entry["issues"].append("missing-volatile")
                if g.size > p.config.target.word_size:
                    torn = [(a, k, cs) for a, k, cs in task_side if not a.protected and k == "read" and (a.file, a.line) not in reported_lines]
                    if torn:
                        a = torn[0][0]
                        out.findings.append(self.finding(
                            rule_id="esqa:conc.torn-read", title=f"Atomik olmayan okuma: {g.name} ({g.size} bayt)",
                            message=f"'{g.name}' kelime boyutundan büyük ({g.size} bayt) ve kesmede yazılıyor; görevde koruma olmadan okunması tutarsız (yarım güncellenmiş) değer okumaya yol açar.",
                            file=a.file, line=a.line, severity="medium", kind="race-condition", cwe=[362],
                            recommendation=advice_for("race-condition"), confidence=Confidence.MEDIUM,
                            function=funcs[a.function].name, extra={"variable": g.name},
                        ))
                        entry["issues"].append("torn-read")
            # task <-> task races
            writers = {c for a, k, cs in task_side if k in ("write", "rmw") for c in cs if c.startswith("task:")}
            if len(task_ctx) >= 2 and writers:
                unprot = [(a, k, cs) for a, k, cs in task_side if not a.protected and k in ("rmw", "write")
                          and (a.file, a.line) not in reported_lines]
                multi = [(a, k, cs) for a, k, cs in unprot if len({c for c in cs if c.startswith("task:")}) >= 2 or len(task_ctx) >= 2]
                if multi:
                    a, k, cs = sorted(multi, key=lambda x: (x[1] != "rmw", x[0].line))[0]
                    out.findings.append(self.finding(
                        rule_id="esqa:conc.task-task-race", title=f"Veri yarışı (görev ↔ görev): {g.name}",
                        message=f"'{g.name}' birden fazla görev tarafından ({', '.join(sorted(c[5:] for c in task_ctx))}) mutex/kritik "
                                f"bölge olmadan {'oku-değiştir-yaz' if k == 'rmw' else 'yazma'} ile erişiliyor.",
                        file=a.file, line=a.line, severity="high" if k == "rmw" else "medium", kind="race-condition",
                        cwe=[362, 820], standards={"CERT C": ["CON43-C"]}, recommendation=advice_for("race-condition"),
                        confidence=Confidence.MEDIUM, function=funcs[a.function].name,
                        related=related_from([(x, kk) for x, kk, _ in task_side]), extra={"variable": g.name},
                    ))
                    entry["issues"].append("task-task-race")
            shared_report.append(entry)
        out.metrics = {
            "contexts": {ctx: sorted(funcs[k].name for k in fs) for ctx, fs in sorted(reach.items())},
            "roots": {ctx: funcs[k].name for ctx, k in roots.items()},
            "shared_variables": sorted(shared_report, key=lambda e: (-len(e["issues"]), e["variable"])),
            "tasks": [t.__dict__ for t in tasks],
            "timer_callbacks": timers,
        }
        return out
