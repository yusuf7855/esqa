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

import re
from collections import defaultdict, deque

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
        edge_site: dict[tuple[str, str], object] = {}
        for a, b, site in model.call_edges():
            if b in funcs:
                adj[a].append(b)
                prev = edge_site.get((a, b))
                if prev is None or (getattr(prev, "indirect", False) and not site.indirect):
                    edge_site[(a, b)] = site   # prefer a direct call site as evidence
        for k in adj:
            adj[k] = sorted(set(adj[k]))  # deterministic call chains across runs (TU parse order varies)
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
        # bare metal (no RTOS task, no timer): the main loop is the one thread that interrupts preempt
        superloop = None
        if any(c.startswith("isr:") for c in roots) and not any(c.startswith("task:") for c in roots) \
                and not tasks and not timers and self.options.get("superloop", True):
            k = model.resolve("", "main")
            if k:
                roots["task:main"] = k
                superloop = "task:main"
        # an ISR's reach follows constant arguments: a call guarded by `if (param == C)` is not taken when every
        # chain from the ISR passes another constant for param (call sites without such guards behave as before)
        isr_parent: dict[str, dict[str, str | None]] = {}
        pruned_calls: dict[str, set[tuple[str, int, int]]] = {}
        for ctx, k in roots.items():
            if ctx.startswith("isr:"):
                isr_parent[ctx], pruned_calls[ctx] = _feasible_parents(k, model)
        reach: dict[str, set[str]] = {ctx: set(isr_parent[ctx]) if ctx in isr_parent else reachable(k, adj)
                                      for ctx, k in roots.items()}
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
        # one finding per call site; the evidence is the shortest call chain from an ISR, every ISR that reaches
        # the site is listed. A chain through a resolved function pointer is less certain (medium confidence).
        sites: dict[tuple[str, int, str], dict] = {}
        for ctx, root in roots.items():
            if not ctx.startswith("isr:"):
                continue
            parent = isr_parent[ctx]
            for fk in parent:
                for c in funcs[fk].calls:
                    if c.callee not in NON_ISR_SAFE or (fk, c.line, c.column) in pruned_calls.get(ctx, ()):
                        continue
                    chain = _chain(parent, fk)
                    e = sites.setdefault((c.file, c.line, c.callee),
                                         {"site": c, "fk": fk, "isrs": [], "best": None, "chains": {}})
                    e["isrs"].append(ctx[4:])
                    e["chains"][ctx[4:]] = [funcs[k].name for k in chain] + [c.callee]
                    if e["best"] is None or len(chain) < len(e["best"]):
                        e["best"] = chain
        for (_file, _line, callee), e in sorted(sites.items()):
            c, chain = e["site"], e["best"]
            hops = [edge_site.get((a, b)) for a, b in zip(chain, chain[1:])]
            indirect = any(getattr(h, "indirect", False) for h in hops)
            names = [funcs[k].name for k in chain] + [callee]
            path = " → ".join(names)
            others = sorted(set(e["isrs"]) - {funcs[chain[0]].name})
            more = f" Aynı çağrıya ayrıca {len(others)} kesme işleyicisinden ulaşılıyor: {', '.join(others[:8])}" \
                   f"{' …' if len(others) > 8 else ''}." if others else ""
            caution = (" Zincir bir işlev işaretçisi üzerinden çözümlendi; işaretçinin bu bağlamda gerçekten bu hedefi "
                       "çağırıp çağırmadığını doğrulayın.") if indirect else ""
            related = [Location(file=h.file, line=h.line,
                                note=f"{funcs[a].name} → {funcs[b].name}{' (işlev işaretçisi)' if h.indirect else ''}")
                       for (a, b), h in zip(zip(chain, chain[1:]), hops) if h is not None]
            out.findings.append(self.finding(
                rule_id="esqa:conc.isr-unsafe-call",
                title=f"ISR içinde ISR-güvenli olmayan çağrı: {callee}",
                message=f"'{callee}' kesme bağlamından çağrılıyor: {path}.{more}{caution} FreeRTOS'ta ISR içinde "
                        "yalnızca ...FromISR API'leri kullanılmalı, bloklayan çağrılar yapılmamalıdır.",
                file=c.file, line=c.line, severity="high", kind="race-condition", cwe=[667, 828],
                recommendation="ISR içinde xQueueSendFromISR / xSemaphoreGiveFromISR gibi FromISR varyantlarını kullanın; işi bir göreve devredin.",
                confidence=Confidence.MEDIUM if indirect else Confidence.HIGH, function=funcs[e["fk"]].name,
                related=related,
                extra={"call_chain": names, "isr_contexts": sorted(set(e["isrs"])), "via_function_pointer": indirect,
                       "chains_by_isr": {k: e["chains"][k] for k in sorted(e["chains"])[:12]}},
            ))

        # ------------------------------------------------------ init phase
        # FreeRTOS orders everything a task did before xTaskCreate() before the new task's first instruction.
        # Writes made only by initialisation code (xxxInit / xxx_init / setup and helpers called only from it)
        # therefore do not race with tasks that merely read the value later. Re-entrant init at run time breaks
        # this assumption; such variables are listed in the metrics (init_only_shared) for review.
        init_res = [re.compile(x) for x in self.options.get("init_functions", [])]
        callers: dict[str, set[str]] = defaultdict(set)
        for a, bs in adj.items():
            for b in bs:
                callers[b].add(a)
        entry_keys = set(roots.values())
        init_funcs = {k for k, f in funcs.items()
                      if k not in entry_keys and (_is_init_name(f.name) or any(r.fullmatch(f.name) for r in init_res))}
        changed = bool(self.options.get("init_phase", True))
        if not changed:
            init_funcs = set()
        while changed:
            changed = False
            for k in funcs:
                if k in init_funcs or k in entry_keys:
                    continue
                cs = callers.get(k)
                if cs and cs <= init_funcs:
                    init_funcs.add(k)
                    changed = True
        init_only_shared: list[str] = []
        created_by, boot_tasks = _creation_tree(tasks, roots, model, ctx_of, adj)
        # tasks whose creation chain is fully known: it starts at a task created in main() before the scheduler
        unknown_tasks = {c for c in roots if c.startswith("task:")} - boot_tasks - set(created_by)
        known_creation = boot_tasks | {c for c, anc in created_by.items() if not anc & unknown_tasks}

        def init_ordered(a, cs: set[str], task_ctx: set[str]) -> bool:
            """An init-code write is ordered before every other task that touches the variable.

            True when the write runs before the scheduler starts (no task reaches it), or when every task context
            that reaches it created - directly or through tasks it created - the other task contexts accessing the
            variable. An init function called from a task while tasks created elsewhere already run (logger_init()
            from the logger task while producer tasks created in main() write the log) is a run-time write. A task
            whose creation chain is not fully known (created behind an unresolved function pointer, by such a task,
            or the timer daemon) is assumed to be created by the init code, so it never turns an init write into a
            race on its own.
            """
            if a.function not in init_funcs:
                return False
            writers = {c for c in cs if c.startswith("task:")}
            return all(other == w or w in created_by.get(other, ()) or other not in known_creation
                       for w in writers for other in task_ctx)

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
            # main()'s initialisation helpers (xxx_init) run before interrupts are enabled
            task_side = [(a, k, cs) for a, k, cs in enriched if any(c.startswith("task:") for c in cs)
                         and not (cs == {superloop} and a.function in init_funcs)]
            if not task_side:
                continue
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
                        rule_id="esqa:conc.isr-task-race",
                        title=f"Veri yarışı (ISR ↔ {'ana döngü' if cs == {superloop} else 'görev'}): {g.name}",
                        message=f"'{g.name}' kesme bağlamında ({', '.join(sorted(c[4:] for c in isr_ctx))}) değiştiriliyor ve "
                                f"{'ana döngüde' if cs == {superloop} else 'görev bağlamında'} ({', '.join(sorted(c[5:] for c in cs if c.startswith('task:')))}) kritik bölge olmadan "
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
            # task <-> task races (writes made only during initialisation are ordered by task creation)
            runtime_side = [(a, k, cs) for a, k, cs in task_side
                            if not (k in ("write", "rmw") and init_ordered(a, cs, task_ctx))]
            if len(task_ctx) >= 2 and any(k in ("write", "rmw") for _, k, _ in task_side) \
                    and not any(k in ("write", "rmw") for _, k, _ in runtime_side):
                init_only_shared.append(g.name)
                entry["issues"].append("init-only-write")
            task_side = runtime_side
            writers = {c for a, k, cs in task_side if k in ("write", "rmw") for c in cs if c.startswith("task:")}
            if len(task_ctx) >= 2 and writers:
                unprot = [(a, k, cs) for a, k, cs in task_side if not a.protected and k in ("rmw", "write")
                          and (a.file, a.line) not in reported_lines]
                multi = [(a, k, cs) for a, k, cs in unprot if len({c for c in cs if c.startswith("task:")}) >= 2 or len(task_ctx) >= 2]
                if multi:
                    a, k, cs = sorted(multi, key=lambda x: (x[1] != "rmw", x[0].line))[0]
                    late = ""
                    if a.function in init_funcs:
                        w_ctx = sorted(c[5:] for c in cs if c.startswith("task:"))
                        late = (f" '{funcs[a.function].name}' bir başlatma fonksiyonu, ancak çalışan bir görevden "
                                f"({', '.join(w_ctx[:6])}) çağrılıyor ve değişkene erişen diğer görevleri bu görev "
                                "oluşturmadı; yazma görev oluşturma ile sıralı değil (çalışma zamanında yeniden ya da geç "
                                "başlatma).")
                    out.findings.append(self.finding(
                        rule_id="esqa:conc.task-task-race", title=f"Veri yarışı (görev ↔ görev): {g.name}",
                        message=f"'{g.name}' birden fazla görev tarafından ({', '.join(sorted(c[5:] for c in task_ctx))}) mutex/kritik "
                                f"bölge olmadan {'oku-değiştir-yaz' if k == 'rmw' else 'yazma'} ile erişiliyor.{late}",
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
            "init_functions": len(init_funcs),
            "init_only_shared": sorted(set(init_only_shared)),
            "task_created_by": {c[5:]: sorted(x[5:] for x in v) for c, v in sorted(created_by.items())},
            "boot_tasks": sorted(c[5:] for c in boot_tasks),
        }
        return out


_MAX_STATES = 16  # distinct constant-argument bindings followed per function before falling back to "unknown"


def _guards_hold(site, bound: dict[int, int]) -> bool:
    """False when a guard of the call contradicts a known constant value of the caller's parameter."""
    for i, op, v in site.guards:
        if i in bound and ((op == "==" and bound[i] != v) or (op == "!=" and bound[i] == v)):
            return False
    return True


def _feasible_parents(start: str, model) -> tuple[dict[str, str | None], set[tuple[str, int, int]]]:
    """Breadth-first search over (function, known constant parameters) states. Parent links give a shortest
    feasible call chain to every reachable function; the second result is the calls (caller, line, column) that
    are never feasible from *start* because every state reaching the caller contradicts their guard.

    A function reached in more than _MAX_STATES bindings continues with no known parameters (every guard holds),
    so the search never drops a call it cannot decide."""
    funcs = model.functions
    parent: dict[str, str | None] = {start: None}
    states: dict[str, set[frozenset]] = defaultdict(set)
    taken: set[tuple[str, int, int]] = set()
    seen_calls: set[tuple[str, int, int]] = set()
    first = (start, frozenset())
    states[start].add(first[1])
    queue = deque([first])
    while queue:
        fk, binding = queue.popleft()
        bound = dict(binding)
        f = funcs[fk]
        for c in f.calls:
            pos = (fk, c.line, c.column)
            seen_calls.add(pos)
            if not _guards_hold(c, bound):
                continue
            taken.add(pos)
            targets = [model.resolve(f.file, t) for t in c.targets] if c.indirect else [model.resolve(f.file, c.callee)]
            nb = {i: v for i, v in c.const_args.items()}
            for i, j in c.param_args.items():
                if j in bound:
                    nb[i] = bound[j]
            for t in targets:
                if t is None or t not in funcs:
                    continue
                b = frozenset(nb.items()) if not c.indirect else frozenset()
                st = states[t]
                if b in st:
                    continue
                if len(st) >= _MAX_STATES:
                    b = frozenset()
                    if b in st:
                        continue
                st.add(b)
                if t not in parent:
                    parent[t] = fk
                queue.append((t, b))
    return parent, seen_calls - taken


def _chain(parent: dict[str, str | None], node: str) -> list[str]:
    out = [node]
    while parent[out[-1]] is not None:
        out.append(parent[out[-1]])
    return out[::-1]


def _creation_tree(tasks, roots: dict[str, str], model, ctx_of: dict[str, set[str]],
                   adj: dict[str, list[str]]) -> tuple[dict[str, set[str]], set[str]]:
    """Who created each task: (task context -> task contexts that created it, directly or transitively; boot tasks).

    A task's creator is the function holding its xTaskCreate call; the task contexts that reach that function
    created it. A creation site reached only from main() runs before the scheduler starts (a *boot* task). When
    the site is reached from neither - typically init code called through a driver table or another unresolved
    function pointer - the creator is unknown and the task appears in neither result.
    """
    main_key = model.resolve("", "main")
    from_main = reachable(main_key, adj) if main_key else set()
    by_file: dict[str, list] = defaultdict(list)
    for f in model.functions.values():
        by_file[f.file].append(f)
    direct: dict[str, set[str]] = {}
    boot: set[str] = set()
    for t in tasks:
        ctx = f"task:{t.entry}"
        if ctx not in roots:
            continue
        holder = next((f for f in by_file.get(t.file, []) if f.line <= t.line <= f.end_line), None)
        if holder is None:
            continue
        creators = {c for c in ctx_of.get(holder.key, set()) if c.startswith("task:")} - {ctx}
        if creators:
            direct.setdefault(ctx, set()).update(creators)
        elif holder.key in from_main:
            boot.add(ctx)
    created_by: dict[str, set[str]] = {}
    for ctx in direct:
        seen: set[str] = set()
        todo = deque(direct[ctx])
        while todo:
            c = todo.popleft()
            if c not in seen:
                seen.add(c)
                todo.extend(direct.get(c, set()))
        created_by[ctx] = seen
    return created_by, boot - set(direct)


_INIT_TOKENS = {"init", "initialize", "initialise", "setup"}


def _is_init_name(name: str) -> bool:
    """crtpInit, crtpInitTaskQueue, MX_GPIO_Init, uart_init, systemSetup -> True; uninit, initialValue -> False."""
    tokens = re.findall(r"[A-Z]+(?=[A-Z][a-z]|\d|\b|_)|[A-Z]?[a-z]+|[A-Z]+|\d+", name)
    return any(t.lower() in _INIT_TOKENS for t in tokens)
