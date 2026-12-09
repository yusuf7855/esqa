"""FreeRTOS specific analysis: task stack sizing (static worst case vs.
allocated), kernel configuration review, heap budget and run-time statistics
(CPU load / stack high water marks captured on target)."""

from __future__ import annotations

import json
import re
from pathlib import Path

from ..core.cmacro import collect_macros, eval_int
from ..core.codemodel import get_code_model
from ..core.rtos import discover_tasks
from ..knowledge import advice_for
from ..models import Category, Confidence
from .base import Analyzer, AnalyzerOutput, register

TCB_BYTES = 100  # approx. sizeof(TCB_t) on Cortex-M incl. heap_4 block header
# APIs whose stack and TCB are supplied by the application: they never draw from configTOTAL_HEAP_SIZE
STATIC_TASK_APIS = {"xTaskCreateStatic", "xTaskCreateRestrictedStatic"}


def parse_runtime_stats(text: str) -> dict[str, dict]:
    """Parse vTaskList() / vTaskGetRunTimeStats() dumps or ESQA JSON."""
    tasks: dict[str, dict] = {}
    t = text.strip()
    if t.startswith("{") or t.startswith("["):
        data = json.loads(t)
        rows = data.get("tasks", data) if isinstance(data, dict) else data
        for r in rows:
            tasks[str(r["name"])] = {k: r.get(k) for k in ("state", "priority", "hwm_words", "cpu_pct", "runtime", "max_exec_us", "period_ms")}
        return tasks
    for line in t.splitlines():
        parts = [x for x in re.split(r"\t+|\s{2,}", line.strip()) if x]
        if len(parts) >= 5 and parts[1] in ("X", "R", "B", "S", "D") and parts[2].isdigit() and parts[3].isdigit():
            tasks.setdefault(parts[0], {})
            tasks[parts[0]].update({"state": parts[1], "priority": int(parts[2]), "hwm_words": int(parts[3])})
        elif len(parts) >= 3 and parts[1].isdigit() and re.match(r"^<?\d+%$", parts[2]):
            tasks.setdefault(parts[0], {})
            tasks[parts[0]].update({"runtime": int(parts[1]), "cpu_pct": float(parts[2].strip("<%") or 0)})
    return tasks


@register
class FreeRTOSAnalyzer(Analyzer):
    name = "freertos"
    title = "FreeRTOS task & kernel analysis"
    description = "Task stack sizing vs. static worst case, kernel configuration safety review, heap budget and measured run-time statistics."
    category = Category.MEMORY
    after = ("stack", "architecture", "concurrency")

    def _find_config(self) -> Path | None:
        p = self.project
        if p.config.memory.freertos_config:
            c = p.root / p.config.memory.freertos_config
            return c if c.is_file() else None
        for f in p.files:
            if f.rel.endswith("FreeRTOSConfig.h"):
                return f.path
        return None

    def run(self) -> AnalyzerOutput:
        out = AnalyzerOutput()
        p = self.project
        cfg_path = self._find_config()
        tasks = self.ctx.get("rtos_tasks")
        if tasks is None:
            model = get_code_model(self.ctx) if p.config.is_enabled("architecture") else None
            tasks, _ = discover_tasks(p, model, p.config.memory.stack_type_size)
        if cfg_path is None and not tasks:
            out.notes.append("FreeRTOS kullanımı tespit edilmedi (FreeRTOSConfig.h veya görev oluşturma çağrısı yok)")
            out.metrics = {"detected": False}
            return out
        macros = collect_macros([cfg_path]) if cfg_path else {}
        all_macros = collect_macros([f.path for f in p.files if f.is_header])
        all_macros.update(macros)

        def cv(name: str):
            return eval_int(all_macros[name], all_macros) if name in all_macros else None

        word = p.config.memory.stack_type_size
        kernel = {
            "config_file": str(cfg_path.relative_to(p.root)) if cfg_path else None,
            "total_heap": cv("configTOTAL_HEAP_SIZE"), "minimal_stack_words": cv("configMINIMAL_STACK_SIZE"),
            "timer_stack_words": cv("configTIMER_TASK_STACK_DEPTH") if cv("configUSE_TIMERS") else None,
            "check_stack_overflow": cv("configCHECK_FOR_STACK_OVERFLOW"), "malloc_failed_hook": cv("configUSE_MALLOC_FAILED_HOOK"),
            "max_priorities": cv("configMAX_PRIORITIES"), "tick_rate_hz": cv("configTICK_RATE_HZ"),
            "use_timers": cv("configUSE_TIMERS"), "assert_defined": "configASSERT" in all_macros or bool(re.search(r"#\s*define\s+configASSERT\s*\(", cfg_path.read_text(errors="replace") if cfg_path else "")),
            "run_time_stats": cv("configGENERATE_RUN_TIME_STATS"), "trace_facility": cv("configUSE_TRACE_FACILITY"),
            "max_syscall_prio": cv("configLIBRARY_MAX_SYSCALL_INTERRUPT_PRIORITY"),
            **_heap_scheme(p),
            "static_allocation": cv("configSUPPORT_STATIC_ALLOCATION") == 1,
            "version": None,
        }
        out.notes.extend(sel.note() for sel in p.rtos_ports)
        for f in p.files:
            if f.rel.endswith("task.h") and "FreeRTOS" in f.rel or f.rel.endswith("FreeRTOS/Source/include/task.h"):
                m = re.search(r'tskKERNEL_VERSION_NUMBER\s+"V?([\d.]+)', f.path.read_text(errors="replace"))
                if m:
                    kernel["version"] = m.group(1)
                    break
        fpu = any("fpv" in a or "hard" in a for a in p.toolchain.target_flags) or any(
            re.search(r"ARM_CM(4F|7|33|55|85)", f.rel) for f in p.files)
        overhead = int(self.options.get("context_overhead", 200 if fpu else 68))
        stack_results = self.ctx.get("stack_results") or {}
        runtime = {}
        rt_path = p.config.memory.runtime_stats
        if rt_path and (p.root / rt_path).is_file():
            try:
                runtime = parse_runtime_stats((p.root / rt_path).read_text(errors="replace"))
            except (ValueError, KeyError) as exc:
                out.notes.append(f"runtime stats could not be parsed: {exc}")
        margin = p.config.thresholds.task_stack_margin_pct / 100.0
        task_rows = []
        heap_demand = 0
        heap_tasks = 0
        for t in tasks:
            sr = stack_results.get(t.entry)
            worst = sr["worst_case"] if sr else None
            unbounded = bool(sr and sr["unbounded"])
            required = (worst + overhead) if worst is not None else None
            worst_faults = sr.get("worst_case_with_faults") if sr else None
            fault_required = (worst_faults + overhead) if worst_faults is not None and worst_faults > (worst or 0) else None
            alloc = t.stack_bytes
            status = "unknown"
            if alloc and required is not None:
                if required > alloc:
                    status = "overflow"
                elif required * (1 + margin) > alloc:
                    status = "low-margin"
                else:
                    status = "ok"
            if unbounded and status == "ok":
                status = "unbounded"
            meas = runtime.get(t.name) or runtime.get(t.entry) or {}
            used_meas = None
            if meas.get("hwm_words") is not None and alloc:
                used_meas = alloc - int(meas["hwm_words"]) * word
            row = {
                "name": t.name, "entry": t.entry, "api": t.api, "file": t.file, "line": t.line,
                "stack_expr": t.stack_expr, "allocated": alloc, "worst_case": worst, "overhead": overhead,
                "required": required, "status": status, "unbounded": unbounded,
                "usage_pct": round(100.0 * required / alloc, 1) if (alloc and required) else None,
                "path": sr["path"] if sr else [], "priority": t.priority, "measured_used": used_meas,
                "measured_hwm_words": meas.get("hwm_words"), "cpu_pct": meas.get("cpu_pct"),
                "unknown_callees": sr["unknown_callees"] if sr else [], "estimated_callees": sr["estimated_callees"] if sr else [],
                "allocation": "static" if t.api in STATIC_TASK_APIS else "dynamic", "notes": list(t.notes),
                "fault_path_required": fault_required, "fault_path": sr.get("fault_path", []) if sr else [],
                "fault_handlers": sr.get("fault_handlers", []) if sr else [],
                "fault_path_overflow": bool(alloc and fault_required and fault_required > alloc),
            }
            task_rows.append(row)
            if alloc and row["allocation"] == "dynamic":
                heap_demand += alloc + TCB_BYTES
                heap_tasks += 1
            std = {"IEC 61508-3": ["Table A.2 (static resource allocation)"], "MISRA C:2012": ["Dir 4.1"]}
            if status == "overflow":
                out.findings.append(self.finding(
                    rule_id="esqa:rtos.task-stack-overflow", title=f"Görev stack taşması riski: {t.name} ({alloc} B < {required} B)",
                    message=f"'{t.name}' görevine {t.stack_expr} → {alloc} bayt stack ayrılmış; giriş fonksiyonu '{t.entry}' için statik en kötü durum "
                            f"{worst} bayt + {overhead} bayt bağlam/kesme çerçevesi = {required} bayt gerekiyor. Zincir: {' → '.join(row['path'][:8])}.",
                    file=t.file, line=t.line, severity="critical", kind="task-stack-overflow", category=Category.MEMORY,
                    cwe=[121, 770], standards=std, recommendation=advice_for("task-stack-overflow"), confidence=Confidence.HIGH,
                    extra=row,
                ))
            elif status == "low-margin":
                out.findings.append(self.finding(
                    rule_id="esqa:rtos.task-stack-margin", title=f"Yetersiz stack payı: {t.name} (%{row['usage_pct']})",
                    message=f"'{t.name}' için gereken {required} bayt, ayrılan {alloc} baytın %{row['usage_pct']}'i; önerilen pay %{int(margin * 100)}.",
                    file=t.file, line=t.line, severity="medium", kind="task-stack-overflow", category=Category.MEMORY,
                    cwe=[770], standards=std, recommendation=advice_for("task-stack-overflow"), confidence=Confidence.HIGH, extra=row,
                ))
            elif unbounded:
                out.findings.append(self.finding(
                    rule_id="esqa:rtos.task-stack-unbounded", title=f"Görev stack'i statik olarak sınırlanamıyor: {t.name}",
                    message=f"'{t.entry}' çağrı zincirinde özyineleme veya VLA/alloca var; stack ihtiyacı statik olarak hesaplanamaz.",
                    file=t.file, line=t.line, severity="medium", kind="task-stack-overflow", category=Category.MEMORY,
                    cwe=[674, 770], standards=std, recommendation=advice_for("recursion"), confidence=Confidence.MEDIUM, extra=row,
                ))
            if row["fault_path_overflow"] and status in ("ok", "low-margin", "unbounded"):
                handlers = ", ".join(row["fault_handlers"]) or "hata işleyici"
                out.findings.append(self.finding(
                    rule_id="esqa:rtos.task-stack-fault-path",
                    title=f"Hata işleyici yolunda stack yetersiz: {t.name} ({alloc} B < {fault_required} B)",
                    message=f"Normal çalışmada '{t.name}' için {required} bayt yeterli; ancak bu görevden çağrılan bir "
                            f"doğrulama hatası ({handlers}) en derin noktada tetiklenirse işleyici ile birlikte {fault_required} "
                            f"bayt gerekir, ayrılan {alloc} bayt. Taşma, hata kaydını/teşhis bilgisini bozabilir. "
                            f"Yol: {' → '.join(row['fault_path'][:12])}",
                    file=t.file, line=t.line, severity="medium", kind="task-stack-overflow", category=Category.MEMORY,
                    cwe=[121, 770], standards=std, confidence=Confidence.MEDIUM, extra=row,
                    recommendation="Hata işleyiciyi yığını az kullanacak şekilde sadeleştirin (ör. önce kesmeleri kapatıp "
                                   "MSP'ye geçin, printf/LED sürücüsü yerine doğrudan kayıt + reset), ya da görev stack'ini "
                                   "hata yolunu da karşılayacak kadar büyütün. Yol gerçekleşemiyorsa (ör. koşula bağlı dal) "
                                   "gerekçesiyle bastırın.",
                ))
            if used_meas is not None and alloc and meas.get("hwm_words", 99) * word < 0.1 * alloc:
                out.findings.append(self.finding(
                    rule_id="esqa:rtos.task-hwm", title=f"Ölçülen stack kullanımı kritik: {t.name}",
                    message=f"Hedefte ölçülen high-water-mark {meas['hwm_words']} word; ayrılan stack'in %90'ından fazlası kullanılmış.",
                    file=t.file, line=t.line, severity="high", kind="task-stack-overflow", category=Category.MEMORY,
                    cwe=[770], recommendation=advice_for("task-stack-overflow"), confidence=Confidence.HIGH,
                ))
        # kernel tasks: with configSUPPORT_STATIC_ALLOCATION the idle and timer tasks use the memory the
        # application returns from vApplicationGetIdleTaskMemory / vApplicationGetTimerTaskMemory
        if not kernel["static_allocation"]:
            if kernel["minimal_stack_words"]:
                heap_demand += kernel["minimal_stack_words"] * word + TCB_BYTES
                heap_tasks += 1
            if kernel["timer_stack_words"]:
                heap_demand += kernel["timer_stack_words"] * word + TCB_BYTES
                heap_tasks += 1
        kernel["estimated_heap_demand"] = heap_demand
        kernel["heap_tasks"] = heap_tasks
        cfg_file = kernel["config_file"] or (tasks[0].file if tasks else "")
        if kernel["total_heap"] and heap_demand > kernel["total_heap"]:
            out.findings.append(self.finding(
                rule_id="esqa:rtos.heap-budget", title="FreeRTOS heap'i görevler için yetersiz",
                message=f"Heap'ten oluşturulan {heap_tasks} görevin stack + TCB tahmini {heap_demand} bayt, "
                        f"configTOTAL_HEAP_SIZE {kernel['total_heap']} bayt (xTaskCreateStatic görevleri dahil değil; "
                        "kuyruk, semafor ve pvPortMalloc kullanımları da bu bütçeden düşer).",
                file=cfg_file, line=1, severity="high", kind="memory-budget", category=Category.MEMORY, cwe=[770],
                recommendation="configTOTAL_HEAP_SIZE değerini artırın veya statik görev oluşturma (xTaskCreateStatic) kullanın.",
                confidence=Confidence.MEDIUM,
            ))
        if cfg_path:
            text = cfg_path.read_text(errors="replace")

            def line_of(macro: str) -> int:
                for i, ln in enumerate(text.splitlines(), 1):
                    if re.search(rf"#\s*define\s+{macro}\b", ln):
                        return i
                return 1

            rel_cfg = kernel["config_file"]
            if not kernel["check_stack_overflow"]:
                out.findings.append(self.finding(
                    rule_id="esqa:rtos.cfg-stack-check", title="configCHECK_FOR_STACK_OVERFLOW kapalı",
                    message="Görev stack taşmaları çalışma zamanında tespit edilmiyor.", file=rel_cfg,
                    line=line_of("configCHECK_FOR_STACK_OVERFLOW"), severity="medium", kind="task-stack-overflow",
                    category=Category.MEMORY, recommendation="configCHECK_FOR_STACK_OVERFLOW 2 yapın ve vApplicationStackOverflowHook tanımlayın.",
                    confidence=Confidence.HIGH, standards={"IEC 61508-3": ["Table A.2 (defensive programming)"]},
                ))
            if not kernel["malloc_failed_hook"] and kernel["heap_scheme"] not in (None, "heap_1"):
                out.findings.append(self.finding(
                    rule_id="esqa:rtos.cfg-malloc-hook", title="configUSE_MALLOC_FAILED_HOOK kapalı",
                    message="Heap tükenmesi sessizce NULL dönüşü ile sonuçlanır.", file=rel_cfg,
                    line=line_of("configUSE_MALLOC_FAILED_HOOK"), severity="low", kind="memory-budget",
                    category=Category.MEMORY, recommendation="configUSE_MALLOC_FAILED_HOOK 1 yapın.", confidence=Confidence.HIGH,
                ))
            if not kernel["assert_defined"]:
                out.findings.append(self.finding(
                    rule_id="esqa:rtos.cfg-assert", title="configASSERT tanımlı değil",
                    message="Çekirdek içi tutarlılık kontrolleri devre dışı.", file=rel_cfg, line=1, severity="low",
                    kind="memory-budget", category=Category.MEMORY, recommendation="configASSERT() tanımlayın (geliştirme ve test sürümlerinde).",
                    confidence=Confidence.HIGH, standards={"IEC 61508-3": ["Table A.3 (defensive programming)"]},
                ))
        cpu = None
        if runtime:
            idle = runtime.get("IDLE") or runtime.get("Idle") or {}
            if idle.get("cpu_pct") is not None:
                cpu = round(100.0 - float(idle["cpu_pct"]), 1)
                if cpu > float(self.options.get("cpu_load_warning_pct", 80)):
                    out.findings.append(self.finding(
                        rule_id="esqa:rtos.cpu-load", title=f"Yüksek CPU yükü (%{cpu})",
                        message=f"Ölçülen toplam CPU yükü %{cpu} (IDLE %{idle['cpu_pct']}); zamanlama payı yetersiz.",
                        file=rt_path or "", line=0, severity="medium", kind="memory-budget", category=Category.MEMORY,
                        recommendation="Görev periyotlarını/önceliklerini gözden geçirin; uzun süren işlemleri bölün.",
                        confidence=Confidence.HIGH,
                    ))
        out.metrics = {
            "detected": True, "kernel": kernel, "tasks": task_rows, "context_overhead": overhead, "fpu": fpu,
            "runtime": runtime, "cpu_load_pct": cpu, "runtime_source": rt_path if runtime else None,
        }
        return out


def _heap_scheme(p) -> dict:
    """The heap implementation the build uses: the port selection's evidence (compile database, build files,
    a single heap_N.c), else the only heap_N.c among the analysed files. Several candidates and no evidence:
    unknown, rather than the first file found."""
    for sel in p.rtos_ports:
        if sel.heap:
            return {"heap_scheme": sel.heap, "heap_scheme_source": sel.heap_source,
                    "port": ", ".join(sel.ports) or None}
    heaps = sorted({Path(f.rel).stem for f in p.files if re.search(r"(^|/)heap_[1-5]\.c$", f.rel)})
    return {"heap_scheme": heaps[0] if len(heaps) == 1 else None,
            "heap_scheme_source": "analiz edilen tek heap dosyası" if len(heaps) == 1 else
                                  (f"belirlenemedi: {', '.join(heaps)}" if heaps else None),
            "port": next((", ".join(sel.ports) for sel in p.rtos_ports if sel.ports), None)}
