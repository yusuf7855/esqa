"""Concurrency analyzer: ISR-unsafe RTOS calls are reported once per call site with the call chain as evidence."""

from __future__ import annotations

from pathlib import Path

import pytest

from esqa.service import AnalysisRequest, analyze

from conftest import write_tree

pytest.importorskip("clang.cindex")

_SRC = {
    "Inc/rtos.h": """
typedef void *SemaphoreHandle_t;
int xQueueSemaphoreTake(SemaphoreHandle_t s, unsigned t);
int xQueueGenericSend(SemaphoreHandle_t s, const void *p, unsigned t, int pos);
""",
    "Src/bus.c": """
#include "../Inc/rtos.h"
static SemaphoreHandle_t s_lock;
void bus_send(const unsigned char *d, unsigned n)
{
    (void)d; (void)n;
    (void)xQueueSemaphoreTake(s_lock, 10U);
    (void)xQueueGenericSend(s_lock, 0, 0U, 0);
}
void status_led(int on)
{
    unsigned char b = (unsigned char)on;
    bus_send(&b, 1U);
}
""",
    "Src/it.c": """
void status_led(int on);
void USART1_IRQHandler(void) { status_led(1); }
void TIM2_IRQHandler(void) { status_led(0); }
""",
}


def test_isr_unsafe_call_has_one_finding_per_site_with_call_chain(tmp_path: Path) -> None:
    root = write_tree(tmp_path / "fw", _SRC)
    (root / "esqa.yml").write_text("sources:\n  include_dirs: [Inc]\n", encoding="utf-8")
    run, _ = analyze(AnalysisRequest(root=root, baseline="none", run_build=False,
                                     only=["architecture", "concurrency"]), store=None)
    hits = [f for f in run.findings if f.rule_id == "esqa:conc.isr-unsafe-call"]
    # two ISRs reach each of the two blocking calls: two findings, not four
    assert sorted(f.location.line for f in hits) == [7, 8]
    f = hits[0]
    assert f.extra["isr_contexts"] == ["TIM2_IRQHandler", "USART1_IRQHandler"]
    assert f.extra["call_chain"][1:] == ["status_led", "bus_send", "xQueueSemaphoreTake"]
    assert set(f.extra["chains_by_isr"]) == {"TIM2_IRQHandler", "USART1_IRQHandler"}
    assert " → status_led → bus_send → xQueueSemaphoreTake" in f.message
    assert [r.note for r in f.related][-1] == "status_led → bus_send"   # call sites as evidence
    assert f.extra["via_function_pointer"] is False and f.confidence.value == "high"


_TASKS = {
    "Inc/rtos.h": """
typedef void *QueueHandle_t;
typedef void (*TaskFunction_t)(void *);
QueueHandle_t xQueueGenericCreate(unsigned n, unsigned sz, unsigned char type);
int xQueueReceive(QueueHandle_t q, void *p, unsigned t);
int xTaskCreate(TaskFunction_t fn, const char *name, unsigned depth, void *arg, unsigned prio, void **handle);
""",
    "Src/comm.c": """
#include "../Inc/rtos.h"
static QueueHandle_t s_queue;          /* written once during init, then only read */
static int s_isInit;
static unsigned s_packets;             /* updated by both tasks at run time */
static void rxTask(void *arg);
static void txTask(void *arg);
static void commInitQueues(void) { s_queue = xQueueGenericCreate(8U, 4U, 0U); }
void commInit(void)
{
    commInitQueues();
    s_isInit = 1;
    (void)xTaskCreate(rxTask, "RX", 256U, 0, 2U, 0);
    (void)xTaskCreate(txTask, "TX", 256U, 0, 2U, 0);
}
static void rxTask(void *arg) { int v; (void)arg; for (;;) { if (s_isInit) { (void)xQueueReceive(s_queue, &v, 10U); s_packets++; } } }
static void txTask(void *arg) { int v; (void)arg; for (;;) { (void)xQueueReceive(s_queue, &v, 10U); s_packets++; } }
""",
    "Src/main.c": """
#include "../Inc/rtos.h"
void commInit(void);
static void systemTask(void *arg) { (void)arg; commInit(); for (;;) { } }   /* init runs inside a task */
int main(void) { (void)xTaskCreate(systemTask, "SYS", 512U, 0, 2U, 0); return 0; }
""",
}


def test_init_only_writes_are_not_task_races_but_runtime_updates_are(tmp_path: Path) -> None:
    root = write_tree(tmp_path / "fw", _TASKS)
    (root / "esqa.yml").write_text("sources:\n  include_dirs: [Inc]\n", encoding="utf-8")
    run, _ = analyze(AnalysisRequest(root=root, baseline="none", run_build=False,
                                     only=["architecture", "concurrency"]), store=None)
    races = {f.extra["variable"] for f in run.findings if f.rule_id == "esqa:conc.task-task-race"}
    assert races == {"s_packets"}
    assert {"s_queue", "s_isInit"} <= set(run.metrics["concurrency"]["init_only_shared"])


_LATE_INIT = {
    "Inc/rtos.h": _TASKS["Inc/rtos.h"],
    "Src/app.c": """
#include "../Inc/rtos.h"
static int s_limit;            /* set by limit_init() */
static int s_mode;             /* set by mode_init() */
void limit_init(void) { s_limit = 100; }
void mode_init(void) { s_mode = 1; }
static void readerTask(void *arg) { volatile int x; (void)arg; for (;;) { x = s_limit + s_mode; } }
static void ownerTask(void *arg) { volatile int y; (void)arg; limit_init(); for (;;) { y = s_mode; } }   /* init inside a running task */
int main(void)
{
    mode_init();                                                              /* before the scheduler: ordered */
    (void)xTaskCreate(readerTask, "RD", 256U, 0, 2U, 0);
    (void)xTaskCreate(ownerTask, "OWN", 256U, 0, 1U, 0);
    return 0;
}
""",
}


def test_init_write_inside_a_running_task_races_with_tasks_it_did_not_create(tmp_path: Path) -> None:
    root = write_tree(tmp_path / "fw", _LATE_INIT)
    (root / "esqa.yml").write_text("sources:\n  include_dirs: [Inc]\n", encoding="utf-8")
    run, _ = analyze(AnalysisRequest(root=root, baseline="none", run_build=False,
                                     only=["architecture", "concurrency"]), store=None)
    races = {f.extra["variable"]: f for f in run.findings if f.rule_id == "esqa:conc.task-task-race"}
    # readerTask was created in main and may run before ownerTask calls limit_init()
    assert set(races) == {"s_limit"}
    assert races["s_limit"].location.line == 5
    assert "limit_init" in races["s_limit"].message and "ownerTask" in races["s_limit"].message
    assert "s_limit" not in run.metrics["concurrency"]["init_only_shared"]
    # s_mode is read by both tasks but written only in main() before the scheduler starts: no race


_GUARDED = {
    "Inc/rtos.h": _SRC["Inc/rtos.h"],
    "Src/led.c": """
#include "../Inc/rtos.h"
typedef enum { LED_RED = 0, LED_GREEN, LED_RADIO } led_t;
static SemaphoreHandle_t s_lock;
static void radio_send(void) { (void)xQueueSemaphoreTake(s_lock, 10U); }
static void led_force(led_t led) {
    if (led == LED_RADIO && s_lock != 0) { radio_send(); }
}
void led_set(led_t led) { led_force(led); }
void show_fault(void) { led_set(LED_RED); led_set(LED_GREEN); }
void show_radio(void) { led_set(LED_RADIO); }
void show_moved(led_t led) { led = LED_RADIO; led_force(led); }
static void radio_maybe(int ch) { if (ch != 3) { radio_send(); } }
void ping(void) { radio_maybe(2); }
""",
    "Src/it.c": """
void show_fault(void);
void show_radio(void);
void show_moved(int led);
void ping(void);
void HardFault_Handler(void) { show_fault(); }
""",
}


@pytest.mark.parametrize("isr_body, reported", [
    # Crazyflie's fault handlers: ledShowFaultPattern() passes LED constants whose syslink branch never runs
    ("show_fault();", False),
    # the guarded branch does run for this constant
    ("show_radio();", True),
    # the parameter is reassigned before the guard: the caller's constant says nothing about it
    ("show_moved(0);", True),
    # an inequality guard holds for the constant passed
    ("ping();", True),
])
def test_isr_reach_follows_constant_arguments_into_guards(tmp_path: Path, isr_body: str, reported: bool) -> None:
    src = dict(_GUARDED)
    src["Src/it.c"] = _GUARDED["Src/it.c"].replace("show_fault();", isr_body)
    root = write_tree(tmp_path / "fw", src)
    (root / "esqa.yml").write_text("sources:\n  include_dirs: [Inc]\n", encoding="utf-8")
    run, _ = analyze(AnalysisRequest(root=root, baseline="none", run_build=False,
                                     only=["architecture", "concurrency"]), store=None)
    hits = [f for f in run.findings if f.rule_id == "esqa:conc.isr-unsafe-call"]
    assert bool(hits) == reported, [f.message for f in hits]


def test_call_through_a_table_member_targets_only_what_that_member_is_initialised_with(tmp_path: Path) -> None:
    """Crazyflie: estimator.c calls estimatorFunctions[e].deinit() (always NULL) from systemTask; the table's
    .update functions run only in stabilizerTask. Resolving deinit() to every function of the table made the
    sensor fusion state look shared by both tasks."""
    from esqa.core.codemodel import build_code_model
    from esqa.core.project import Project

    root = write_tree(tmp_path / "fw", {"Src/est.c": """
typedef struct { void (*init)(void); void (*deinit)(void); void (*update)(int); const char *name; } Fns;
void a_init(void) {}
void b_init(void) {}
void a_update(int x) { (void)x; }
static Fns tab[] = {
    { .init = a_init, .deinit = ((void *)0), .update = a_update, .name = "a" },
    { b_init, 0, a_update, "b" },
};
void run(int e) { tab[e].init(); tab[e].deinit(); tab[e].update(1); }
"""})
    model = build_code_model(Project(root))
    targets = {c.table_field: sorted(c.targets) for c in model.functions["run"].calls}
    assert targets == {"init": ["a_init", "b_init"], "deinit": [], "update": ["a_update"]}


@pytest.mark.parametrize("buffer, protected", [("((void *)0)", True), ("0", True), ("&s_item", False)])
def test_semaphore_take_from_isr_protects_but_a_queue_receive_does_not(tmp_path: Path, buffer: str,
                                                                       protected: bool) -> None:
    """Crazyflie console.c: xSemaphoreTakeFromISR(synch, &w) is xQueueReceiveFromISR(synch, NULL, &w)."""
    from esqa.core.codemodel import build_code_model
    from esqa.core.project import Project

    root = write_tree(tmp_path / "fw", {"Src/c.c": f"""
typedef void *QueueHandle_t;
int xQueueReceiveFromISR(QueueHandle_t q, void *buf, long *woken);
int xQueueGiveFromISR(QueueHandle_t q, long *woken);
static QueueHandle_t s_sync;
static int s_item;
static int s_size;
void put_from_isr(void)
{{
    long w;
    if (xQueueReceiveFromISR(s_sync, {buffer}, &w) == 1) {{
        s_size++;
        (void)xQueueGiveFromISR(s_sync, &w);
    }}
}}
"""})
    model = build_code_model(Project(root))
    acc = [a for a in model.functions["put_from_isr"].accesses if a.var.endswith("s_size")]
    assert acc and all(a.protected == protected for a in acc)


@pytest.mark.parametrize("third_call, protected", [
    ("", True),                                   # every call holds the lock
    ("void unlocked(void) { send_msg(); }", False),  # one call does not
    ("void (*cb)(void) = send_msg;", False),         # address taken: callers unknown
])
def test_function_called_only_under_a_lock_has_protected_accesses(tmp_path: Path, third_call: str,
                                                                    protected: bool) -> None:
    """Crazyflie console.c: consoleSendMessage() runs only between xSemaphoreTake(synch) and xSemaphoreGive()."""
    from esqa.core.codemodel import build_code_model
    from esqa.core.project import Project

    root = write_tree(tmp_path / "fw", {"Src/c.c": f"""
int xSemaphoreTake(void *s, unsigned t);
int xSemaphoreGive(void *s);
static void *s_sync;
static int s_size;
static void send_msg(void) {{ s_size = 0; }}
static void helper(void) {{ send_msg(); }}
void put(void) {{ if (xSemaphoreTake(s_sync, 10U) == 1) {{ s_size++; send_msg(); xSemaphoreGive(s_sync); }} }}
void flush(void) {{ (void)xSemaphoreTake(s_sync, 10U); helper(); (void)xSemaphoreGive(s_sync); }}
{third_call}
"""})
    model = build_code_model(Project(root))
    (fn,) = [f for f in model.functions.values() if f.name == "send_msg"]
    assert fn.accesses and all(a.protected == protected for a in fn.accesses)


def test_semaphore_give_ends_the_locked_region_wherever_it_is_in_the_body(tmp_path: Path) -> None:
    """xSemaphoreGive expands to xQueueGenericSend, a give only in a function that takes a lock. The body is not
    walked in source order: a give nested after a take in another block was dropped, so every access after it
    looked protected (Crazyflie usddeck.c: usdRecordWriteError(openStatus) after xSemaphoreGive(logFileMutex))."""
    from esqa.core.codemodel import build_code_model
    from esqa.core.project import Project

    root = write_tree(tmp_path / "fw", {"Src/c.c": """
int xQueueSemaphoreTake(void *s, unsigned t);
int xQueueGenericSend(void *q, const void *p, unsigned t, int pos);
static void *s_mutex;
static int s_a, s_b, s_c;
void writer(int ok)
{
    (void)xQueueSemaphoreTake(s_mutex, 10U);
    if (ok) {
        s_a = 1;
        { (void)xQueueGenericSend(s_mutex, 0, 0U, 0); }
    } else {
        s_b = 1;
    }
    s_c = 1;
}
void sender(void) { (void)xQueueGenericSend(s_mutex, &s_a, 0U, 0); s_a = 2; }
"""})
    model = build_code_model(Project(root))
    prot = {a.var.rsplit("@", 1)[-1]: a.protected for a in model.functions["writer"].accesses
            if a.kind == "write"}
    assert prot["s_a"] is True and prot["s_c"] is False
    # a queue send in a function that takes no lock is not a give
    assert not model.functions["sender"].lock_events


def test_give_before_an_early_return_does_not_end_the_locked_region_after_the_block(tmp_path: Path) -> None:
    """Crazyflie usddeck.c usddeckWriteEventData(): take; if (!enabled) { give; return; } ++stats; give."""
    from esqa.core.codemodel import build_code_model
    from esqa.core.project import Project

    root = write_tree(tmp_path / "fw", {"Src/c.c": """
int xQueueSemaphoreTake(void *s, unsigned t);
int xQueueGenericSend(void *q, const void *p, unsigned t, int pos);
static void *s_mutex;
static int s_enabled, s_count, s_late;
void producer(void)
{
    (void)xQueueSemaphoreTake(s_mutex, 10U);
    if (!s_enabled) {
        (void)xQueueGenericSend(s_mutex, 0, 0U, 0);
        return;
    }
    ++s_count;
    (void)xQueueGenericSend(s_mutex, 0, 0U, 0);
}
void conditional_give(int f)
{
    (void)xQueueSemaphoreTake(s_mutex, 10U);
    if (f) {
        (void)xQueueGenericSend(s_mutex, 0, 0U, 0);
    }
    s_late = 1;
}
"""})
    model = build_code_model(Project(root))
    count = [a for a in model.functions["producer"].accesses if a.var.endswith("s_count")]
    assert count and all(a.protected for a in count)
    # without a return the give may have run: the access after the block is not protected
    late = [a for a in model.functions["conditional_give"].accesses if a.var.endswith("s_late")]
    assert late and not any(a.protected for a in late)


def test_bare_metal_main_loop_races_with_interrupts(tmp_path: Path) -> None:
    """Without an RTOS the main loop is the thread interrupts preempt: an unprotected read-modify-write there
    races with an ISR write; main's init helpers (run before interrupts are enabled) and a write inside a
    __disable_irq()/__enable_irq() region do not."""
    root = write_tree(tmp_path / "fw", {
        "Src/it.c": """
extern unsigned g_rx_count;
extern unsigned g_flags;
extern unsigned g_cfg;
void USART3_IRQHandler(void) { g_rx_count++; g_flags |= 1U; g_cfg = 2U; }
""",
        "Src/main.c": """
void __disable_irq(void);
void __enable_irq(void);
unsigned g_rx_count;
unsigned g_flags;
unsigned g_cfg;
static void board_init(void) { g_cfg = 0U; }
int main(void)
{
    board_init();
    for (;;) {
        g_rx_count = g_rx_count + 1U;
        __disable_irq();
        g_flags &= ~1U;
        __enable_irq();
    }
}
""",
    })
    (root / "esqa.yml").write_text("sources:\n  include_dirs: [Src]\n", encoding="utf-8")
    run, _ = analyze(AnalysisRequest(root=root, baseline="none", run_build=False,
                                     only=["architecture", "concurrency"]), store=None)
    races = {f.extra.get("variable"): f for f in run.findings if f.rule_id == "esqa:conc.isr-task-race"}
    assert set(races) == {"g_rx_count"}
    assert "ana döngü" in races["g_rx_count"].title and races["g_rx_count"].severity.value == "high"


def test_rtos_project_main_is_not_a_superloop_context(tmp_path: Path) -> None:
    """With RTOS tasks main() only creates them and starts the scheduler; it is not a concurrent context."""
    root = write_tree(tmp_path / "fw", {
        "Src/main.c": """
typedef void (*TaskFunction_t)(void *);
int xTaskCreate(TaskFunction_t f, const char *n, unsigned short s, void *p, unsigned pr, void *h);
void vTaskStartScheduler(void);
unsigned g_count;
static void worker(void *p) { (void)p; for (;;) { } }
void TIM2_IRQHandler(void) { g_count++; }
int main(void)
{
    g_count = 0U;
    (void)xTaskCreate(worker, "w", 128U, 0, 1U, 0);
    vTaskStartScheduler();
    g_count = g_count + 1U;
    return 0;
}
""",
    })
    (root / "esqa.yml").write_text("sources:\n  include_dirs: [Src]\n", encoding="utf-8")
    run, _ = analyze(AnalysisRequest(root=root, baseline="none", run_build=False,
                                     only=["architecture", "concurrency"]), store=None)
    assert not [f for f in run.findings if f.rule_id == "esqa:conc.isr-task-race"]
