"""FreeRTOS task discovery: direct calls, wrapper macros with ``##`` token pasting, macro task names."""

from __future__ import annotations

from pathlib import Path

import pytest

from esqa.core.cmacro import expand_function_macros, split_args
from esqa.core.rtos import discover_tasks

from conftest import make_project

_FILES = {
    "Inc/FreeRTOSConfig.h": "#define configMINIMAL_STACK_SIZE ((unsigned short)150)\n",
    "Inc/config.h": """
#define STAB_TASK_NAME      "STABILIZER"
#define STAB_TASK_PRI       5
#define STAB_TASK_STACKSIZE (3 * configMINIMAL_STACK_SIZE)
#define LOG_TASK_NAME       "LOG"
#define LOG_TASK_STACKSIZE  (2 * configMINIMAL_STACK_SIZE)
""",
    "Inc/static_mem.h": """
#define STATIC_MEM_TASK_ALLOC(NAME, STACK_DEPTH) \\
  static const int osSys_ ## NAME ## StackDepth = (STACK_DEPTH); \\
  static StackType_t osSys_ ## NAME ## StackBuffer[(STACK_DEPTH)]; \\
  static StaticTask_t osSys_ ## NAME ## TaskBuffer;
#define STATIC_MEM_TASK_CREATE(NAME, FUNCTION, TASK_NAME, PARAMETERS, PRIORITY) \\
  xTaskCreateStatic((FUNCTION), (TASK_NAME), osSys_ ## NAME ## StackDepth, (PARAMETERS), (PRIORITY), \\
                    osSys_ ## NAME ## StackBuffer, &osSys_ ## NAME ## TaskBuffer)
""",
    "Inc/rtos.h": """
typedef unsigned int StackType_t;
typedef struct { int dummy; } StaticTask_t;
typedef void (*TaskFunction_t)(void *);
void *xTaskCreateStatic(TaskFunction_t fn, const char *name, unsigned depth, void *arg, unsigned prio,
                        StackType_t *stack, StaticTask_t *tcb);
int xTaskCreate(TaskFunction_t fn, const char *name, unsigned depth, void *arg, unsigned prio, void **handle);
""",
    "Src/stabilizer.c": """
#include "../Inc/FreeRTOSConfig.h"
#include "../Inc/config.h"
#include "../Inc/rtos.h"
#include "../Inc/static_mem.h"

static void stabilizerTask(void *param);
STATIC_MEM_TASK_ALLOC(stabilizerTask, STAB_TASK_STACKSIZE);

void stabilizerInit(void)
{
  STATIC_MEM_TASK_CREATE(stabilizerTask, stabilizerTask,
                         STAB_TASK_NAME, 0, STAB_TASK_PRI);
}

static void stabilizerTask(void *param) { (void)param; for (;;) { } }
""",
    "Src/log.c": """
#include "../Inc/FreeRTOSConfig.h"
#include "../Inc/config.h"
#include "../Inc/rtos.h"

static void logTask(void *param) { (void)param; for (;;) { } }

void logInit(void)
{
  (void)xTaskCreate(logTask, LOG_TASK_NAME, LOG_TASK_STACKSIZE, 0, 2, 0);
}
""",
}


def _by_entry(tasks):
    return {t.entry: t for t in tasks}


def test_split_args_and_expansion_keep_lines():
    assert split_args('a, f(b, c), "x,y", {1, 2}') == ["a", "f(b, c)", '"x,y"', "{1, 2}"]
    fm = {"M": (["N", "V"], "int pre_ ## N ## _post = (V); const char *s_ ## N = #N;")}
    text = "M(foo,\n  1 + 2);\nint after;\n"
    out = expand_function_macros(text, fm)
    assert "int pre_foo_post = (1 + 2);" in out
    assert 'const char *s_foo = "foo";' in out
    assert out.count("\n") == text.count("\n")  # line numbers after the invocation are unchanged


@pytest.mark.parametrize("with_model", [False, True])
def test_wrapper_macro_tasks_resolve_stack_priority_and_name(tmp_path: Path, with_model: bool):
    project = make_project(tmp_path, _FILES)
    model = None
    if with_model:
        pytest.importorskip("clang.cindex")
        from esqa.core.codemodel import build_code_model

        model = build_code_model(project, jobs=1)
    tasks, _ = discover_tasks(project, model, word_size=4)
    by = _by_entry(tasks)
    assert set(by) == {"stabilizerTask", "logTask"}

    stab = by["stabilizerTask"]
    assert stab.api == "xTaskCreateStatic"
    assert (stab.file, stab.line) == ("Src/stabilizer.c", 12)
    assert stab.stack_expr == "STAB_TASK_STACKSIZE"
    assert stab.stack_bytes == 3 * 150 * 4
    assert stab.priority == 5
    assert stab.name == "STABILIZER"

    log = by["logTask"]
    assert log.stack_bytes == 2 * 150 * 4
    assert log.priority == 2
    assert log.name == "LOG"  # macro task name resolved to its string value


def test_call_after_preprocessor_line_or_keyword_is_not_a_declaration(tmp_path: Path):
    """``#endif`` / ``else`` written before a creation call are not a return type (Crazyflie extrx.c)."""
    files = dict(_FILES)
    files["Src/extrx.c"] = """
#include "../Inc/FreeRTOSConfig.h"
#include "../Inc/config.h"
#include "../Inc/rtos.h"
#include "../Inc/static_mem.h"

static void extRxTask(void *param);
static void auxTask(void *param);
BaseType_t xTaskCreate(void (*f)(void *), const char *n, unsigned d, void *p, unsigned pr, void *h);
STATIC_MEM_TASK_ALLOC(extRxTask, STAB_TASK_STACKSIZE);

void extRxInit(int spektrum)
{
#ifdef ENABLE_SPEKTRUM
  uart1Init();
#endif
  STATIC_MEM_TASK_CREATE(extRxTask, extRxTask, "EXTRX", 0, 2);
  if (spektrum) { } else xTaskCreate(auxTask, "AUX", 200, 0, 1, 0);
}

static void extRxTask(void *param) { (void)param; for (;;) { } }
static void auxTask(void *param) { (void)param; for (;;) { } }
"""
    project = make_project(tmp_path, files)
    tasks, _ = discover_tasks(project, None, word_size=4)
    by = _by_entry(tasks)
    assert {"extRxTask", "auxTask"} <= set(by)
    assert (by["extRxTask"].name, by["extRxTask"].stack_bytes, by["extRxTask"].line) == ("EXTRX", 3 * 150 * 4, 17)
    assert (by["auxTask"].name, by["auxTask"].stack_bytes) == ("AUX", 800)
    assert not [t for t in tasks if t.file == "Src/extrx.c" and t.line == 9]  # the prototype is not a task


_HEAP_CFG = """
#define configTOTAL_HEAP_SIZE            ((size_t)4096)
#define configMINIMAL_STACK_SIZE         ((unsigned short)128)
#define configUSE_TIMERS                 1
#define configTIMER_TASK_STACK_DEPTH     256
#define configCHECK_FOR_STACK_OVERFLOW   2
#define configSUPPORT_STATIC_ALLOCATION  {static}
"""


@pytest.mark.parametrize("static_kernel", [0, 1])
def test_heap_budget_counts_only_heap_allocated_tasks(tmp_path: Path, static_kernel: int):
    """xTaskCreateStatic stacks (and, with static allocation, the idle/timer tasks) are not heap demand."""
    from esqa.service import AnalysisRequest, analyze

    files = dict(_FILES)
    files["Inc/FreeRTOSConfig.h"] = _HEAP_CFG.format(static=static_kernel)
    files["Inc/config.h"] = files["Inc/config.h"].replace("(3 * configMINIMAL_STACK_SIZE)", "(16 * configMINIMAL_STACK_SIZE)")
    root = tmp_path / "fw"
    make_project(root, files)
    (root / "esqa.yml").write_text("sources:\n  include_dirs: [Inc]\n", encoding="utf-8")
    run, _ = analyze(AnalysisRequest(root=root, baseline="none", run_build=False, only=["freertos"]), store=None)
    kernel = run.metrics["freertos"]["kernel"]
    rows = {r["entry"]: r for r in run.metrics["freertos"]["tasks"]}
    assert rows["stabilizerTask"]["allocation"] == "static"     # 8 KiB static stack: not heap demand
    assert rows["logTask"]["allocation"] == "dynamic"
    log_demand = 2 * 128 * 4 + 100
    kernel_demand = 0 if static_kernel else (128 * 4 + 100) + (256 * 4 + 100)
    assert kernel["estimated_heap_demand"] == log_demand + kernel_demand
    assert not [f for f in run.findings if f.rule_id == "esqa:rtos.heap-budget"]


_FAULT_SRC = {
    "Inc/FreeRTOSConfig.h": "#define configMINIMAL_STACK_SIZE ((unsigned short)128)\n#define configTOTAL_HEAP_SIZE ((size_t)65536)\n",
    "Inc/rtos.h": """
typedef void (*TaskFunction_t)(void *);
int xTaskCreate(TaskFunction_t fn, const char *name, unsigned depth, void *arg, unsigned prio, void **handle);
void assertFail(const char *exp, const char *file, int line);
#define ASSERT(e) if (e) ; else assertFail(#e, __FILE__, __LINE__)
""",
    "Src/fault.c": """
#include "../Inc/rtos.h"
extern void diag_store(volatile char *p, int n);
void assertFail(const char *exp, const char *file, int line)
{
    volatile char report[1024];          /* deep, rarely executed error path */
    report[0] = exp[0]; report[1] = file[0]; report[2] = (char)line;
    diag_store(report, 3);
    for (;;) { }
}
""",
    "Src/worker.c": """
#include "../Inc/rtos.h"
static int check(int v) { ASSERT(v < 100); return v + 1; }
static void worker(void *arg) { volatile int n = 0; (void)arg; for (;;) { n = check(n); } }
void worker_start(void) { (void)xTaskCreate(worker, "WORKER", 200, 0, 2, 0); }
""",
}


def test_stack_fault_handler_paths_are_reported_separately(tmp_path: Path):
    """A task sized for nominal operation is not 'critical overflow' because of an assert handler deep frame."""
    import shutil

    from esqa.service import AnalysisRequest, analyze

    if not shutil.which("gcc"):
        pytest.skip("gcc not available for -fstack-usage")
    root = tmp_path / "fw"
    make_project(root, _FAULT_SRC)
    (root / "esqa.yml").write_text("target: {toolchain: host}\nsources:\n  include_dirs: [Inc]\n", encoding="utf-8")
    run, _ = analyze(AnalysisRequest(root=root, baseline="none", run_build=False,
                                     only=["architecture", "stack", "freertos"]), store=None)
    fns = {r["name"]: r for r in run.metrics["stack"]["functions"]}
    assert fns["worker"]["fault_handlers"] == ["assertFail"]
    assert fns["worker"]["worst_case_with_faults"] >= fns["worker"]["worst_case"] + 1024
    assert "assertFail" in fns["worker"]["fault_path"] and "assertFail" not in fns["worker"]["path"]
    task = next(r for r in run.metrics["freertos"]["tasks"] if r["entry"] == "worker")
    assert task["status"] == "ok" and task["fault_path_overflow"] is True
    rules = {f.rule_id: f for f in run.findings}
    assert "esqa:rtos.task-stack-overflow" not in rules
    fault = rules["esqa:rtos.task-stack-fault-path"]
    assert fault.severity.value == "medium" and "assertFail" in fault.message
