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


_KERNEL_TREE = [
    "vendor/FreeRTOS/tasks.c", "vendor/FreeRTOS/queue.c", "vendor/FreeRTOS/include/task.h",
    "vendor/FreeRTOS/portable/GCC/ARM_CM4F/port.c", "vendor/FreeRTOS/portable/GCC/ARM_CM4F/portmacro.h",
    "vendor/FreeRTOS/portable/GCC/ARM_CM0/port.c", "vendor/FreeRTOS/portable/GCC/ARM_CM4_MPU/port.c",
    "vendor/FreeRTOS/portable/IAR/ARM_CM4F/port.c", "vendor/FreeRTOS/portable/Common/mpu_wrappers.c",
    "vendor/FreeRTOS/portable/ThirdParty/GCC/Posix/port.c",
    *[f"vendor/FreeRTOS/portable/MemMang/heap_{i}.c" for i in range(1, 6)],
    "src/main.c",
]


def test_port_selection_keeps_the_built_port_and_heap():
    from esqa.core.project import select_freertos_ports

    build = {"vendor/Kbuild": "obj-y += FreeRTOS/portable/GCC/ARM_CM4F/port.o\n"
                              "# obj-y += FreeRTOS/portable/MemMang/heap_2.o\n"
                              "obj-y += FreeRTOS/portable/MemMang/heap_4.o\n",
             # the kernel's own build description names every heap: not evidence of the product's choice
             "vendor/FreeRTOS/portable/CMakeLists.txt": "heap_1.c heap_2.c heap_3.c heap_4.c heap_5.c"}
    [sel] = select_freertos_ports(_KERNEL_TREE, ["src", "vendor/FreeRTOS/portable/GCC/ARM_CM4F/"], set(), build)
    assert (sel.kernel, sel.ports, sel.heap, sel.heap_source) == ("vendor/FreeRTOS", ["GCC/ARM_CM4F"], "heap_4", "vendor/Kbuild")
    kept = set(_KERNEL_TREE) - set(sel.excluded)
    assert {"vendor/FreeRTOS/portable/GCC/ARM_CM4F/port.c", "vendor/FreeRTOS/portable/GCC/ARM_CM4F/portmacro.h",
            "vendor/FreeRTOS/portable/MemMang/heap_4.c", "vendor/FreeRTOS/tasks.c", "src/main.c"} <= kept
    assert {"vendor/FreeRTOS/portable/GCC/ARM_CM0/port.c", "vendor/FreeRTOS/portable/IAR/ARM_CM4F/port.c",
            "vendor/FreeRTOS/portable/Common/mpu_wrappers.c", "vendor/FreeRTOS/portable/ThirdParty/GCC/Posix/port.c",
            "vendor/FreeRTOS/portable/MemMang/heap_1.c"} <= set(sel.excluded)
    assert "GCC/ARM_CM4F" in sel.note() and "heap_4" in sel.note()


def test_port_selection_from_compile_database_and_without_evidence():
    from esqa.core.project import select_freertos_ports

    compiled = {"vendor/FreeRTOS/portable/GCC/ARM_CM4_MPU/port.c", "vendor/FreeRTOS/portable/MemMang/heap_5.c",
                "vendor/FreeRTOS/portable/Common/mpu_wrappers.c"}
    [sel] = select_freertos_ports(_KERNEL_TREE, [], compiled, {})
    assert (sel.ports, sel.heap, sel.heap_source) == (["GCC/ARM_CM4_MPU"], "heap_5", "compile_commands.json")
    assert "vendor/FreeRTOS/portable/Common/mpu_wrappers.c" not in sel.excluded    # MPU port: wrappers are built
    # no include path, no build file, several heaps: nothing is dropped (e.g. analysing the kernel repository)
    assert select_freertos_ports(_KERNEL_TREE, ["src"], set(), {"Makefile": "SRC += main.c\n"}) == []


def test_unused_ports_are_not_analysed_and_heap_scheme_follows_the_build(tmp_path: Path):
    from esqa.service import AnalysisRequest, analyze

    files = {rel: "/* */\n" for rel in _KERNEL_TREE}
    files["vendor/FreeRTOS/include/task.h"] = '#define tskKERNEL_VERSION_NUMBER "V10.4.1"\n'
    files["inc/FreeRTOSConfig.h"] = "#define configTOTAL_HEAP_SIZE 4096\n#define configMINIMAL_STACK_SIZE 128\n"
    files["Makefile"] = "SRCS += vendor/FreeRTOS/portable/MemMang/heap_4.c\n"
    files["esqa.yml"] = "sources:\n  include_dirs: [inc, vendor/FreeRTOS/include, vendor/FreeRTOS/portable/GCC/ARM_CM4F]\n"
    root = tmp_path / "fw"
    make_project(root, files)
    run, _ = analyze(AnalysisRequest(root=root, baseline="none", run_build=False, only=["freertos", "sbom"]), store=None)
    kernel = run.metrics["freertos"]["kernel"]
    assert (kernel["heap_scheme"], kernel["heap_scheme_source"], kernel["port"]) == ("heap_4", "Makefile", "GCC/ARM_CM4F")
    comp = next(c for c in run.metrics["sbom"]["components"] if c["key"] == "freertos-kernel")
    assert comp["properties"]["freertos:port"] == "GCC/ARM_CM4F" and comp["properties"]["freertos:heap"] == "heap_4"
    assert "IAR/ARM_CM4F" in comp["properties"]["freertos:ports_in_tree"]
    from esqa.core.project import Project
    rels = {f.rel for f in Project(root).files}
    assert "vendor/FreeRTOS/portable/GCC/ARM_CM0/port.c" not in rels and "vendor/FreeRTOS/portable/MemMang/heap_1.c" not in rels
    assert "vendor/FreeRTOS/portable/GCC/ARM_CM4F/port.c" in rels
    tool = next(t for t in run.tools if t.name == "freertos")
    assert any("kullanılan port GCC/ARM_CM4F" in n for n in tool.notes)


def test_isr_with_alternative_definitions_is_one_vector(tmp_path: Path):
    """Two drivers selected by configuration may both define a handler: it is one vector, counted once."""
    import shutil

    from esqa.service import AnalysisRequest, analyze

    if not shutil.which("gcc"):
        pytest.skip("gcc not available for -fstack-usage")
    small = "void DMA1_Stream3_IRQHandler(void) { volatile int a = 0; (void)a; }\n"
    big = "void DMA1_Stream3_IRQHandler(void) { volatile char b[64]; b[0] = 1; (void)b; }\n"
    other = "void USART1_IRQHandler(void) { volatile int c = 0; (void)c; }\n"
    root = tmp_path / "fw"
    make_project(root, {"src/uart1.c": small, "src/spi.c": big, "src/usart.c": other,
                        "esqa.yml": "target: {toolchain: host}\n"})
    run, _ = analyze(AnalysisRequest(root=root, baseline="none", run_build=False, only=["architecture", "stack"]),
                     store=None)
    isr = run.metrics["stack"]["isr"]
    by = {h["name"]: h for h in isr["handlers"]}
    assert len(isr["handlers"]) == 2
    dma = by["DMA1_Stream3_IRQHandler"]
    assert dma["definitions"] == ["src/spi.c", "src/uart1.c"] and dma["file"] == "src/spi.c"
    assert isr["max_single"] == dma["worst_case"]
    assert isr["nested_upper_bound"] == dma["worst_case"] + by["USART1_IRQHandler"]["worst_case"]


def test_stack_results_of_a_previous_run_are_not_reused(tmp_path: Path):
    """The work directory persists: a file that no longer compiles (or is no longer analysed) must not
    contribute its old -fstack-usage output."""
    import shutil

    from esqa.service import AnalysisRequest, analyze

    if not shutil.which("gcc"):
        pytest.skip("gcc not available for -fstack-usage")
    root = tmp_path / "fw"
    make_project(root, {"src/a.c": "int alpha(void) { volatile int a = 0; return a; }\n",
                        "src/b.c": "int beta(void) { volatile int b = 0; return b; }\n",
                        "esqa.yml": "target: {toolchain: host}\n"})
    req = AnalysisRequest(root=root, baseline="none", run_build=False, only=["architecture", "stack"])
    first, _ = analyze(req, store=None)
    assert {"alpha", "beta"} <= {r["name"] for r in first.metrics["stack"]["functions"]}
    (root / "src/b.c").write_text("int beta(void) { return undeclared_symbol; }\n")
    (root / "src/a.c").unlink()
    (root / "src/c.c").write_text("int gamma_fn(void) { volatile int c = 0; return c; }\n")
    second, _ = analyze(req, store=None)
    names = {r["name"] for r in second.metrics["stack"]["functions"]}
    assert "gamma_fn" in names and "alpha" not in names and "beta" not in names
    assert any("derlenemeyen çeviri birimi: proje 1/" in n for t in second.tools if t.name == "stack" for n in t.notes)
