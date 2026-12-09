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
