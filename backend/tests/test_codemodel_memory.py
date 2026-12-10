"""Code model: parsed translation units do not pile up while the walker is busy.

With ``ThreadPoolExecutor.map`` every unit was submitted at once; parsed TUs waited for the single-threaded walker
in libclang's native memory (Crazyflie, 551 units: 1.7 GB peak, 263 MB with a bounded window)."""

from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor

from esqa.core.codemodel import _bounded_map


def test_bounded_map_keeps_order_and_limits_pending_results() -> None:
    lock = threading.Lock()
    alive = 0      # results produced and not yet consumed (a parsed TU held in memory)
    peak = 0

    def parse(i: int) -> int:
        nonlocal alive, peak
        time.sleep(0.001 * (i % 3))         # out-of-order completion
        with lock:
            alive += 1
            peak = max(peak, alive)
        return i

    out = []
    with ThreadPoolExecutor(max_workers=4) as ex:
        for r in _bounded_map(ex, parse, range(60), window=8):
            time.sleep(0.002)                # a walker slower than the parsers
            out.append(r)
            with lock:
                alive -= 1
    assert out == list(range(60))
    assert peak <= 8 + 1, peak          # the window plus the unit being walked (ex.map: all 60)


def test_bounded_map_handles_fewer_items_than_the_window() -> None:
    with ThreadPoolExecutor(max_workers=2) as ex:
        assert list(_bounded_map(ex, lambda x: x * 2, [1, 2], window=8)) == [2, 4]
        assert list(_bounded_map(ex, lambda x: x, [], window=8)) == []
