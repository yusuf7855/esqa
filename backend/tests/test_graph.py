"""Graph helpers: reported cycles must not depend on hash-seeded set iteration order."""

from __future__ import annotations

import os
import subprocess
import sys

from esqa.core.graph import cycles, find_cycle_path

_SCRIPT = """
from esqa.core.graph import cycles, find_cycle_path
edges = {"assertFail": {"motorsStop", "ledShowFaultPattern", "zzz"}, "motorsStop": {"motorsSetRatio"},
         "motorsSetRatio": {"assertFail"}, "ledShowFaultPattern": {"ledSet"}, "ledSet": {"assertFail"}, "zzz": set()}
comp = cycles(list(edges), edges)[0]
print(" ".join(find_cycle_path(comp, edges)))
"""


def test_cycle_path_is_independent_of_hash_seed():
    outs = set()
    for seed in ("1", "2", "3", "4"):
        env = dict(os.environ, PYTHONHASHSEED=seed)
        outs.add(subprocess.run([sys.executable, "-c", _SCRIPT], env=env, capture_output=True, text=True, check=True).stdout)
    assert outs == {"assertFail ledShowFaultPattern ledSet assertFail\n"}


def test_cycles_find_self_loops_and_ignore_dags():
    edges = {"a": ["a"], "b": ["c"], "c": []}
    assert cycles(list(edges), edges) == [["a"]]
    assert find_cycle_path(["a"], edges) == ["a", "a"]
