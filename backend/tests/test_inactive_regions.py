"""Findings inside preprocessor branches the build does not compile are suppressed; the compiled side stays."""

from __future__ import annotations

from pathlib import Path

import pytest

from conftest import write_tree
from esqa.service import AnalysisRequest, analyze

pytest.importorskip("clang.cindex")

_BRANCHY = """
unsigned branchy(unsigned a, unsigned b)
{
    unsigned p = 0U;
    if (a == 1U) { p = 1U; } else if (a == 2U) { p = 2U; } else if (a == 3U) { p = 3U; }
    else if (a == 4U) { p = 4U; } else if (a == 5U) { p = 5U; } else if (a == 6U) { p = 6U; }
    else if (a == 7U) { p = 7U; } else if (a == 8U) { p = 8U; } else if (a == 9U) { p = 9U; }
    else if (a == 10U) { p = 10U; } else if (a == 11U) { p = 11U; } else if (a == 12U) { p = 12U; }
    else if (b == 1U) { p = 13U; } else if (b == 2U) { p = 14U; } else if (b == 3U) { p = 15U; }
    else if (b == 4U) { p = 16U; } else if (b == 5U) { p = 17U; } else if (b == 6U) { p = 18U; }
    else if (b == 7U) { p = 19U; } else if (b == 8U) { p = 20U; } else if (b == 9U) { p = 21U; }
    return p;
}
"""
_SIMPLE = "unsigned branchy(unsigned a, unsigned b) { return a + b; }\n"


def _src(switch: int) -> str:
    return f"#define USE_OLD ({switch})\n#if USE_OLD\n{_BRANCHY}#else\n{_SIMPLE}#endif\n"


@pytest.mark.parametrize("switch, reported", [(1, True), (0, False)])
def test_complexity_in_an_inactive_branch_is_suppressed(tmp_path: Path, switch: int, reported: bool) -> None:
    root = write_tree(tmp_path / "fw", {"src/power.c": _src(switch)})
    (root / "esqa.yml").write_text("sources:\n  include_dirs: [src]\n", encoding="utf-8")
    run, _ = analyze(AnalysisRequest(root=root, baseline="none", run_build=False,
                                     only=["architecture", "complexity"]), store=None)
    ccn = [f for f in run.findings if f.rule_id == "esqa:complexity.ccn"]
    # lizard reads the compiled view: the inactive branch is blanked before it is measured
    assert any(f.is_active for f in ccn) == reported
    if not reported:
        assert not ccn


_SWITCHED_BODY = """#include <stdio.h>
#define FIX (%d)
static char s_out[32];
unsigned limit(const char *t, unsigned a)
{
    unsigned r = 0U;
#if FIX
    r = (a > 3U) ? 1U : 0U;
    (void)snprintf(s_out, sizeof(s_out), "%%s", t);
#else
    if (a == 1U) { r = 1U; } else if (a == 2U) { r = 2U; } else if (a == 3U) { r = 3U; }
    else if (a == 4U) { r = 4U; } else if (a == 5U) { r = 5U; } else if (a == 6U) { r = 6U; }
    else if (a == 7U) { r = 7U; } else if (a == 8U) { r = 8U; } else if (a == 9U) { r = 9U; }
    else if (a == 10U) { r = 10U; } else if (a == 11U) { r = 11U; } else if (a == 12U) { r = 12U; }
    (void)snprintf(s_out, sizeof(s_out), t);
#endif
    return r;
}
"""


@pytest.mark.parametrize("fix", [0, 1])
def test_a_switch_inside_one_function_is_measured_as_compiled(tmp_path: Path, fix: int) -> None:
    root = write_tree(tmp_path / "fw", {"src/cmd.c": _SWITCHED_BODY % fix})
    (root / "esqa.yml").write_text("sources:\n  include_dirs: [src]\n", encoding="utf-8")
    run, _ = analyze(AnalysisRequest(root=root, baseline="none", run_build=False,
                                     only=["architecture", "complexity"]), store=None)
    fn = next(f for f in run.metrics["complexity"]["functions"] if f["name"] == "limit")
    ccn = [f for f in run.findings if f.rule_id == "esqa:complexity.ccn" and f.is_active]
    if fix:
        assert fn["ccn"] <= 3 and not ccn       # the #if/#else directives and the old chain are not counted
    else:
        assert fn["ccn"] > 10 and ccn
