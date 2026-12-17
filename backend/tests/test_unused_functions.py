"""Unused-function rule: uses the AST cannot see are not reported, genuinely unreferenced functions still are."""

from __future__ import annotations

from pathlib import Path

import pytest

from conftest import write_tree
from esqa.service import AnalysisRequest, analyze

pytest.importorskip("clang.cindex")

_SRC = {
    "src/sched.h": """
#define DECL_COMMAND(FUNC, MSG) extern char __cmd_##FUNC
#define __section(S) __attribute__((section(S)))
#define __visible __attribute__((externally_visible))
void reg_handler(void);
void alt_impl(void);
""",
    # registration macro: the function is only named in a macro argument (stringified/pasted by the macro)
    "src/cmds.c": """
#include "sched.h"
void command_ping(unsigned *args) { (void)args; }
DECL_COMMAND(command_ping, "ping");
void reg_handler(void) { }
""",
    # start-up section and constructor attributes make functions reachable without a call
    "src/boot.c": """
#include "sched.h"
void __visible __section(".init3")
early_init(void) { }
__attribute__((constructor)) static void ctor_fn(void) { }
""",
    # a translation unit with errors: the call sits in an expression clang drops (undeclared CONFIG_ macro)
    "src/broken.c": """
static unsigned compute(unsigned a, unsigned b) { return a / b; }
unsigned setup(void) { return compute(48000000u, CONFIG_FREQUENCY); }
int main(void) { (void)setup(); return 0; }
""",
    # configuration alternatives: one definition per architecture, the generic code binds to one of them
    "src/arch_a/impl.c": "void alt_impl(void) { }\n",
    "src/arch_b/impl.c": "void alt_impl(void) { }\n",
    "src/use.c": '#include "sched.h"\nvoid use(void) { alt_impl(); }\n',
    # genuinely unused: only a prototype, a comment and a string mention it
    "src/dead.c": """
#include "sched.h"
void really_dead(void);
/* really_dead() was used by the old driver */
const char *msg = "really_dead";
void really_dead(void) { }
static int dead_static(int x) { return x + 1; }
""",
}


def test_hidden_uses_are_not_reported_and_dead_code_still_is(tmp_path: Path) -> None:
    root = write_tree(tmp_path / "fw", _SRC)
    (root / "esqa.yml").write_text("sources:\n  include_dirs: [src]\n", encoding="utf-8")
    run, _ = analyze(AnalysisRequest(root=root, baseline="none", run_build=False, only=["architecture"]), store=None)
    unused = {f.function for f in run.findings if f.rule_id == "esqa:arch.unused-function"}
    assert "really_dead" in unused and "dead_static" in unused
    for name in ("command_ping", "early_init", "ctor_fn", "compute", "alt_impl", "main"):
        assert name not in unused, name


def test_own_header_with_the_prototype_is_not_an_unused_include(tmp_path: Path) -> None:
    """A module includes its header so the compiler checks the definition against the prototype (MISRA 8.4);
    an include nothing in the file needs is still reported."""
    root = write_tree(tmp_path / "fw", {
        "src/crc.h": "unsigned crc(const unsigned char d[], unsigned n);\nextern unsigned crc_calls;\n",
        "src/other.h": "unsigned other(void);\n",
        "src/crc.c": '#include "crc.h"\n#include "other.h"\nunsigned crc_calls;\n'
                     "unsigned crc(const unsigned char d[], unsigned n) { return (n != 0U) ? d[0] : 0U; }\n",
        "src/var.h": "extern int counter;\n",
        "src/var.c": '#include "var.h"\nint counter = 1;\n',
    })
    (root / "esqa.yml").write_text("sources:\n  include_dirs: [src]\n", encoding="utf-8")
    run, _ = analyze(AnalysisRequest(root=root, baseline="none", run_build=False, only=["architecture"]), store=None)
    unused = {(f.location.file, f.title.split(": ", 1)[1]) for f in run.findings if f.rule_id == "esqa:arch.unused-include"}
    assert ("src/crc.c", "src/crc.h") not in unused
    assert ("src/var.c", "src/var.h") not in unused
    assert ("src/crc.c", "src/other.h") in unused
