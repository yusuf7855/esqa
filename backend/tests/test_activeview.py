"""Text-level analyzers read the compiled configuration: inactive #if branches and lizard's condition depth."""
from __future__ import annotations

from esqa.analyzers.complexity import block_nesting
from esqa.core.activeview import blank_inactive

SWITCHED = """int f(int a)
{
#if FIX
    while (a > 0)
    {
        a--;
    }
#else
    if (a == 1) { return 1; }
    if (a == 2) { return 2; }
#endif
    return 0;
}
"""


def test_inactive_branch_and_conditionals_are_blanked_with_line_numbers_kept() -> None:
    # libclang reports the skipped range between the directive lines: here the #if branch (lines 3..8)
    out = blank_inactive(SWITCHED, [(3, 8)])
    assert out.count("\n") == SWITCHED.count("\n")
    lines = out.splitlines()
    assert "while" not in out and "#if" not in out and "#else" not in out and "#endif" not in out
    assert lines[8].strip() == "if (a == 1) { return 1; }"     # line 9 is unchanged and in place
    assert blank_inactive(SWITCHED, None) == SWITCHED
    assert blank_inactive(SWITCHED, []) == SWITCHED


def test_complexity_of_a_switched_function_counts_only_the_compiled_side() -> None:
    import lizard

    fa = lizard.FileAnalyzer(lizard.get_extensions(["nd", "cognitive"]))
    both = fa.analyze_source_code("t.c", SWITCHED).function_list[0].cyclomatic_complexity
    active = fa.analyze_source_code("t.c", blank_inactive(SWITCHED, [(3, 8)])).function_list[0].cyclomatic_complexity
    assert active == 3 and both > active


def test_block_nesting_counts_blocks_not_condition_operators() -> None:
    flat = "int f(void)\n{\n    if ((a != 0) && (b != 0) && (c != 0) && (d != 0))\n    {\n        r = 1;\n    }\n}"
    assert block_nesting(flat) == 1
    assert block_nesting("int f(void)\n{\n    if (a) { if (b) { if (c) { r = 1; } } }\n}") == 3
    chain = "int f(void)\n{\n    for (;;) { if (x) { y(); } else if (z) { w(); } else { q(); } }\n}"
    assert block_nesting(chain) == 2
    init = "int f(void)\n{\n    static const int t[2][2] = { {1, 2}, {3, 4} };\n    struct s v = {0};\n    return t[0][0];\n}"
    assert block_nesting(init) == 0
    noise = "int f(void)\n{\n    /* { { { */ const char *s = \"{{{\"; switch (x) { case 1: { y(); break; } default: break; }\n}"
    assert block_nesting(noise) == 2
    ternary = "unsigned f(void)\n{\n    return ((e == 0) && (p != q) && (*p == '\\0')) ? 1U : 0U;\n}"
    assert block_nesting(ternary) == 0
