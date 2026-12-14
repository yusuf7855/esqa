"""cppcheck runs with the GNU library: builtins behind likely()/unlikely() are not implicit declarations (MISRA 17.3)."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from conftest import write_tree
from esqa.service import AnalysisRequest, analyze

_SRC = {
    "src/sched.c": """
#define unlikely(x) __builtin_expect(!!(x), 0)
int timer_check(int a, int b);
int timer_check(int a, int b)
{
    if (unlikely(a > b)) {
        return 1;
    }
    return a;
}
""",
}


@pytest.mark.parametrize("gnu", [True, False])
def test_builtins_are_not_implicit_declarations(tmp_path: Path, gnu: bool) -> None:
    if not shutil.which("cppcheck"):
        pytest.skip("cppcheck not installed")
    root = write_tree(tmp_path / "fw", _SRC)
    opts = "" if gnu else "\n    options:\n      gnu_library: false"
    (root / "esqa.yml").write_text(f"analyzers:\n  cppcheck:\n    enabled: true{opts}\n", encoding="utf-8")
    run, _ = analyze(AnalysisRequest(root=root, baseline="none", run_build=False, only=["cppcheck", "misra"]), store=None)
    lines = sorted(f.location.line for f in run.findings if f.rule_id == "misra-c2012-17.3")
    if not lines and not gnu:
        pytest.skip("this cppcheck MISRA add-on does not check Rule 17.3")
    # __builtin_expect behind unlikely() reads as an undeclared function only without the GNU library
    assert lines == ([] if gnu else [6])


def test_signed_right_shift_below_the_width_is_not_undefined(tmp_path: Path) -> None:
    """Crazyflie 2231bbf, CMSIS arm_math.h clip_q63_to_q31(): cppcheck reports ``(q31_t) x >> 31`` and
    ``x >> 63`` as undefined behaviour (shiftTooManyBitsSigned). C11 6.5.7p5 defines a right shift by less than
    the width (implementation-defined for a negative value); the left shifts stay reported."""
    from esqa.analyzers.cppcheck import _is_right_shift, _shift_below_width

    f = tmp_path / "a.c"
    f.write_text("int f(int x, long long y) { return (x >> 31) + (int)(y >> 63) + (x << 31) + (1 << 31); }\n",
                 encoding="utf-8")
    line = f.read_text().splitlines()[0]
    cols = [i + 1 for i in range(len(line)) if line.startswith((">>", "<<"), i)]
    assert [_is_right_shift(str(f), 1, c) for c in cols] == [True, True, False, False]
    assert _shift_below_width("Shifting signed 32-bit value by 31 bits is undefined behaviour")
    assert not _shift_below_width("Shifting signed 32-bit value by 32 bits is undefined behaviour")
    if shutil.which("cppcheck"):
        root = write_tree(tmp_path / "fw", {"src/a.c": line + "\n"})
        (root / "esqa.yml").write_text("target:\n  toolchain: host\n", encoding="utf-8")
        run, _ = analyze(AnalysisRequest(root=root, baseline="none", run_build=False, only=["cppcheck"]), store=None)
        hits = sorted(f.location.column for f in run.findings if f.rule_id == "cppcheck:shiftTooManyBitsSigned")
        assert hits == cols[2:]          # only the two left shifts


def test_compiler_macros_let_cppcheck_past_a_compiler_check(tmp_path: Path) -> None:
    """CMSIS cmsis_compiler.h stops with '#error Unknown compiler' unless __GNUC__ is defined; cppcheck predefines
    no compiler macros and silently skipped such units (Crazyflie 2231bbf: 441 of 550)."""
    if not shutil.which("cppcheck"):
        pytest.skip("cppcheck not installed")
    src = {
        "inc/cmsis_compiler.h": "#if defined(__GNUC__)\n#define __STATIC_INLINE static inline\n"
                                "#else\n#error Unknown compiler.\n#endif\n",
        "src/a.c": '#include "../inc/cmsis_compiler.h"\nint f(void) { int b[4]; return b[4]; }\n',
    }

    def run(opts: str):
        root = write_tree(tmp_path / f"fw{len(opts)}", src)
        (root / "esqa.yml").write_text("target:\n  toolchain: host\n" + opts, encoding="utf-8")
        r, _ = analyze(AnalysisRequest(root=root, baseline="none", run_build=False, only=["cppcheck"]), store=None)
        tool = next(t for t in r.tools if t.name == "cppcheck")
        return {f.rule_id for f in r.findings if f.location.file == "src/a.c"}, tool.notes, r

    found, notes, r = run("")
    assert "cppcheck:arrayIndexOutOfBounds" in found
    assert r.metrics["cppcheck"]["compiler_macros"] is True and not r.metrics["cppcheck"]["error_directives"]
    found, notes, _ = run("analyzers:\n  cppcheck:\n    options:\n      compiler_macros: false\n")
    assert "cppcheck:arrayIndexOutOfBounds" not in found          # the unit stopped at #error
    assert any("#error" in n and "inc/cmsis_compiler.h:4" in n for n in notes), notes
