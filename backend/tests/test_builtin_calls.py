"""Calls spelled as compiler builtins are recorded under the library function's name.

Fortified headers (_FORTIFY_SOURCE in the macOS SDK, bionic and some glibc builds) define 'strcpy(d, s)' as
'__builtin___strcpy_chk(d, s, __builtin_object_size(d, 1))'. Without normalisation the insecure API check
missed every strcpy/sprintf of such a build. The macro is defined in the test source so that the test does
not depend on the host's C library."""

from __future__ import annotations

from pathlib import Path

import pytest

from esqa.core.codemodel import HAVE_LIBCLANG, library_name
from esqa.service import AnalysisRequest, analyze

from conftest import FAST_CONFIG, write_tree

_SRC = """\
#define strcpy(d, s) __builtin___strcpy_chk(d, s, __builtin_object_size(d, 1))
#define sprintf(d, ...) __builtin___sprintf_chk(d, 0, __builtin_object_size(d, 1), __VA_ARGS__)
static char buf[8];
void name_set(const char *in)
{
    strcpy(buf, in);
}
void name_fmt(int v)
{
    sprintf(buf, "%d", v);
}
void name_copy(const char *in, unsigned long n)
{
    __builtin_memcpy(buf, in, n);
}
"""


@pytest.mark.parametrize(("spelled", "library"), [
    ("__builtin___strcpy_chk", "strcpy"),
    ("__builtin___memcpy_chk", "memcpy"),
    ("__builtin___vsnprintf_chk", "vsnprintf"),
    ("__builtin_memcpy", "memcpy"),
    ("__builtin_strlen", "strlen"),
    ("__builtin_sprintf", "sprintf"),
    ("__builtin_alloca", "alloca"),
    ("__builtin_expect", "__builtin_expect"),        # not a library function: unchanged
    ("__builtin_object_size", "__builtin_object_size"),
    ("strcpy", "strcpy"),
    ("my__builtin___strcpy_chk", "my__builtin___strcpy_chk"),
])
def test_library_name(spelled: str, library: str) -> None:
    assert library_name(spelled) == library


@pytest.mark.skipif(not HAVE_LIBCLANG, reason="libclang not available")
def test_fortified_calls_are_reported_as_insecure_api(tmp_path: Path) -> None:
    root = write_tree(tmp_path / "fw", {"esqa.yml": FAST_CONFIG, "src/name.c": _SRC})
    run, _ = analyze(AnalysisRequest(root=root, baseline="none", only=["insecure_api"], run_build=False), store=None)
    found = {(f.rule_id, f.location.line) for f in run.findings}
    assert ("esqa:api.strcpy", 6) in found
    assert ("esqa:api.sprintf", 10) in found
