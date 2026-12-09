"""Clone detection: type-2 code clones, data tables, percentage over code lines."""

from __future__ import annotations

from pathlib import Path

from esqa.analyzers.base import AnalysisContext
from esqa.analyzers.duplication import DuplicationAnalyzer, tokenize
from esqa.config import ProjectConfig

from conftest import make_project

_FILTER = """
int32_t filter_{n}(const int32_t *in, int32_t *out, uint32_t len)
{{
    int32_t acc = 0;
    /* a comment line inside the clone */

    for (uint32_t i = 0U; i < len; i++)
    {{
        acc = (acc * 3 + in[i]) / 4;
        if (acc > 1000)
        {{
            acc = 1000;
        }}
        else if (acc < -1000)
        {{
            acc = -1000;
        }}
        out[i] = acc;
    }}
    return acc;
}}
"""


def _table(name: str, values: list[int]) -> str:
    rows = ",\n    ".join(", ".join(f"0x{v:02X}" for v in values[i:i + 8]) for i in range(0, len(values), 8))
    return f"static const uint8_t {name}[] =\n{{\n    {rows}\n}};\n"


def _run(tmp_path: Path, files: dict[str, str]):
    cfg = ProjectConfig()
    cfg.thresholds.duplication_min_tokens = 40
    cfg.thresholds.duplication_min_lines = 5
    project = make_project(tmp_path, files, cfg)
    ctx = AnalysisContext(project=project, work_dir=tmp_path / ".work")
    return DuplicationAnalyzer(ctx).run()


def test_renamed_copy_is_a_code_clone(tmp_path: Path) -> None:
    out = _run(tmp_path, {"src/a.c": _FILTER.format(n="a"), "src/b.c": _FILTER.format(n="b")})
    code = [f for f in out.findings if f.severity.value != "info"]
    assert len(code) == 1 and code[0].title.startswith("Kod tekrarı")
    assert out.metrics["clone_count"] == 1
    assert out.metrics["clones"][0]["exact"] is False      # identifiers differ: type-2 clone


def test_percentage_counts_code_lines_only(tmp_path: Path) -> None:
    out = _run(tmp_path, {"src/a.c": _FILTER.format(n="a"), "src/b.c": _FILTER.format(n="b")})
    m = out.metrics
    # the comment and the blank line inside each copy are neither code lines nor duplicated lines
    assert m["duplicated_lines"] <= m["code_lines"]
    assert m["duplication_pct"] == 100.0


def test_different_data_tables_do_not_match(tmp_path: Path) -> None:
    blob_a = _table("firmware_blob", [(i * 37 + 11) & 0xFF for i in range(96)])
    blob_b = _table("crc_table", [(i * 101 + 7) & 0xFF for i in range(96)])
    out = _run(tmp_path, {"src/a.c": blob_a, "src/b.c": blob_b})
    assert out.findings == []
    assert out.metrics["duplication_pct"] == 0.0


def test_identical_tables_are_reported_as_data_clones(tmp_path: Path) -> None:
    values = [(i * 37 + 11) & 0xFF for i in range(96)]
    out = _run(tmp_path, {"src/a.c": _table("t1", values), "src/b.c": _table("t2", values)})
    assert len(out.findings) == 1
    f = out.findings[0]
    assert f.severity.value == "info" and f.title.startswith("Veri/yapılandırma tablosu")
    assert out.metrics["duplication_pct"] == 0.0           # data is not duplicated *code*
    assert out.metrics["data_clone_count"] == 1 and out.metrics["data_table_duplicated_lines"] > 0


def test_designated_initialiser_configs_are_data_clones(tmp_path: Path) -> None:
    def cfg(name: str, port: str, pin: str) -> str:
        return (f"static const PinDef {name} =\n{{\n    .port = {port},\n    .pin = {pin},\n    .mode = MODE_AF,\n"
                f"    .speed = SPEED_HIGH,\n    .pull = PULL_NONE,\n    .af = AF_TIM2,\n    .timer = TIM2,\n"
                f"    .channel = CH_{pin},\n    .polarity = POL_HIGH,\n}};\n")
    text = cfg("M1", "GPIOA", "P1") + cfg("M2", "GPIOB", "P11") + cfg("M3", "GPIOA", "P15")
    out = _run(tmp_path, {"src/motors.c": text})
    assert out.findings and all(f.severity.value == "info" for f in out.findings)
    assert out.metrics["clone_count"] == 0


def test_table_literals_keep_raw_value_but_code_literals_are_normalised() -> None:
    toks = [t.norm for t in tokenize("int x = 5; const int t[] = {1, 2, 3, 4};")]
    assert toks[3] == "$num"
    assert toks[toks.index("{") + 1:toks.index("}")] == ["1", ",", "2", ",", "3", ",", "4"]
