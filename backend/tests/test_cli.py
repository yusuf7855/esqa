"""Command line: exit codes, run specifiers (latest, <project>:latest, JSON file) and triage rules."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from esqa.cli import EXIT_ERROR, EXIT_GATE, EXIT_OK, main

from conftest import FAST_ANALYZERS, FAST_CONFIG, MAIN_C, UTIL_C, UTIL_H, write_tree


@pytest.fixture
def analysed(tmp_path: Path) -> Path:
    root = write_tree(tmp_path / "fw", {
        "esqa.yml": FAST_CONFIG,
        "src/main.c": MAIN_C, "src/util.c": UTIL_C, "src/util.h": UTIL_H,
    })
    rc = main(["analyze", str(root), "--baseline", "none", "--only", ",".join(FAST_ANALYZERS),
               "--project", "fw", "--format", "json", "--out", str(tmp_path / "out"), "-q"])
    assert rc == EXIT_GATE  # gets() is a critical finding: the default gate fails
    return tmp_path


def test_gate_latest_and_project_latest(analysed: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["gate", "latest"]) == EXIT_GATE
    assert main(["gate", "fw:latest"]) == EXIT_GATE
    out = capsys.readouterr().out
    assert "FAIL" in out


def test_gate_from_json_file(analysed: Path) -> None:
    report = next((analysed / "out").glob("*.json"))
    assert main(["gate", str(report)]) == EXIT_GATE


def test_report_latest(analysed: Path) -> None:
    out = analysed / "rep"
    assert main(["report", "latest", "--format", "md,csv", "--out", str(out)]) == EXIT_OK
    assert {p.suffix for p in out.iterdir()} >= {".md", ".csv"}


def test_unknown_run_is_usage_error_not_gate_failure(analysed: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["gate", "no-such-run"]) == EXIT_ERROR
    assert main(["gate", "other:latest"]) == EXIT_ERROR
    assert "hata:" in capsys.readouterr().err


def test_latest_without_projects(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["gate", "latest"]) == EXIT_ERROR
    assert "kayıtlı proje yok" in capsys.readouterr().err


def test_latest_is_ambiguous_with_two_projects(analysed: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = write_tree(analysed / "fw2", {"esqa.yml": FAST_CONFIG, "src/util.c": UTIL_C, "src/util.h": UTIL_H})
    main(["analyze", str(root), "--baseline", "none", "--only", "complexity", "--project", "fw2",
          "--format", "json", "--out", str(analysed / "out2"), "-q", "--no-fail"])
    assert main(["gate", "latest"]) == EXIT_ERROR
    assert "fw2" in capsys.readouterr().err
    assert main(["gate", "fw2:latest"]) == EXIT_OK


def test_triage_requires_justification_for_dismissal(analysed: Path, capsys: pytest.CaptureFixture[str]) -> None:
    report = json.loads(next((analysed / "out").glob("*.json")).read_text(encoding="utf-8"))
    gets = next(f for f in report["findings"] if f["rule_id"] == "esqa:api.gets")
    fp = gets["fingerprint"]
    assert main(["triage", "fw", fp, "false_positive"]) == EXIT_ERROR
    assert "gerekçe" in capsys.readouterr().err
    assert main(["triage", "fw", fp, "false_positive", "--comment", "   "]) == EXIT_ERROR
    assert main(["triage", "fw", fp, "confirmed"]) == EXIT_OK  # non-dismissing states need no comment
    assert main(["triage", "fw", fp, "accepted_risk", "--comment", "debug build only", "--author", "qa"]) == EXIT_OK
    capsys.readouterr()
    main(["gate", "fw:latest"])
    out = capsys.readouterr().out
    assert "OK  0 toplam kritik" in out  # gets() was the only critical finding; it is now an accepted risk


def test_unwritable_data_dir_is_usage_error_with_remedy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                        capsys: pytest.CaptureFixture[str]) -> None:
    root = write_tree(tmp_path / "fw", {"esqa.yml": FAST_CONFIG, "src/main.c": MAIN_C})
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("x", encoding="utf-8")
    monkeypatch.setenv("ESQA_DATA_DIR", str(blocker / "esqa"))  # mkdir below a regular file fails
    rc = main(["analyze", str(root), "--baseline", "none", "--only", "complexity", "--format", "json",
               "--out", str(tmp_path / "out"), "-q"])
    assert rc == EXIT_ERROR
    err = capsys.readouterr().err
    assert "veritabanı açılamadı" in err and "--no-store" in err and "Traceback" not in err
    # the same run without history storage succeeds
    assert main(["analyze", str(root), "--baseline", "none", "--only", "complexity", "--format", "json",
                 "--out", str(tmp_path / "out"), "-q", "--no-store"]) in (EXIT_OK, EXIT_GATE)
