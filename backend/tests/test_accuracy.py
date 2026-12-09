"""End-to-end accuracy regression on the intentionally defective sample firmware.

Runs the complete tool chain (ARM GCC build, cppcheck + MISRA, clang-tidy, GCC analyzer, semgrep, gitleaks and
all built-in analyzers) on a copy of ``samples/demo-firmware`` and compares the result with the ground truth in
``expected_findings.yaml``. Enable with ``pytest --run-slow``.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from esqa.evaluation import evaluate_accuracy
from esqa.service import AnalysisRequest, analyze

from conftest import SAMPLE_FIRMWARE

REQUIRED_TOOLS = ("arm-none-eabi-gcc", "make", "cppcheck", "clang-tidy", "semgrep", "gitleaks", "lizard")


@pytest.mark.slow
def test_sample_firmware_ground_truth(tmp_path: Path) -> None:
    missing = [t for t in REQUIRED_TOOLS if shutil.which(t) is None]
    if missing:
        pytest.skip(f"tool chain incomplete: {', '.join(missing)}")
    root = tmp_path / "demo-firmware"
    shutil.copytree(SAMPLE_FIRMWARE, root, ignore=shutil.ignore_patterns("build", ".esqa"))

    run, gate = analyze(AnalysisRequest(root=root, baseline="none", run_build=True))
    assert run.status == "completed", run.error
    failed = {t.name: t.error for t in run.tools if t.error}
    assert not failed, failed

    res = evaluate_accuracy(run, root / "expected_findings.yaml", root)
    m = res["metrics"]
    assert res["missed_ids"] == [], f"missed injected defects: {res['missed_ids']}"
    assert m["recall_pct"] == 100.0
    # every high/critical finding outside the ground truth must be explained (true or false positive)
    assert m["unclassified_high_findings"] == 0
    # verified extra defects (classified true positives) must keep being reported
    assert res["lost_extra_true_positives"] == [], res["lost_extra_true_positives"]
    assert m["clean_file_false_positives"] <= 3
    # memory analysis works on the real ELF / map file
    assert run.summary.ram_total and run.summary.flash_total and run.summary.max_stack_bytes
    # the defective firmware must never pass the gate
    assert not gate.passed
