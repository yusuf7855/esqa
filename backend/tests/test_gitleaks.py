"""gitleaks: generic-rule matches that are C identifiers are not hardcoded secrets; literals still are."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from esqa.analyzers.gitleaks import _is_identifier_reference
from esqa.service import AnalysisRequest, analyze

from conftest import write_tree


@pytest.mark.parametrize("line, match, col, expected", [
    ("  CRYP->K1LR = CRYP_KeyInitStruct->CRYP_Key1Left;", "CRYP_KeyInitStruct->REDACTED;", 17, True),
    ("  CRYP_InitStruct->CRYP_KeySize = CRYP_KeySize_128b;", "CRYP_KeySize = REDACTED;", 21, True),
    ('const char *api_key = "a1B2c3D4e5F6g7H8i9J0";', 'api_key = "REDACTED"', 14, False),   # literal
    ('const char *api_key = "a1B2c3D4e5F6g7H8i9J0";', 'api_key = "REDACTED', 14, False),
    ("uint32_t api_key = 0x1a2b3c4d5e6f;", "api_key = REDACTED;", 11, False),                    # number
    ("x = token;", "x = REDACTED;", 40, False),                                                   # columns disagree
])
def test_identifier_reference(line: str, match: str, col: int, expected: bool) -> None:
    assert _is_identifier_reference(line, {"Match": match, "StartColumn": col}) is expected


@pytest.mark.skipif(not shutil.which("gitleaks"), reason="gitleaks not installed")
def test_generic_identifier_matches_are_filtered_but_literals_reported(tmp_path: Path) -> None:
    root = write_tree(tmp_path / "fw", {
        "src/cryp.c": "\n".join([
            "void CRYP_KeyInit(CRYP_KeyInitTypeDef *CRYP_KeyInitStruct)",
            "{",
            "  CRYP->K1LR = CRYP_KeyInitStruct->CRYP_Key1Left;",
            "  CRYP->K2LR = CRYP_KeyInitStruct->CRYP_Key2Left;",
            "  CRYP->K3LR = CRYP_KeyInitStruct->CRYP_Key3Left;",
            "}",
        ]) + "\n",
        "src/cloud.c": 'static const char *api_key = "a1B2c3D4e5F6g7H8i9J0kLmNoPqRsT";\n',
    })
    run, _ = analyze(AnalysisRequest(root=root, baseline="none", run_build=False, only=["gitleaks"]), store=None)
    files = sorted(f.location.file for f in run.findings if f.tool == "gitleaks")
    assert files == ["src/cloud.c"]
    assert run.metrics["gitleaks"]["filtered_identifier_matches"] >= 1
