"""Shared fixtures for the esqa test-suite.

The fast tests only use the pure-Python analyzers (insecure_api, complexity,
architecture, sbom, dependency_vulns) so that they run in a few seconds on any
machine. Tests that need the external tool chain (cppcheck, clang-tidy, the
ARM GCC ...) are marked ``slow`` and only run with ``--run-slow``.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from esqa.config import ProjectConfig
from esqa.core.project import Project
from esqa.models import Category, Confidence, Finding, Location, Severity

REPO_ROOT = Path(__file__).resolve().parents[2]
SAMPLE_FIRMWARE = REPO_ROOT / "samples" / "demo-firmware"

# environment variables of CI systems that change the behaviour of esqa (branch detection, comments)
_CI_VARS = (
    "GITHUB_ACTIONS", "GITHUB_EVENT_NAME", "GITHUB_EVENT_PATH", "GITHUB_BASE_REF", "GITHUB_HEAD_REF", "GITHUB_REF_NAME",
    "GITHUB_SHA", "GITHUB_REPOSITORY", "GITHUB_TOKEN", "GITHUB_STEP_SUMMARY", "GITLAB_CI", "CI_MERGE_REQUEST_IID",
    "CI_MERGE_REQUEST_TARGET_BRANCH_NAME", "CI_MERGE_REQUEST_SOURCE_BRANCH_NAME", "CI_COMMIT_BRANCH", "CI_COMMIT_SHA",
    "CI_PROJECT_ID", "CI_API_V4_URL", "JENKINS_URL", "CHANGE_ID", "CHANGE_TARGET", "BRANCH_NAME", "TF_BUILD",
    "BITBUCKET_BUILD_NUMBER", "BITBUCKET_BRANCH", "ESQA_API_TOKEN", "ESQA_DB_URL", "ESQA_ALLOWED_ROOTS",
    "ESQA_URL", "ESQA_TOKEN",
)

FAST_ANALYZERS = ["insecure_api", "complexity", "architecture"]

MAIN_C = """\
#include <string.h>
#include <stdio.h>
#include "util.h"

static char buf[16];

void copy_name(const char *in)
{
    strcpy(buf, in);
}

int classify(int a, int b)
{
    if (a > b) {
        if (a > 10) { return 1; }
        else if (a > 5) { return 2; }
    } else if (b > 3) {
        return 3;
    }
    return 0;
}

int main(void)
{
    char line[32];
    gets(line);
    copy_name(line);
    return classify(util_add(1, 2), 2);
}
"""

UTIL_H = """\
#ifndef UTIL_H
#define UTIL_H
int util_add(int a, int b);
#endif
"""

UTIL_C = """\
#include "util.h"

int util_add(int a, int b)
{
    return a + b;
}
"""

FAST_CONFIG = """\
name: tiny
analyzers:
  cppcheck: false
  misra: false
  clang_tidy: false
  gcc: false
  gcc_analyzer: false
  semgrep: false
  gitleaks: false
  duplication: false
  memory: false
  stack: false
  freertos: false
  concurrency: false
  build: false
"""


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption("--run-slow", action="store_true", default=False,
                     help="run tests that need the external tool chain (cppcheck, clang-tidy, ARM GCC ...)")


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "slow: needs the external analysis tool chain; enable with --run-slow")


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    if config.getoption("--run-slow"):
        return
    skip = pytest.mark.skip(reason="slow test; use --run-slow")
    for item in items:
        if "slow" in item.keywords:
            item.add_marker(skip)


@pytest.fixture(autouse=True)
def _isolated_env(monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory) -> None:
    """Never touch the user's esqa data directory and never inherit CI variables of the host."""
    data = tmp_path_factory.mktemp("esqa-data")
    monkeypatch.setenv("ESQA_DATA_DIR", str(data))
    monkeypatch.setenv("ESQA_WORKSPACE", str(data / "workspace"))
    for var in _CI_VARS:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("GIT_AUTHOR_NAME", "esqa-test")
    monkeypatch.setenv("GIT_AUTHOR_EMAIL", "esqa-test@example.invalid")
    monkeypatch.setenv("GIT_COMMITTER_NAME", "esqa-test")
    monkeypatch.setenv("GIT_COMMITTER_EMAIL", "esqa-test@example.invalid")


def write_tree(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return root


@pytest.fixture
def tiny_project(tmp_path: Path) -> Path:
    """A three-file C project with two known insecure API calls (gets, strcpy)."""
    return write_tree(tmp_path / "tiny", {
        "src/main.c": MAIN_C, "src/util.c": UTIL_C, "src/util.h": UTIL_H, "esqa.yml": FAST_CONFIG,
    })


def git(root: Path, *args: str) -> str:
    r = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, check=True)
    return r.stdout.strip()


@pytest.fixture
def git_project(tiny_project: Path) -> Path:
    """``tiny_project`` committed on branch ``main``."""
    if shutil.which("git") is None:
        pytest.skip("git is not installed")
    git(tiny_project, "init", "-q", "-b", "main")
    git(tiny_project, "add", "-A")
    git(tiny_project, "commit", "-q", "-m", "initial")
    return tiny_project


def make_project(root: Path, files: dict[str, str] | None = None, config: ProjectConfig | None = None) -> Project:
    write_tree(root, files or {})
    return Project(root, config or ProjectConfig(name="t"))


def mk(rule_id: str = "R1", *, tool: str = "cppcheck", file: str = "src/a.c", line: int = 1,
       severity: Severity = Severity.MEDIUM, category: Category = Category.QUALITY, kind: str = "general",
       cwe: list[int] | None = None, confidence: Confidence = Confidence.MEDIUM, title: str | None = None,
       message: str = "msg", function: str | None = None, standards: dict | None = None, **extra) -> Finding:
    """Compact Finding factory for unit tests."""
    return Finding(tool=tool, rule_id=rule_id, title=title or rule_id, message=message, category=category, kind=kind,
                   severity=severity, confidence=confidence, location=Location(file=file, line=line),
                   cwe=cwe or [], function=function, standards=standards or {}, **extra)
