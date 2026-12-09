"""CI provider detection, baseline selection and sticky merge-request comments."""

from __future__ import annotations

import json
import urllib.error
from pathlib import Path

import pytest

from esqa import ci
from esqa.ci import COMMENT_MARKER, CiContext, default_baseline, detect, post_comment, write_job_summary

from conftest import git


def test_detect_github_pull_request(tmp_path: Path) -> None:
    ev = tmp_path / "event.json"
    ev.write_text(json.dumps({"pull_request": {"number": 42}}))
    ctx = detect({"GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "pull_request", "GITHUB_EVENT_PATH": str(ev),
                  "GITHUB_BASE_REF": "main", "GITHUB_HEAD_REF": "feature/x", "GITHUB_SHA": "abc",
                  "GITHUB_REPOSITORY": "acme/fw"})
    assert ctx == CiContext("github", True, "main", "feature/x", "abc", "42", "acme/fw", "https://api.github.com")


def test_detect_github_push() -> None:
    ctx = detect({"GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "push", "GITHUB_REF_NAME": "main",
                  "GITHUB_BASE_REF": ""})
    assert ctx.provider == "github" and not ctx.is_merge_request and ctx.target_branch is None
    assert ctx.source_branch == "main" and ctx.mr_id is None


def test_detect_gitlab_merge_request() -> None:
    ctx = detect({"GITLAB_CI": "true", "CI_MERGE_REQUEST_IID": "7", "CI_MERGE_REQUEST_TARGET_BRANCH_NAME": "develop",
                  "CI_MERGE_REQUEST_SOURCE_BRANCH_NAME": "feat", "CI_COMMIT_SHA": "def", "CI_PROJECT_ID": "12",
                  "CI_API_V4_URL": "https://gitlab.example/api/v4"})
    assert (ctx.provider, ctx.is_merge_request, ctx.target_branch, ctx.mr_id, ctx.repo) == \
        ("gitlab", True, "develop", "7", "12")


@pytest.mark.parametrize("env,provider,is_mr,target", [
    ({"JENKINS_URL": "http://j", "CHANGE_ID": "3", "CHANGE_TARGET": "main"}, "jenkins", True, "main"),
    ({"JENKINS_URL": "http://j", "BRANCH_NAME": "main"}, "jenkins", False, None),
    ({"TF_BUILD": "True", "SYSTEM_PULLREQUEST_TARGETBRANCH": "refs/heads/main"}, "azure", True, "main"),
    ({"BITBUCKET_BUILD_NUMBER": "1", "BITBUCKET_BRANCH": "dev"}, "bitbucket", False, None),
    ({}, "generic", False, None),
])
def test_detect_other_providers(env, provider, is_mr, target) -> None:
    ctx = detect(env)
    assert (ctx.provider, ctx.is_merge_request, ctx.target_branch) == (provider, is_mr, target)


# --------------------------------------------------------------------------- baseline selection
def _ctx(is_mr: bool, target: str | None = None) -> CiContext:
    return CiContext("generic", is_mr, target, None, None, None, None, None)


def test_default_baseline(git_project: Path) -> None:
    # single commit, branch pipeline: no previous commit -> stored history
    assert default_baseline(_ctx(False), git_project) == "auto"
    (git_project / "src/new.c").write_text("int n;\n")
    git(git_project, "add", "-A")
    git(git_project, "commit", "-q", "-m", "second")
    assert default_baseline(_ctx(False), git_project) == "git:HEAD~1"
    # merge request: local target branch (no remote) is used directly
    git(git_project, "checkout", "-q", "-b", "feature")
    assert default_baseline(_ctx(True, "main"), git_project) == "git:main"
    # unknown target branch and no remote to fetch from -> stored history
    assert default_baseline(_ctx(True, "release/9"), git_project) == "auto"


def test_default_baseline_prefers_remote_tracking_branch(git_project: Path, tmp_path: Path) -> None:
    remote = tmp_path / "remote.git"
    git(tmp_path, "init", "-q", "--bare", str(remote))
    git(git_project, "remote", "add", "origin", str(remote))
    git(git_project, "push", "-q", "origin", "main")
    git(git_project, "fetch", "-q", "origin")
    git(git_project, "checkout", "-q", "-b", "feature")
    assert default_baseline(_ctx(True, "main"), git_project) == "git:origin/main"


def test_default_baseline_fetches_missing_target(git_project: Path, tmp_path: Path) -> None:
    remote = tmp_path / "remote.git"
    git(tmp_path, "init", "-q", "--bare", str(remote))
    git(git_project, "remote", "add", "origin", str(remote))
    git(git_project, "push", "-q", "origin", "main:release")  # only on the remote, not fetched yet
    assert default_baseline(_ctx(True, "release"), git_project) == "git:origin/release"


# --------------------------------------------------------------------------- comments
class FakeApi:
    def __init__(self, responses: dict[str, object] | None = None, fail: bool = False):
        self.calls: list[tuple[str, str, dict, dict | None]] = []
        self.responses = responses or {}
        self.fail = fail

    def __call__(self, method, url, headers, body=None):
        if self.fail:
            raise urllib.error.URLError("connection refused")
        self.calls.append((method, url, headers, body))
        return self.responses.get(method)


GH = CiContext("github", True, "main", "f", "sha", "42", "acme/fw", "https://api.github.com")
GL = CiContext("gitlab", True, "main", "f", "sha", "7", "group/fw", "https://gitlab.example/api/v4")


def test_github_comment_created(monkeypatch: pytest.MonkeyPatch) -> None:
    api = FakeApi({"GET": [{"id": 1, "body": "unrelated"}]})
    monkeypatch.setattr(ci, "_request", api)
    assert post_comment(GH, "# report", {"GITHUB_TOKEN": "t"}) == "oluşturuldu"
    method, url, headers, body = api.calls[-1]
    assert method == "POST" and url == "https://api.github.com/repos/acme/fw/issues/42/comments"
    assert headers["Authorization"] == "Bearer t"
    assert body["body"].startswith(COMMENT_MARKER) and "# report" in body["body"]


def test_github_comment_updated(monkeypatch: pytest.MonkeyPatch) -> None:
    api = FakeApi({"GET": [{"id": 9, "body": f"{COMMENT_MARKER}\nold"}]})
    monkeypatch.setattr(ci, "_request", api)
    assert post_comment(GH, "new", {"ESQA_GITHUB_TOKEN": "t"}) == "güncellendi"
    assert api.calls[-1][:2] == ("PATCH", "https://api.github.com/repos/acme/fw/issues/comments/9")


def test_gitlab_comment_updated_and_project_path_quoted(monkeypatch: pytest.MonkeyPatch) -> None:
    api = FakeApi({"GET": [{"id": 5, "body": f"{COMMENT_MARKER} old"}]})
    monkeypatch.setattr(ci, "_request", api)
    assert post_comment(GL, "x", {"ESQA_GITLAB_TOKEN": "glpat"}) == "güncellendi"
    method, url, headers, _ = api.calls[-1]
    assert method == "PUT"
    assert url == "https://gitlab.example/api/v4/projects/group%2Ffw/merge_requests/7/notes/5"
    assert headers == {"PRIVATE-TOKEN": "glpat"}


def test_comment_skipped_without_token_or_mr(monkeypatch: pytest.MonkeyPatch) -> None:
    api = FakeApi()
    monkeypatch.setattr(ci, "_request", api)
    assert post_comment(GH, "x", {}).startswith("atlandı")
    assert post_comment(GL, "x", {}).startswith("atlandı")
    assert post_comment(_ctx(False), "x", {}).startswith("desteklenmiyor")
    assert api.calls == []


def test_comment_network_failure_is_not_fatal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ci, "_request", FakeApi(fail=True))
    assert post_comment(GH, "x", {"GITHUB_TOKEN": "t"}).startswith("başarısız")


def test_job_summary(tmp_path: Path) -> None:
    out = tmp_path / "summary.md"
    assert not write_job_summary("x", {})
    assert write_job_summary("## esqa", {"GITHUB_STEP_SUMMARY": str(out)})
    assert write_job_summary("more", {"GITHUB_STEP_SUMMARY": str(out)})
    assert out.read_text() == "## esqa\nmore\n"
