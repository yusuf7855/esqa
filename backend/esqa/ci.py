"""CI/CD integration helpers used by ``esqa ci``.

Detects the CI provider from its environment variables, derives the baseline
for merge-/pull-request gating, and publishes the Markdown summary as a
*sticky* merge-request / pull-request comment (created once, then updated on
every pipeline) and as the GitHub job summary.

Supported: GitHub Actions, GitLab CI, Jenkins (multibranch), Azure Pipelines,
Bitbucket Pipelines and any other system through explicit options.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

log = logging.getLogger(__name__)

COMMENT_MARKER = "<!-- esqa-report -->"


@dataclass
class CiContext:
    provider: str  # github | gitlab | jenkins | azure | bitbucket | generic
    is_merge_request: bool
    target_branch: str | None
    source_branch: str | None
    commit: str | None
    mr_id: str | None  # PR number / MR iid
    repo: str | None  # owner/name (GitHub) or project id (GitLab)
    api_url: str | None


def detect(env: dict[str, str] | None = None) -> CiContext:
    e = dict(os.environ if env is None else env)
    if e.get("GITHUB_ACTIONS") == "true":
        pr = None
        ev = e.get("GITHUB_EVENT_PATH")
        if ev and Path(ev).is_file():
            try:
                payload = json.loads(Path(ev).read_text(encoding="utf-8"))
                pr = (payload.get("pull_request") or {}).get("number")
            except (OSError, ValueError):
                pr = None
        is_mr = e.get("GITHUB_EVENT_NAME", "").startswith("pull_request")
        return CiContext("github", is_mr, e.get("GITHUB_BASE_REF") or None,
                         e.get("GITHUB_HEAD_REF") or e.get("GITHUB_REF_NAME"), e.get("GITHUB_SHA"),
                         str(pr) if pr else None, e.get("GITHUB_REPOSITORY"), e.get("GITHUB_API_URL", "https://api.github.com"))
    if e.get("GITLAB_CI") == "true":
        is_mr = bool(e.get("CI_MERGE_REQUEST_IID"))
        return CiContext("gitlab", is_mr, e.get("CI_MERGE_REQUEST_TARGET_BRANCH_NAME"),
                         e.get("CI_MERGE_REQUEST_SOURCE_BRANCH_NAME") or e.get("CI_COMMIT_BRANCH"), e.get("CI_COMMIT_SHA"),
                         e.get("CI_MERGE_REQUEST_IID"), e.get("CI_PROJECT_ID"), e.get("CI_API_V4_URL"))
    if e.get("JENKINS_URL"):
        is_mr = bool(e.get("CHANGE_ID"))
        return CiContext("jenkins", is_mr, e.get("CHANGE_TARGET"), e.get("CHANGE_BRANCH") or e.get("BRANCH_NAME"),
                         e.get("GIT_COMMIT"), e.get("CHANGE_ID"), None, None)
    if e.get("TF_BUILD"):
        tgt = e.get("SYSTEM_PULLREQUEST_TARGETBRANCH", "").removeprefix("refs/heads/") or None
        return CiContext("azure", bool(tgt), tgt, e.get("BUILD_SOURCEBRANCHNAME"), e.get("BUILD_SOURCEVERSION"),
                         e.get("SYSTEM_PULLREQUEST_PULLREQUESTID"), None, None)
    if e.get("BITBUCKET_BUILD_NUMBER"):
        tgt = e.get("BITBUCKET_PR_DESTINATION_BRANCH")
        return CiContext("bitbucket", bool(tgt), tgt, e.get("BITBUCKET_BRANCH"), e.get("BITBUCKET_COMMIT"),
                         e.get("BITBUCKET_PR_ID"), e.get("BITBUCKET_REPO_FULL_NAME"), None)
    return CiContext("generic", False, None, None, None, None, None, None)


def _has_commit(root: Path, ref: str) -> bool:
    try:
        r = subprocess.run(["git", "-C", str(root), "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"],
                           capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0


def default_baseline(ctx: CiContext, root: Path) -> str:
    """Merge requests compare with the merge base of the target branch; branch
    pipelines compare with the previous commit (regression of the last push)."""
    if ctx.is_merge_request and ctx.target_branch:
        tgt = ctx.target_branch
        if _has_commit(root, f"origin/{tgt}"):
            return f"git:origin/{tgt}"
        if _has_commit(root, tgt):
            return f"git:{tgt}"
        # shallow clone without the target branch: try to fetch it
        subprocess.run(["git", "-C", str(root), "fetch", "--quiet", "origin", f"+refs/heads/{tgt}:refs/remotes/origin/{tgt}"],
                       capture_output=True, timeout=600)
        if _has_commit(root, f"origin/{tgt}"):
            return f"git:origin/{tgt}"
        log.warning("target branch %s is not available; falling back to the stored history", tgt)
        return "auto"
    if _has_commit(root, "HEAD~1"):
        return "git:HEAD~1"
    return "auto"


# --------------------------------------------------------------------------- comments
def _request(method: str, url: str, headers: dict[str, str], body: dict | None = None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Accept": "application/json", "Content-Type": "application/json", **headers})
    with urllib.request.urlopen(req, timeout=60) as resp:
        raw = resp.read()
        return json.loads(raw) if raw else None


def post_comment(ctx: CiContext, markdown: str, env: dict[str, str] | None = None) -> str:
    """Create or update the sticky merge-request comment. Returns a short status text."""
    e = dict(os.environ if env is None else env)
    body = f"{COMMENT_MARKER}\n{markdown}"
    try:
        if ctx.provider == "github":
            token = e.get("GITHUB_TOKEN") or e.get("ESQA_GITHUB_TOKEN")
            if not (token and ctx.repo and ctx.mr_id):
                return "atlandı (GITHUB_TOKEN veya PR numarası yok)"
            h = {"Authorization": f"Bearer {token}", "X-GitHub-Api-Version": "2022-11-28"}
            base = f"{ctx.api_url}/repos/{ctx.repo}/issues"
            existing = None
            for page in range(1, 6):
                items = _request("GET", f"{base}/{ctx.mr_id}/comments?per_page=100&page={page}", h) or []
                existing = next((c for c in items if COMMENT_MARKER in (c.get("body") or "")), None)
                if existing or len(items) < 100:
                    break
            if existing:
                _request("PATCH", f"{base}/comments/{existing['id']}", h, {"body": body})
                return "güncellendi"
            _request("POST", f"{base}/{ctx.mr_id}/comments", h, {"body": body})
            return "oluşturuldu"
        if ctx.provider == "gitlab":
            token = e.get("ESQA_GITLAB_TOKEN") or e.get("GITLAB_TOKEN")
            if not (token and ctx.repo and ctx.mr_id and ctx.api_url):
                return "atlandı (ESQA_GITLAB_TOKEN veya MR bilgisi yok)"
            h = {"PRIVATE-TOKEN": token}
            base = f"{ctx.api_url}/projects/{urllib.parse.quote(str(ctx.repo), safe='')}/merge_requests/{ctx.mr_id}/notes"
            notes = _request("GET", f"{base}?per_page=100&sort=desc", h) or []
            existing = next((n for n in notes if COMMENT_MARKER in (n.get("body") or "")), None)
            if existing:
                _request("PUT", f"{base}/{existing['id']}", h, {"body": body})
                return "güncellendi"
            _request("POST", base, h, {"body": body})
            return "oluşturuldu"
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return f"başarısız: {exc}"
    return f"desteklenmiyor ({ctx.provider})"


def write_job_summary(markdown: str, env: dict[str, str] | None = None) -> bool:
    e = dict(os.environ if env is None else env)
    path = e.get("GITHUB_STEP_SUMMARY")
    if not path:
        return False
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(markdown + "\n")
    return True
