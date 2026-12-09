"""Git helpers (read-only): commit metadata, changed files, blame of a line."""

from __future__ import annotations

from pathlib import Path

from ..models import GitInfo
from .utils import run_cmd, which


def _git(root: Path, *args: str, timeout: float = 30):
    return run_cmd(["git", "-C", str(root), *args], timeout=timeout)


def is_project_repo(root: Path) -> bool:
    """*root* is versioned by the git work tree it sits in.

    A directory inside another repository that this repository does not track (a checkout under an ignored
    ``projects/`` folder, an unpacked archive in a monorepo's scratch directory) is not: the enclosing
    repository's commit, branch and history say nothing about the project's code."""
    if which("git") is None:
        return False
    r = _git(root, "rev-parse", "--is-inside-work-tree", "--show-toplevel")
    lines = r.stdout.split("\n")
    if r.returncode != 0 or not lines or lines[0].strip() != "true":
        return False
    top = lines[1].strip() if len(lines) > 1 else ""
    try:
        if top and Path(top).resolve() == root.resolve():
            return True   # the project's own repository (also before its first commit)
    except OSError:
        pass
    tracked = _git(root, "ls-files", "--cached", "--", ".")
    return tracked.returncode == 0 and bool(tracked.stdout.strip())


def git_info(root: Path) -> GitInfo:
    if not is_project_repo(root):
        return GitInfo()
    info = GitInfo(is_repo=True)
    r = _git(root, "log", "-1", "--format=%H%x1f%h%x1f%an%x1f%aI%x1f%s")
    if r.returncode == 0 and r.stdout.strip():
        parts = r.stdout.strip().split("\x1f")
        if len(parts) == 5:
            info.commit, info.short_commit, info.author, info.date, info.message = parts
    r = _git(root, "rev-parse", "--abbrev-ref", "HEAD")
    if r.returncode == 0:
        b = r.stdout.strip()
        info.branch = None if b == "HEAD" else b
    r = _git(root, "status", "--porcelain", "--untracked-files=no")
    info.dirty = r.returncode == 0 and bool(r.stdout.strip())
    r = _git(root, "remote", "get-url", "origin")
    if r.returncode == 0:
        url = r.stdout.strip()
        # never store credentials embedded in remote URLs
        if "@" in url and "://" in url:
            scheme, rest = url.split("://", 1)
            url = scheme + "://" + rest.split("@", 1)[-1]
        info.remote = url
    return info


def changed_files(root: Path, base: str, head: str = "HEAD") -> list[str]:
    """Files changed between two revisions (merge-base aware), project relative."""
    r = _git(root, "diff", "--name-only", f"{base}...{head}")
    if r.returncode != 0:
        return []
    return [x.strip() for x in r.stdout.splitlines() if x.strip()]


def blame_line(root: Path, rel: str, line: int) -> dict | None:
    r = _git(root, "blame", "-L", f"{line},{line}", "--porcelain", "--", rel, timeout=15)
    if r.returncode != 0 or not r.stdout:
        return None
    out: dict = {}
    lines = r.stdout.splitlines()
    out["commit"] = lines[0].split()[0]
    for ln in lines[1:]:
        if ln.startswith("author "):
            out["author"] = ln[7:]
        elif ln.startswith("author-time "):
            out["time"] = int(ln[12:])
        elif ln.startswith("summary "):
            out["summary"] = ln[8:]
    return out
