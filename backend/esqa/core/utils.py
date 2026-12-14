"""Small helpers shared across the engine (glob matching, process execution)."""

from __future__ import annotations

import functools
import hashlib
import logging
import os
import re
import shutil
import subprocess
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

log = logging.getLogger("esqa")


@functools.lru_cache(maxsize=512)
def _glob_regex(pattern: str) -> re.Pattern[str]:
    p = pattern.replace("\\", "/").strip()
    if p.startswith("./"):
        p = p[2:]
    i, n, out = 0, len(p), []
    while i < n:
        c = p[i]
        if c == "*":
            if i + 1 < n and p[i + 1] == "*":
                # '**' : any number of path segments
                if i + 2 < n and p[i + 2] == "/":
                    out.append("(?:.*/)?")
                    i += 3
                    continue
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "[":
            j = p.find("]", i + 1)
            if j == -1:
                out.append(re.escape(c))
            else:
                body = p[i + 1 : j].replace("!", "^", 1) if p[i + 1 : i + 2] == "!" else p[i + 1 : j]
                out.append(f"[{body}]")
                i = j
        elif c == "/" and p[i + 1 : i + 3] == "**" and i + 3 == n:
            out.append("(?:/.*)?")
            i += 3
            continue
        else:
            out.append(re.escape(c))
        i += 1
    return re.compile("^" + "".join(out) + "$")


def glob_match(path: str, pattern: str) -> bool:
    """Match a POSIX relative path against a glob supporting ``**``."""
    path = path.replace("\\", "/")
    if pattern in ("**", "**/*", "*"):
        return True if pattern != "*" else "/" not in path
    return bool(_glob_regex(pattern).match(path))


def glob_any(path: str, patterns: list[str]) -> bool:
    return any(glob_match(path, p) for p in patterns)


@dataclass
class ProcResult:
    cmd: list[str]
    returncode: int
    stdout: str
    stderr: str
    duration_s: float
    timed_out: bool = False


# Environment every external tool runs with. ESQA is used on air-gapped build servers and
# in containers without a network route: a tool that "phones home" there waits for its
# connection to time out. Semgrep's update check alone held every analysis 60-100 s in
# the Docker image (``semgrep --version`` blocks on it). Values the caller's environment
# already sets win, so an operator can still turn a check back on.
_TOOL_ENV = {
    "LC_ALL": "C.UTF-8",
    "SEMGREP_ENABLE_VERSION_CHECK": "0",
    "SEMGREP_SEND_METRICS": "off",
}


class CommandLog:
    """External commands run while analysing one project, kept so that every finding can name the exact
    command that produced it (the engineer re-runs it to check the finding). A command belongs to the log
    of the project whose root is its working directory or one of its arguments, so concurrent analyses of
    different projects in the server do not mix. ``--file-list`` files are read when the command runs: the
    analyzer deletes them afterwards."""

    MAX = 20000

    def __init__(self, root: Path | str, work: Path | str | None = None):
        self.root = str(root).rstrip("/")
        self.work = str(work or "")
        self.items: list[dict] = []
        self._lock = threading.Lock()

    def owns(self, cmd: list[str], cwd: Path | str | None) -> bool:
        pre = self.root + "/"
        c = str(cwd or "")
        return c == self.root or c.startswith(pre) or any(a == self.root or pre in a for a in cmd)

    def add(self, cmd: list[str], cwd: Path | str | None) -> None:
        listed: list[str] = []
        for a in cmd:
            if a.startswith("--file-list="):
                try:
                    listed = Path(a.split("=", 1)[1]).read_text(errors="replace").split()
                except OSError:
                    listed = []
        with self._lock:
            if len(self.items) < self.MAX:
                self.items.append({"argv": list(cmd), "cwd": str(cwd) if cwd else None, "listed": listed})


_LOGS: list[CommandLog] = []
_LOGS_LOCK = threading.Lock()


@contextmanager
def record_commands(root: Path | str, work: Path | str | None = None):
    log_ = CommandLog(root, work)
    with _LOGS_LOCK:
        _LOGS.append(log_)
    try:
        yield log_
    finally:
        with _LOGS_LOCK:
            _LOGS.remove(log_)


def run_cmd(
    cmd: list[str],
    cwd: Path | str | None = None,
    timeout: float | None = 600,
    env: dict[str, str] | None = None,
    input_text: str | None = None,
) -> ProcResult:
    """Run a command, never raising for non-zero exit codes or timeouts."""
    t0 = time.monotonic()
    full_env = os.environ.copy()
    for key, value in _TOOL_ENV.items():
        full_env.setdefault(key, value)
    if env:
        full_env.update(env)
    log.debug("run: %s (cwd=%s)", " ".join(cmd), cwd)
    if _LOGS:
        with _LOGS_LOCK:
            logs = [lg for lg in _LOGS if lg.owns(cmd, cwd)]
        for lg in logs:
            lg.add(cmd, cwd)
    try:
        cp = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            env=full_env,
            input=input_text,
        )
        return ProcResult(cmd, cp.returncode, cp.stdout, cp.stderr, time.monotonic() - t0)
    except subprocess.TimeoutExpired as e:
        out = e.stdout.decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        err = e.stderr.decode(errors="replace") if isinstance(e.stderr, bytes) else (e.stderr or "")
        return ProcResult(cmd, -1, out, err + f"\n[esqa] timeout after {timeout}s", time.monotonic() - t0, True)
    except FileNotFoundError as e:
        return ProcResult(cmd, 127, "", str(e), time.monotonic() - t0)


@functools.lru_cache(maxsize=64)
def which(name: str) -> str | None:
    return shutil.which(name)


@functools.lru_cache(maxsize=64)
def tool_version(exe: str, arg: str = "--version") -> str | None:
    if not which(exe):
        return None
    r = run_cmd([exe, arg], timeout=60)
    text = (r.stdout or r.stderr).strip().splitlines()
    if not text:
        return None
    m = re.search(r"(\d+\.\d+(?:\.\d+)?)", text[0])
    return m.group(1) if m else text[0][:60]


@functools.lru_cache(maxsize=16)
def is_clang_driver(exe: str) -> bool:
    """*exe* is clang under another name (macOS ships Apple clang as ``gcc`` and ``cc``)."""
    r = run_cmd([exe, "--version"], timeout=60)
    return "clang" in (r.stdout or r.stderr).lower()


def host_gcc() -> str | None:
    """The host's GNU C compiler.

    ``gcc`` when it is GCC; when ``gcc`` is clang (macOS), a versioned GCC on the PATH (``gcc-16``, ``gcc-15`` ...,
    as Homebrew installs it): GCC-only options such as ``-fanalyzer`` and ``-fcallgraph-info`` need the real one.
    Falls back to ``gcc``/``cc`` so that a missing GCC shows up as a tool error naming the compiler."""
    plain = which("gcc")
    if plain and not is_clang_driver(plain):
        return plain
    for major in range(20, 8, -1):
        exe = which(f"gcc-{major}")
        if exe and not is_clang_driver(exe):
            return exe
    return plain or which("cc")


def clip_text(text: str, limit: int = 160) -> str:
    """Shorten ``text`` to at most ``limit`` characters at a word boundary, ending in an ellipsis.

    Tool messages become finding titles and note lines; a hard slice cuts words in half
    ("functions that suppo") and hides that the text continues.
    """
    text = " ".join(str(text).split())
    if len(text) <= limit:
        return text
    cut = text[: limit - 1]
    space = cut.rfind(" ")
    if space >= limit * 0.6:
        cut = cut[:space]
    return cut.rstrip(" ,;:.-") + "\u2026"


def sha1(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()


def human_bytes(n: int | float | None) -> str:
    if n is None:
        return "-"
    n = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if abs(n) < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


def safe_relpath(root: Path, candidate: str) -> Path | None:
    """Resolve ``candidate`` inside ``root``; return None for traversal attempts."""
    try:
        root_r = root.resolve()
        p = (root_r / candidate).resolve()
        p.relative_to(root_r)
        return p
    except (ValueError, OSError):
        return None
