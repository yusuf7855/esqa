"""Fix suggestions from a local language model, verified by re-analysis before anything is written.

The model runs on this machine (Ollama HTTP API on a loopback address); no source code leaves the host. A suggestion
is only text until it passes verification: the project is copied to a temporary directory, the suggested region is
put in place there, and the analysis runs on the copy. A suggestion is accepted only if the copy compiles, the
finding is gone and no new finding appears in the file. Writing to the project is a separate, explicit step that
re-checks that the file has not changed since the suggestion was made.

Environment:
  ESQA_AI         ``off`` disables the feature
  ESQA_AI_URL     Ollama base URL (default http://127.0.0.1:11434; loopback hosts only)
  ESQA_AI_MODEL   model name (default qwen2.5-coder:7b)
"""

from __future__ import annotations

import difflib
import hashlib
import ipaddress
import json
import logging
import os
import re
import shutil
import tempfile
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from .core.utils import safe_relpath

log = logging.getLogger(__name__)

DEFAULT_URL = "http://127.0.0.1:11434"
DEFAULT_MODEL = "qwen2.5-coder:7b"
#: largest function sent whole; longer functions are cut to a window around the finding
MAX_REGION_LINES = 120
WINDOW = 25
GENERATE_TIMEOUT = 600


class AiFixError(RuntimeError):
    """User-facing failure (message is Turkish, shown in the UI)."""


@dataclass
class Settings:
    enabled: bool
    url: str
    model: str


def settings() -> Settings:
    url = (os.environ.get("ESQA_AI_URL") or DEFAULT_URL).rstrip("/")
    return Settings(enabled=os.environ.get("ESQA_AI", "").lower() not in ("off", "0", "false", "no"),
                    url=url, model=os.environ.get("ESQA_AI_MODEL") or DEFAULT_MODEL)


def _is_loopback(url: str) -> bool:
    host = urlparse(url).hostname or ""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _http(url: str, payload: dict | None, timeout: float) -> dict:
    if not _is_loopback(url):
        raise AiFixError("Yapay zekâ sunucusu bu makinede olmalı (ESQA_AI_URL yalnız localhost/127.0.0.1 olabilir).")
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"},
                                 method="POST" if data is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 - loopback only, checked above
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")[:300]
        raise AiFixError(f"Yapay zekâ sunucusu hata döndürdü ({exc.code}): {body}") from exc
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        raise AiFixError("Yerel yapay zekâ sunucusuna (Ollama) ulaşılamadı. 'ollama serve' çalışıyor mu?") from exc


def status() -> dict:
    s = settings()
    out = {"enabled": s.enabled, "model": s.model, "url": s.url, "available": False, "reason": None}
    if not s.enabled:
        out["reason"] = "ESQA_AI=off ile kapatılmış"
        return out
    try:
        tags = _http(f"{s.url}/api/tags", None, timeout=3)
    except AiFixError as exc:
        out["reason"] = str(exc)
        return out
    names = {m.get("name") for m in tags.get("models", [])} | {m.get("model") for m in tags.get("models", [])}
    if s.model not in names and f"{s.model}:latest" not in names:
        out["reason"] = f"Model yüklü değil: 'ollama pull {s.model}'"
        return out
    out["available"] = True
    return out


# --------------------------------------------------------------------------- region selection


def _function_region(lines: list[str], line: int) -> tuple[int, int] | None:
    """1-based inclusive range of the top-level function body around ``line`` (brace matching on column-0 braces
    the way embedded C is written; strings and comments are skipped)."""
    depth = 0
    in_block = False
    ranges: list[tuple[int, int]] = []
    start = None
    for i, raw in enumerate(lines, 1):
        s = raw
        j = 0
        out = []
        while j < len(s):
            if in_block:
                k = s.find("*/", j)
                if k < 0:
                    j = len(s)
                    break
                in_block, j = False, k + 2
                continue
            if s.startswith("/*", j):
                in_block, j = True, j + 2
                continue
            if s.startswith("//", j):
                break
            c = s[j]
            if c in "\"'":
                k = j + 1
                while k < len(s) and s[k] != c:
                    k += 2 if s[k] == "\\" else 1
                j = k + 1
                continue
            out.append(c)
            j += 1
        for c in out:
            if c == "{":
                if depth == 0:
                    start = i
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0 and start is not None:
                    ranges.append((start, i))
                    start = None
    for a, b in ranges:
        # the signature lines above the opening brace belong to the function
        sig = a
        while sig > 1 and lines[sig - 2].strip() and not lines[sig - 2].rstrip().endswith((";", "}", "*/")) \
                and not lines[sig - 2].lstrip().startswith("#"):
            sig -= 1
        if sig <= line <= b:
            return sig, b
    return None


def choose_region(text: str, line: int) -> tuple[int, int]:
    lines = text.splitlines()
    n = len(lines)
    line = min(max(1, line), max(1, n))
    reg = _function_region(lines, line)
    if reg and reg[1] - reg[0] + 1 <= MAX_REGION_LINES:
        return reg
    lo, hi = (reg if reg else (1, n))
    return max(lo, line - WINDOW), min(hi, line + WINDOW)


# --------------------------------------------------------------------------- prompt / answer
def _rule_text(finding: dict) -> str:
    parts = []
    misra = (finding.get("standards") or {}).get("MISRA C:2012") or []
    if misra:
        try:
            from .standards.misra import _load_tr

            tr = _load_tr()
            for r in misra:
                e = tr.get(r)
                if e:
                    parts.append(f"{r}: {e.get('ozet', '')} Neden: {e.get('neden', '')}")
        except Exception:  # noqa: BLE001 - optional context
            pass
    return "\n".join(parts)


def build_prompt(finding: dict, path: str, start: int, region: str) -> str:
    loc = finding.get("location") or {}
    numbered = "\n".join(f"{start + i:4d}| {ln}" for i, ln in enumerate(region.splitlines()))
    rule = _rule_text(finding)
    return f"""You fix one static-analysis finding in embedded C firmware (STM32, bare metal or RTOS).

FINDING
  rule: {finding.get('rule_id')}  ({finding.get('tool')})
  title: {finding.get('title')}
  message: {finding.get('message')}
  location: {path}:{loc.get('line')}
  recommendation: {finding.get('recommendation') or '-'}
{('  rule text: ' + rule) if rule else ''}

CODE (lines {start}-{start + len(region.splitlines()) - 1} of {path}; the number and '|' are not part of the code)
{numbered}

TASK
Rewrite exactly this code region so that the finding is fixed.
- Keep the same behaviour, the same function names and signatures, and the same coding style (MISRA C:2012).
- Do not use identifiers, macros or headers that are not already used in the region unless you define them inside
  the region.
- Do not add new problems: no goto, single return at the end, braces on every if/else/loop body, U suffix on
  unsigned constants, no unused variables or macros.
- Keep existing comments unless they become wrong.

ANSWER FORMAT
First the complete replacement region in one ```c block, without line numbers.
Then one line starting with AÇIKLAMA: that explains the change in Turkish (one or two sentences)."""


_CODE_BLOCK = re.compile(r"```(?:c|C|cpp|c\+\+)?[ \t]*\n(.*?)```", re.S)


def parse_answer(answer: str) -> tuple[str, str]:
    m = _CODE_BLOCK.search(answer)
    if not m:
        raise AiFixError("Model geçerli bir kod bloğu döndürmedi; tekrar deneyin.")
    code = m.group(1).rstrip("\n")
    code = "\n".join(re.sub(r"^\s*\d+\|\s?", "", ln) if re.match(r"^\s*\d+\|", ln) else ln for ln in code.splitlines())
    exp = ""
    em = re.search(r"A[ÇC]IKLAMA\s*:\s*(.+)", answer[m.end():], re.I | re.S)
    if em:
        exp = " ".join(em.group(1).split())[:600]
    return code, exp


def sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def replace_region(text: str, start: int, end: int, new: str) -> str:
    lines = text.splitlines(keepends=True)
    nl = "\r\n" if "\r\n" in text else "\n"
    new_lines = [ln + nl for ln in new.split("\n")]
    return "".join(lines[: start - 1] + new_lines + lines[end:])


def unified(path: str, old: str, new: str) -> str:
    return "".join(difflib.unified_diff(old.splitlines(keepends=True), (new + "\n").splitlines(keepends=True),
                                        fromfile=f"a/{path}", tofile=f"b/{path}", n=3))


def propose(root: Path, finding: dict) -> dict:
    s = settings()
    if not s.enabled:
        raise AiFixError("Yapay zekâ ile düzeltme kapalı (ESQA_AI=off).")
    loc = finding.get("location") or {}
    rel = loc.get("file")
    if not rel or not loc.get("line"):
        raise AiFixError("Bu bulgunun kod satırı yok (proje düzeyinde bir bulgu); yapay zekâ ile düzeltilemez.")
    target = safe_relpath(root, rel)
    if target is None or not target.is_file():
        raise AiFixError(f"Dosya bulunamadı: {rel}")
    text = target.read_text(encoding="utf-8", errors="replace")
    start, end = choose_region(text, int(loc["line"]))
    region = "\n".join(text.splitlines()[start - 1:end])
    prompt = build_prompt(finding, rel, start, region)
    t0 = time.monotonic()
    res = _http(f"{s.url}/api/generate", {"model": s.model, "prompt": prompt, "stream": False,
                                          "options": {"temperature": 0.1, "num_ctx": 8192}},
                timeout=GENERATE_TIMEOUT)
    code, exp = parse_answer(res.get("response", ""))
    if code.strip() == region.strip():
        raise AiFixError("Model kodu değiştirmeden döndürdü; bu bulgu için bir öneri üretemedi.")
    return {"file": rel, "start": start, "end": end, "original": region, "proposed": code, "explanation": exp,
            "diff": unified(rel, region, code), "file_sha": sha(text), "model": s.model,
            "seconds": round(time.monotonic() - t0, 1)}


# --------------------------------------------------------------------------- verification
_IGNORE_COPY = shutil.ignore_patterns(".git", ".esqa", "node_modules", "*.o", "*.elf", "*.bin", "*.hex")


@dataclass
class _Verified:
    ok: bool
    at: float = field(default_factory=time.monotonic)


_verified: dict[str, _Verified] = {}
_vlock = threading.Lock()


def _proposal_key(rel: str, start: int, end: int, file_sha: str, proposed: str) -> str:
    return sha(f"{rel}\0{start}\0{end}\0{file_sha}\0{proposed}")


def _active_in(findings, rel: str) -> list:
    return [f for f in findings if f.location.file == rel and f.is_active]


def verify(root: Path, finding: dict, before_findings: list, rel: str, start: int, end: int, file_sha: str,
           proposed: str, progress=None) -> dict:
    """Analyse a copy of the project with the suggestion in place and compare with the current result."""
    from .service import AnalysisRequest, analyze

    target = safe_relpath(root, rel)
    if target is None or not target.is_file():
        raise AiFixError(f"Dosya bulunamadı: {rel}")
    text = target.read_text(encoding="utf-8", errors="replace")
    if sha(text) != file_sha:
        raise AiFixError("Dosya öneri üretildikten sonra değişmiş; öneriyi yeniden isteyin.")
    new_text = replace_region(text, start, end, proposed)
    with tempfile.TemporaryDirectory(prefix="esqa-aifix-") as tmp:
        copy = Path(tmp) / root.name
        shutil.copytree(root, copy, ignore=_IGNORE_COPY, symlinks=True)
        (copy / rel).write_text(new_text, encoding="utf-8")
        _reroot_compile_db(root, copy)
        run, _ = analyze(AnalysisRequest(root=copy, baseline="none", run_build=False, trigger="aifix"), store=None,
                         progress=progress)
    gcc = run.metrics.get("gcc") or {}
    compile_errors = int(gcc.get("compile_errors") or 0)
    compiled = compile_errors == 0 and int(gcc.get("translation_units") or 0) > 0
    before = {f.fingerprint for f in before_findings}
    after = _active_in(run.findings, rel)
    gone = finding.get("fingerprint") not in {f.fingerprint for f in after}
    # the edited region may still hold the same rule at another line of the region
    shift = len(proposed.split("\n")) - (end - start + 1)
    same_rule_left = [f for f in after if f.rule_id == finding.get("rule_id")
                      and start <= f.location.line <= end + shift]
    fixed = gone and not same_rule_left
    new = [f for f in after if f.fingerprint not in before and f not in same_rule_left]
    ok = compiled and fixed and not new
    with _vlock:
        _verified[_proposal_key(rel, start, end, file_sha, proposed)] = _Verified(ok)
    return {
        "ok": ok, "compiled": compiled, "compile_errors": compile_errors,
        "finding_fixed": fixed, "new_findings": [{"rule_id": f.rule_id, "line": f.location.line, "title": f.title,
                                                   "severity": f.severity.value} for f in new][:20],
        "score_after": run.score.overall if run.score else None,
        "active_after": sum(1 for f in run.findings if f.is_active),
    }


def _reroot_compile_db(root: Path, copy: Path) -> None:
    """compile_commands.json in the copy still names the original directory; point it at the copy."""
    from .service import load_project

    try:
        p = load_project(copy).find_compile_commands()
    except Exception:  # noqa: BLE001
        return
    if not p or not p.is_file():
        return
    txt = p.read_text(encoding="utf-8")
    for old in {str(root), str(root.resolve())}:
        txt = txt.replace(old, str(copy))
    p.write_text(txt, encoding="utf-8")


def apply(root: Path, rel: str, start: int, end: int, file_sha: str, proposed: str) -> dict:
    with _vlock:
        v = _verified.get(_proposal_key(rel, start, end, file_sha, proposed))
    if v is None or not v.ok:
        raise AiFixError("Öneri doğrulanmadan dosyaya yazılmaz. Önce 'Doğrula' adımını çalıştırın.")
    target = safe_relpath(root, rel)
    if target is None or not target.is_file():
        raise AiFixError(f"Dosya bulunamadı: {rel}")
    text = target.read_text(encoding="utf-8", errors="replace")
    if sha(text) != file_sha:
        raise AiFixError("Dosya öneri üretildikten sonra değişmiş; yazılmadı. Öneriyi yeniden isteyin.")
    new_text = replace_region(text, start, end, proposed)
    target.write_text(new_text, encoding="utf-8")
    return {"written": rel, "lines": [start, start + len(proposed.split("\n")) - 1], "file_sha": sha(new_text)}
