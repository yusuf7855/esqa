"""clang-tidy integration (Clang Static Analyzer, bugprone-*, cert-*)."""

from __future__ import annotations

import os
import re
from concurrent.futures import ThreadPoolExecutor

from ..core.project import target_flags
from ..core.utils import clip_text, run_cmd
from ..knowledge import SECURITY_KINDS, advice_for, cert_from_check, clang_tidy_rule
from ..models import Category, Confidence, Location
from .base import Analyzer, AnalyzerOutput, register

DEFAULT_CHECKS = ",".join([
    "-*",
    "clang-diagnostic-*",
    "clang-analyzer-*",
    "-clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling",
    "-clang-analyzer-optin.performance.Padding",
    "-clang-analyzer-optin.portability.UnixAPI",
    "bugprone-*",
    "-bugprone-easily-swappable-parameters",
    "-bugprone-reserved-identifier",
    "-bugprone-macro-parentheses",
    "cert-*",
    "-cert-dcl37-c",
    "-cert-dcl51-cpp",
    "-cert-err33-c",
    "misc-redundant-expression",
    "misc-no-recursion",
    "readability-misleading-indentation",
])

_DIAG_RE = re.compile(r"^(?P<file>[^\s:][^:]*):(?P<line>\d+):(?P<col>\d+): (?P<sev>warning|error|note): (?P<msg>.*?)(?: \[(?P<check>[\w.,\-]+)\])?$")


@register
class ClangTidyAnalyzer(Analyzer):
    name = "clang_tidy"
    title = "clang-tidy / Clang Static Analyzer"
    description = "Path-sensitive symbolic execution (Clang Static Analyzer) plus bugprone and SEI CERT C checks."
    category = Category.QUALITY
    executable = "clang-tidy"
    after = ("build",)

    def _flags(self, rel: str) -> list[str]:
        p = self.project
        e = p.flags_for(rel)
        flags: list[str] = []
        std = [a for a in e.other_flags if a.startswith("-std=")]
        flags += std[-1:] or ["-std=gnu11"]
        if p.is_embedded_target():
            flags.append(f"--target={p.toolchain.clang_target}")
            tf = target_flags(e.other_flags, for_clang=True)
            flags += tf if any(a.startswith(("-mcpu", "-march")) for a in tf) else target_flags(p.toolchain.target_flags, for_clang=True) + tf
            for inc in p.toolchain.system_includes:
                if "/lib/gcc/" in inc.replace("\\", "/"):
                    continue  # use clang's own builtin headers
                flags.append(f"-isystem{inc}")
        for d in e.include_dirs:
            flags.append(f"-I{d}")
        for d in e.defines:
            flags.append(f"-D{d}")
        flags += ["-Wall", "-Wextra", "-Wunreachable-code", "-Wconditional-uninitialized", "-Wimplicit-fallthrough",
                  "-Wno-unused-parameter", "-Wno-gnu-zero-variadic-macro-arguments", "-Wno-unknown-attributes"]
        return flags

    def _run_one(self, rel: str) -> tuple[str, str, int]:
        p = self.project
        checks = self.options.get("checks", DEFAULT_CHECKS)
        cfg = "{CheckOptions: {readability-function-cognitive-complexity.Threshold: 25, bugprone-unsafe-functions.ReportMoreUnsafeFunctions: true}}"
        cmd = ["clang-tidy", "--quiet", f"--checks={checks}", f"--config={cfg}", "--header-filter=.*",
               "--system-headers=false", str(p.root / rel), "--"] + self._flags(rel)
        res = run_cmd(cmd, cwd=p.root, timeout=self.timeout)
        return rel, res.stdout, res.returncode

    def run(self) -> AnalyzerOutput:
        out = AnalyzerOutput()
        p = self.project
        files = [f.rel for f in p.sources(headers=False)]
        seen: set[tuple] = set()
        by_check: dict[str, int] = {}
        errors = 0
        done = 0
        with ThreadPoolExecutor(max_workers=max(1, self.ctx.jobs)) as ex:
            for rel, text, rc in ex.map(self._run_one, files):
                done += 1
                self.ctx.progress(self.name, done / max(1, len(files)), f"clang-tidy: {rel}")
                self.ctx.check_cancel()
                current = None
                for raw in text.splitlines():
                    m = _DIAG_RE.match(raw.strip())
                    if not m:
                        continue
                    sev = m.group("sev")
                    file = m.group("file")
                    absf = file if os.path.isabs(file) else os.path.join(str(p.root), file)
                    relf = p.rel(absf)
                    line = int(m.group("line"))
                    if sev == "note":
                        if current is not None and len(current.related) < 15 and not relf.startswith("/"):
                            current.related.append(Location(file=relf, line=line, column=int(m.group("col")), note=m.group("msg")))
                        continue
                    check = (m.group("check") or "clang-diagnostic-error").split(",")[0]
                    if sev == "error":
                        errors += 1
                        if errors <= 10:
                            out.notes.append(f"clang error {relf}:{line}: {clip_text(m.group('msg'), 160)}")
                        current = None
                        continue
                    if relf.startswith("/") or relf.startswith(".."):
                        current = None
                        continue
                    key = (relf, line, check)
                    if key in seen:
                        current = None
                        continue
                    seen.add(key)
                    info = clang_tidy_rule(check)
                    standards: dict[str, list[str]] = {}
                    cert = list(info.cert) or cert_from_check(check)
                    if cert:
                        standards["CERT C"] = cert
                    if info.misra:
                        standards["MISRA C:2012"] = [r if r.startswith("Dir") else f"Rule {r}" for r in info.misra]
                    if info.cwe:
                        standards["CWE"] = [f"CWE-{c}" for c in info.cwe]
                    by_check[check] = by_check.get(check, 0) + 1
                    cat = Category.SECURITY if info.kind in SECURITY_KINDS else Category.QUALITY
                    current = self.finding(
                        rule_id=f"clang-tidy:{check}", title=m.group("msg"), message=f"{m.group('msg')} [{check}]",
                        file=absf, line=line, column=int(m.group("col")), severity=info.severity or "low",
                        kind=info.kind, category=cat, cwe=list(info.cwe), standards=standards,
                        recommendation=advice_for(info.kind),
                        confidence=Confidence.MEDIUM if check.startswith("clang-analyzer") else Confidence.HIGH,
                        tool="clang-tidy", extra={"check": check},
                    )
                    out.findings.append(current)
        out.metrics = {"by_check": dict(sorted(by_check.items(), key=lambda kv: -kv[1])), "errors": errors, "files": len(files)}
        if errors:
            out.notes.append(f"clang-tidy reported {errors} compile error(s); results may be incomplete")
        return out
