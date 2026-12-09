"""Optional firmware build step (produces ELF, map, .su and .ci files used by
the memory and stack analyzers)."""

from __future__ import annotations

import shlex

from ..core.utils import run_cmd
from ..models import Category
from .base import Analyzer, AnalyzerOutput, register


@register
class BuildAnalyzer(Analyzer):
    name = "build"
    title = "Firmware build"
    description = "Runs the project's build command (esqa.yml build.command) before memory/stack analysis."
    category = Category.MEMORY

    def run(self) -> AnalyzerOutput:
        out = AnalyzerOutput()
        p = self.project
        cmd = p.config.build.command
        if not cmd:
            out.notes.append("no build command configured; using existing build artefacts")
            out.metrics = {"executed": False}
            return out
        workdir = (p.root / p.config.build.workdir).resolve()
        self.ctx.progress(self.name, 0.1, f"build: {cmd}")
        res = run_cmd(["bash", "-lc", cmd] if any(ch in cmd for ch in "&|;><$") else shlex.split(cmd),
                      cwd=workdir, timeout=p.config.build.timeout_s)
        log_path = self.ctx.work_dir / "build.log"
        log_path.write_text(f"$ {cmd}\n\n{res.stdout}\n{res.stderr}")
        out_lines = (res.stdout + res.stderr).splitlines()
        warnings = sum(1 for ln in out_lines if ": warning:" in ln)
        errors = sum(1 for ln in out_lines if ": error:" in ln)
        out.metrics = {"executed": True, "command": cmd, "returncode": res.returncode, "duration_s": round(res.duration_s, 2),
                       "warnings": warnings, "errors": errors, "log": "build.log", "timed_out": res.timed_out}
        # memory usage summary printed by --print-memory-usage
        if res.returncode != 0:
            out.notes.append(f"build failed (rc={res.returncode}); memory analysis uses previous artefacts if present")
            tail = "\n".join((res.stderr or res.stdout).splitlines()[-15:])
            out.notes.append(tail[:1500])
        p._compile_db = None  # a fresh compile_commands.json may have been generated
        p.__dict__.pop("all_defines", None)
        p.__dict__.pop("all_include_dirs", None)
        return out
