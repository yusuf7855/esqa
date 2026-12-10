"""Static stack usage analysis.

Uses GCC's ``-fstack-usage`` (.su: frame size per function) and
``-fcallgraph-info=su`` (.ci: call graph per translation unit). When the
project build did not produce them, ESQA compiles every translation unit
itself with these flags. The worst-case stack depth of each function is the
largest sum of frame sizes along any call path; recursion, VLAs/alloca
(dynamic frames) and unresolved function-pointer calls make the bound
unknown and are reported as such.
"""

from __future__ import annotations

import os
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from ..core.codemodel import get_code_model
from ..core.utils import clip_text, run_cmd
from ..knowledge import advice_for
from ..models import Category, Confidence
from .base import Analyzer, AnalyzerOutput, register

_SU_RE = re.compile(r"^(?P<file>.+?):(?P<line>\d+):(?P<col>\d+):(?P<func>[^\t]+)\t(?P<bytes>\d+)\t(?P<qual>[\w,]+)")
_NODE_RE = re.compile(r'node: \{ title: "(?P<title>[^"]+)" label: "(?P<label>[^"]*)"(?P<rest>[^}]*)\}')
_EDGE_RE = re.compile(r'edge: \{ sourcename: "(?P<src>[^"]+)" targetname: "(?P<dst>[^"]+)"(?: label: "(?P<label>[^"]*)")? \}')

# Conservative estimates (bytes) for common newlib-nano / libgcc functions on Cortex-M.
# Error / assertion handlers that end in a reset or a halt. Paths into them are not nominal operation: the
# worst case is reported twice, with and without them (option ``fault_handlers`` adds regular expressions).
DEFAULT_FAULT_HANDLERS = [
    r"assert_?fail(ed|ure)?", r"\w*_assert(ion)?_?(fail(ed|ure)?|called|handler)", r"v?assert_?called",
    r"__assert(_func|_fail|_rtn)?", r"_?error_?handler", r"abort", r"_?exit", r"\w*panic", r"\w*fault_?handler",
]

DEFAULT_EXTERNAL_STACK = {
    "printf": 128, "sprintf": 128, "snprintf": 128, "vsnprintf": 128, "vsprintf": 128, "fprintf": 128,
    "puts": 48, "malloc": 40, "free": 32, "calloc": 48, "realloc": 48, "_malloc_r": 40, "_free_r": 32,
    "memcpy": 16, "memmove": 16, "memset": 8, "memcmp": 16, "strlen": 8, "strcpy": 8, "strncpy": 16,
    "strcat": 16, "strcmp": 16, "strncmp": 16, "strchr": 8, "strstr": 24, "rand": 16, "srand": 8,
    "atoi": 24, "strtol": 32, "strtoul": 32, "abs": 0, "__aeabi_uldivmod": 32, "__aeabi_ldivmod": 32,
    "__aeabi_idiv": 8, "__aeabi_uidiv": 8, "__aeabi_dadd": 24, "__aeabi_dmul": 24, "__aeabi_ddiv": 32,
}


def _split_title(title: str) -> tuple[str | None, str]:
    if ":" in title and ("/" in title or title.endswith((".c", ".cpp")) or ".c:" in title):
        f, n = title.rsplit(":", 1)
        return f, n
    return None, title


@register
class StackAnalyzer(Analyzer):
    name = "stack"
    title = "Static stack analysis"
    description = "Per-function frame size and worst-case call-chain stack depth (GCC -fstack-usage / -fcallgraph-info)."
    category = Category.MEMORY
    after = ("build", "architecture")

    def _collect_files(self) -> tuple[list[Path], list[Path], str]:
        p = self.project
        bases = []
        if p.config.build.stack_usage_dir:
            bases.append((p.root / p.config.build.stack_usage_dir).resolve())
        bases += [p.root / "build", p.root / "Debug", p.root / "Release"]
        su, ci = [], []
        for b in bases:
            if b.is_dir():
                su += [x for x in b.rglob("*.su")]
                ci += [x for x in b.rglob("*.ci")]
            if su:
                return su, ci, str(b.relative_to(p.root)) if b.is_relative_to(p.root) else str(b)
        return [], [], ""

    def _self_compile(self) -> tuple[list[Path], list[Path]]:
        """Compile every translation unit with -fstack-usage -fcallgraph-info=su."""
        from .gcc import _flags_for

        p = self.project
        out_dir = self.ctx.work_dir / "stackbuild"
        out_dir.mkdir(parents=True, exist_ok=True)
        opt = self.options.get("optimization") or next(
            (a for e in list(p.compile_db.values())[:20] for a in e.arguments if re.match(r"-O[0-3sgz]$", a)), "-Os")
        files = [f.rel for f in p.sources(include_third_party=True, headers=False)]

        # The work directory persists between runs: outputs of files that are no longer analysed, or that fail to
        # compile in this run, must not be read as current results.
        for stale in out_dir.iterdir():
            if stale.suffix in (".o", ".su", ".ci"):
                stale.unlink(missing_ok=True)

        def one(rel: str):
            obj = out_dir / (rel.replace("/", "__") + ".o")
            cmd = [p.toolchain.cc or "gcc", "-c", opt, "-fstack-usage", "-fcallgraph-info=su", "-w",
                   "-ffunction-sections", "-o", str(obj)] + _flags_for(p, rel) + [str(p.root / rel)]
            return rel, obj, run_cmd(cmd, cwd=p.root, timeout=self.timeout)

        failed_own: list[tuple[str, str]] = []
        failed_vendor = 0
        su: list[Path] = []
        ci: list[Path] = []
        with ThreadPoolExecutor(max_workers=max(1, self.ctx.jobs)) as ex:
            for i, (rel, obj, res) in enumerate(ex.map(one, files)):
                self.ctx.progress(self.name, 0.5 * i / max(1, len(files)), f"stack: {rel}")
                if res.returncode != 0:
                    if p.is_third_party(rel):
                        failed_vendor += 1
                    else:
                        err = next((ln for ln in res.stderr.splitlines() if " error: " in ln or "#error" in ln), "")
                        failed_own.append((rel, err.split(" error: ", 1)[-1].strip()))
                    continue
                su += [x for x in (obj.with_suffix(".su"),) if x.is_file()]
                ci += [x for x in (obj.with_suffix(".ci"),) if x.is_file()]
        if failed_own or failed_vendor:
            own = len(files) - sum(1 for f in files if p.is_third_party(f))
            self._notes.append(
                f"stack analizi için derlenemeyen çeviri birimi: proje {len(failed_own)}/{own}, üçüncü taraf "
                f"{failed_vendor}/{len(files) - own}; bu birimlerin fonksiyonlarının stack çerçevesi bilinmiyor."
            )
            for rel, err in failed_own[:3]:
                self._notes.append(f"derlenemedi: {rel}: {clip_text(err, 160)}")
        return su, ci

    def run(self) -> AnalyzerOutput:
        out = AnalyzerOutput()
        self._notes = out.notes
        p = self.project
        su_files, ci_files, source = self._collect_files()
        if not su_files:
            if not p.toolchain.cc:
                out.notes.append("no compiler for stack analysis")
                out.metrics = {"available": False}
                return out
            su_files, ci_files = self._self_compile()
            source = "esqa-compiled"
        frames: dict[str, dict] = {}  # key -> info
        name_keys: dict[str, list[str]] = {}
        for su in su_files:
            for line in su.read_text(errors="replace").splitlines():
                m = _SU_RE.match(line.strip())
                if not m:
                    continue
                rel = p.rel(m.group("file")) if os.path.isabs(m.group("file")) else m.group("file")
                fname = m.group("func").split("(")[0].strip()
                key = f"{rel}:{fname}"
                frames[key] = {"name": fname, "file": rel, "line": int(m.group("line")), "frame": int(m.group("bytes")),
                               "qualifier": m.group("qual"), "third_party": p.is_third_party(rel)}
                name_keys.setdefault(fname, []).append(key)
        # call graph
        edges: dict[str, list[tuple[str, str | None]]] = {}
        indirect_sites: dict[str, list[str]] = {}
        model = self.ctx.get("code_model")
        if model is None and p.config.is_enabled("architecture"):
            model = get_code_model(self.ctx)
        targets_by_site: dict[tuple[str, int], list[str]] = {}
        if model is not None:
            for f in model.functions.values():
                for c in f.calls:
                    if c.indirect and c.targets:
                        targets_by_site[(c.file, c.line)] = c.targets

        built = p.built_sources

        def resolve(name: str, tu_file: str | None) -> str | None:
            keys = name_keys.get(name, [])
            if not keys:
                return None
            if len(keys) == 1:
                return keys[0]
            for k in keys:
                if tu_file and k.startswith(tu_file + ":"):
                    return k
            # several definitions of one name: the build links the one compile_commands.json compiles
            for k in keys:
                if frames[k]["file"] in built:
                    return k
            return keys[0]

        for ci in ci_files:
            text = ci.read_text(errors="replace")
            mt = re.search(r'graph: \{ title: "([^"]+)"', text)
            tu_file = p.rel(mt.group(1)) if mt and os.path.isabs(mt.group(1)) else (mt.group(1) if mt else None)
            for m in _EDGE_RE.finditer(text):
                sf, sname = _split_title(m.group("src"))
                df, dname = _split_title(m.group("dst"))
                src = resolve(sname, sf or tu_file)
                if src is None:
                    continue
                if dname == "__indirect_call":
                    lab = m.group("label") or ""
                    lm = re.match(r"(.+):(\d+):\d+", lab)
                    tg = targets_by_site.get((lm.group(1), int(lm.group(2)))) if lm else None
                    if tg:
                        for t in tg:
                            edges.setdefault(src, []).append((t, sf or tu_file))
                    else:
                        indirect_sites.setdefault(src, []).append(lab)
                    continue
                dname = re.sub(r"^__builtin_", "", dname)
                edges.setdefault(src, []).append((dname, df or tu_file))
        ext_stack = dict(DEFAULT_EXTERNAL_STACK)
        ext_stack.update({k: int(v) for k, v in self.options.get("external_stack", {}).items()})

        fault_res = [re.compile(x, re.I) for x in
                     (DEFAULT_FAULT_HANDLERS if self.options.get("default_fault_handlers", True) else [])
                     + list(self.options.get("fault_handlers", []))]

        def is_fault(name: str) -> bool:
            return any(r.fullmatch(name) for r in fault_res)

        def make_worst(skip_faults: bool):
            memo: dict[str, dict] = {}
            on_path: set[str] = set()

            def worst(key: str) -> dict:
                if key in memo:
                    return memo[key]
                info = frames[key]
                on_path.add(key)
                best = {"total": info["frame"], "path": [info["name"]], "unbounded": "dynamic" in info["qualifier"] and "bounded" not in info["qualifier"],
                        "recursive": False, "indirect": bool(indirect_sites.get(key)), "unknown": [], "estimated": [], "fault_calls": []}
                for callee, tu in edges.get(key, []):
                    if skip_faults and is_fault(callee):
                        best["fault_calls"] = sorted(set(best["fault_calls"]) | {callee})
                        continue
                    ck = resolve(callee, tu)
                    if ck is None:
                        if callee in ext_stack:
                            sub = {"total": ext_stack[callee], "path": [callee + "*"], "unbounded": False, "recursive": False,
                                   "indirect": False, "unknown": [], "estimated": [callee]}
                        else:
                            sub = {"total": 0, "path": [callee + "?"], "unbounded": False, "recursive": False, "indirect": False,
                                   "unknown": [callee], "estimated": []}
                    elif ck in on_path:
                        best["recursive"] = True
                        best["unbounded"] = True
                        continue
                    else:
                        sub = worst(ck)
                    best["unbounded"] |= sub["unbounded"]
                    best["recursive"] |= sub["recursive"]
                    best["indirect"] |= sub["indirect"]
                    best["unknown"] = sorted(set(best["unknown"]) | set(sub["unknown"]))[:20]
                    best["estimated"] = sorted(set(best["estimated"]) | set(sub["estimated"]))[:20]
                    best["fault_calls"] = sorted(set(best["fault_calls"]) | set(sub.get("fault_calls", ())))[:10]
                    if info["frame"] + sub["total"] > best["total"]:
                        best["total"] = info["frame"] + sub["total"]
                        best["path"] = [info["name"]] + sub["path"]
                on_path.discard(key)
                memo[key] = best
                return best
            return worst

        import sys

        sys.setrecursionlimit(max(sys.getrecursionlimit(), 20000))
        worst = make_worst(skip_faults=True)        # nominal operation
        worst_all = make_worst(skip_faults=False)   # including error/assert handlers
        results = []
        for key in frames:
            w = worst(key)
            wa = worst_all(key) if not is_fault(frames[key]["name"]) else w
            f = frames[key]
            results.append({**f, "worst_case": w["total"], "path": w["path"][:30], "unbounded": w["unbounded"],
                            "recursive": w["recursive"], "indirect": w["indirect"], "unknown_callees": w["unknown"],
                            "estimated_callees": w["estimated"],
                            "worst_case_with_faults": max(wa["total"], w["total"]),
                            "fault_path": wa["path"][:30] if wa["total"] > w["total"] else [],
                            "fault_handlers": w["fault_calls"]})
        results.sort(key=lambda r: -r["worst_case"])
        by_name = {}
        for r in results:
            by_name.setdefault(r["name"], r)
        self.ctx.put("stack_results", by_name)

        th = p.config.thresholds
        for r in results:
            if r["third_party"]:
                continue
            if r["frame"] >= th.function_stack_warning:
                sev = "high" if r["frame"] >= th.function_stack_error else "medium"
                out.findings.append(self.finding(
                    rule_id="esqa:stack.frame", title=f"Büyük stack çerçevesi: {r['name']} ({r['frame']} bayt)",
                    message=f"'{r['name']}' tek başına {r['frame']} bayt stack kullanıyor (eşik {th.function_stack_warning}/{th.function_stack_error}). "
                            f"En kötü durum çağrı zinciri: {r['worst_case']} bayt.",
                    file=r["file"], line=r["line"], severity=sev, kind="excessive-stack", category=Category.MEMORY,
                    cwe=[770, 400], recommendation=advice_for("excessive-stack"), confidence=Confidence.HIGH, function=r["name"],
                    standards={"IEC 61508-3": ["Table A.2 (static resource allocation)"]},
                ))
            if "dynamic" in r["qualifier"] and "bounded" not in r["qualifier"]:
                out.findings.append(self.finding(
                    rule_id="esqa:stack.dynamic", title=f"Sınırsız (dinamik) stack çerçevesi: {r['name']}",
                    message=f"'{r['name']}' VLA veya alloca kullandığı için stack tüketimi derleme zamanında sınırlanamıyor.",
                    file=r["file"], line=r["line"], severity="medium", kind="vla", category=Category.MEMORY,
                    cwe=[770], standards={"MISRA C:2012": ["Rule 18.8"]}, recommendation=advice_for("vla"),
                    confidence=Confidence.HIGH, function=r["name"],
                ))
        # One vector per handler name: several definitions (alternative drivers selected by configuration,
        # e.g. two files defining DMA1_Stream3_IRQHandler) are one entry with the largest worst case.
        isr_rows: list[dict] = []
        isr_defs: dict[str, list[str]] = {}
        for r in results:   # sorted by worst case: the first definition of a name is the largest
            if not re.match(r".*(_IRQHandler|_Handler)$", r["name"]) or r["name"] == "Reset_Handler":
                continue
            if r["name"] not in isr_defs:
                isr_rows.append(r)
            isr_defs.setdefault(r["name"], []).append(r["file"])
        isr_max = max((r["worst_case"] for r in isr_rows), default=0)
        isr_sum = sum(r["worst_case"] for r in isr_rows)
        main_row = by_name.get("main")
        out.metrics = {
            "available": True, "source": source, "functions": results[:2000], "function_count": len(results),
            "max_frame": max((r["frame"] for r in results if not r["third_party"]), default=0),
            "max_worst_case": max((r["worst_case"] for r in results if not r["third_party"]), default=0),
            "unbounded": [r["name"] for r in results if r["unbounded"] and not r["third_party"]],
            "isr": {"max_single": isr_max, "nested_upper_bound": isr_sum,
                    "handlers": [{"name": r["name"], "worst_case": r["worst_case"], "file": r["file"],
                                  "definitions": sorted(set(isr_defs[r["name"]]))} for r in isr_rows]},
            "main_worst_case": main_row["worst_case"] if main_row else None,
            "external_estimates": ext_stack,
            "fault_handler_patterns": [r.pattern for r in fault_res],
        }
        mem_syms = self.ctx.get("memory_regions")
        _ = mem_syms
        return out
