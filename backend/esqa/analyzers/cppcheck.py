"""Cppcheck integration (core checks + MISRA C:2012 add-on)."""

from __future__ import annotations

import functools
import hashlib
import json
import re
import shutil
import xml.etree.ElementTree as ET
from pathlib import Path

from ..core.argpolicy import cppcheck_args, rejected_note
from ..core.layoutcheck import LayoutChecker
from ..core.linkersyms import all_linker_symbols, identifier_at, linker_script_symbols
from ..core.includes import active_include_dirs, available_memory_bytes, build_overlay, human_bytes, max_unit_load
from ..core.utils import run_cmd, which
from ..knowledge import advice_for, cppcheck_rule
from ..models import Category, Confidence, Location
from ..standards.misra import MISRA_RULES, misra_severity
from .base import Analyzer, AnalyzerOutput, register

_SEV = {"error": "high", "warning": "medium", "style": "low", "performance": "low", "portability": "low", "information": "info"}
_IGNORED_IDS = {
    "missingInclude", "missingIncludeSystem", "checkersReport", "unmatchedSuppression", "toomanyconfigs",
    "noValidConfiguration", "normalCheckLevelMaxBranches", "internalAstError", "preprocessorErrorDirective",
    "unknownMacro", "funcArgNamesDifferent", "syntaxError", "cppcheckError", "internalError", "ctuOneDefinitionRuleViolation",
}
# pointer diagnostics that startup code and linker-section tables (_log_start .. _log_stop) trigger on linker symbols
_LINKER_SYMBOL_IDS = {"objectIndex", "subtractPointers", "comparePointers"}
_OOB_BUFFER = re.compile(r"out of bounds: (&?[A-Za-z_][\w.\[\]>-]*)\s*$")
_QUOTED_NAME = re.compile(r"'([A-Za-z_]\w*)'")
_MISRA_RE = re.compile(r"misra-c2012-(\d+\.\d+|dir-\d+\.\d+)")
# peak memory of one cppcheck worker per byte of header/source text it loads (simplecpp reads every #if branch),
# measured on cppcheck 2.13: ~15x for the checker, the MISRA add-on reading the dump adds ~10x
_MEM_PER_LOADED_BYTE = {False: 16, True: 26}
_MEM_WORKER_BASE = 96 * 1024 * 1024
_MEM_SHARE = 0.6            # other analysers run next to cppcheck


def _std_flag(project) -> str:
    for e in list(project.compile_db.values())[:50]:
        for a in e.other_flags:
            m = re.match(r"-std=(?:gnu|c|iso9899:)(\d\d)", a)
            if m:
                return {"89": "c89", "90": "c89", "99": "c99", "11": "c11", "17": "c17", "18": "c17", "2x": "c11", "23": "c11"}.get(m.group(1), "c11")
    for a in project.config.build.cflags:
        m = re.match(r"-std=(?:gnu|c)(\d\d)", a)
        if m:
            return {"89": "c89", "99": "c99", "11": "c11", "17": "c17"}.get(m.group(1), "c11")
    return "c11"


def _find_addon_dir() -> Path | None:
    exe = which("cppcheck")
    candidates = [
        Path("/usr/lib/x86_64-linux-gnu/cppcheck/addons"), Path("/usr/lib/cppcheck/addons"),
        Path("/usr/share/cppcheck/addons"), Path("/usr/local/share/Cppcheck/addons"),
    ]
    if exe:
        candidates.insert(0, Path(exe).resolve().parent / "addons")
    for c in candidates:
        if (c / "misra.py").is_file():
            return c
    return None


@register
class CppcheckAnalyzer(Analyzer):
    name = "cppcheck"
    title = "Cppcheck (core + MISRA C:2012)"
    description = "Data-flow based bug detection (bounds, null, leaks, UB) and MISRA C:2012 rule checking."
    category = Category.QUALITY
    executable = "cppcheck"
    after = ("build",)

    def _build_dir(self, cmd: list[str], work: Path) -> Path:
        """Incremental-analysis directory, keyed by the checkout location and the analysis configuration.

        cppcheck's build directory replays stored per-file results (add-on results included) when a file is
        unchanged, even if the command line changed. Keying the directory by every option (add-ons and their
        rule texts, defines, include paths, platform, standard) makes a configuration change - e.g. turning
        the MISRA add-on off - analyse afresh instead of reusing results of the old configuration. The results
        also contain absolute paths, so a moved checkout never reuses them either.
        """
        p = self.project
        h = hashlib.sha1(str(p.root.resolve()).encode())
        for arg in cmd:
            h.update(b"\0" + arg.encode())
            if arg.startswith("--addon="):
                addon = Path(arg.split("=", 1)[1])
                try:
                    h.update(addon.read_bytes())
                    for a in json.loads(addon.read_text()).get("args", []):
                        if a.startswith("--rule-texts="):
                            h.update(Path(a.split("=", 1)[1]).read_bytes())
                except (OSError, ValueError):
                    pass
        cache_root = p.root / ".esqa" / "cache" / "cppcheck"
        build_dir = cache_root / h.hexdigest()[:16]
        try:
            build_dir.mkdir(parents=True, exist_ok=True)
            for old in cache_root.iterdir():
                if old != build_dir:
                    shutil.rmtree(old, ignore_errors=True) if old.is_dir() else old.unlink(missing_ok=True)
        except OSError:
            build_dir = work / "build"
            build_dir.mkdir(parents=True, exist_ok=True)
        return build_dir

    @functools.cached_property
    def _linker_symbols(self) -> frozenset[str]:
        return linker_script_symbols(self.project.root)

    def _about_linker_symbols(self, cid: str, err, locs, unmap) -> bool:
        """The objects a pointer diagnostic is about are all linker-defined section symbols."""
        if cid == "objectIndex":
            names = _QUOTED_NAME.findall(err.get("msg", ""))
        else:   # subtractPointers / comparePointers name the objects through "Variable declared here." notes
            names = []
            for loc in locs[1:]:
                if (loc.get("info") or "").startswith("Variable declared here"):
                    rel = self.project.rel(unmap(loc.get("file", "")))
                    name = identifier_at(self.project.line_text(rel, int(loc.get("line", "0") or 0)),
                                         int(loc.get("column", "0") or 0))
                    if name is None:
                        return False
                    names.append(name)
        return all_linker_symbols(names, self._linker_symbols)

    @functools.cached_property
    def _layout(self) -> LayoutChecker:
        return LayoutChecker(self.project)

    def _disproved_by_layout(self, err, file: str, line: int) -> bool:
        """clang's layout shows the reported memcpy/memset stays inside the named buffer."""
        m = _OOB_BUFFER.search(err.get("msg", ""))
        rel = self.project.rel(file)
        if not m or rel.startswith(("/", "..")):
            return False
        return self._layout.copy_fits(rel, line, m.group(1))

    def _declared_for_compiler(self, file: str, line: int) -> bool:
        """The compiler sees a declaration for the call cppcheck's MISRA add-on reports under Rule 17.3."""
        rel = self.project.rel(file)
        if rel.startswith(("/", "..")):
            return False
        return self._layout.call_is_declared(rel, line)

    def run(self) -> AnalyzerOutput:
        out = AnalyzerOutput()
        p = self.project
        files = [f.rel for f in p.sources(headers=False)]
        if not files:
            out.notes.append("no C/C++ source files to analyse")
            return out
        misra = p.config.is_enabled("misra")
        work = self.ctx.work_dir / "cppcheck"
        work.mkdir(parents=True, exist_ok=True)
        platform = "arm32-wchar_t4" if p.is_embedded_target() else "native"
        cmd = [
            "cppcheck", "--xml", "--xml-version=2", "--enable=warning,style,performance,portability",
            "--inconclusive", f"--std={_std_flag(p)}", f"--platform={platform}", "--inline-suppr",
            "--suppress=missingIncludeSystem", "--suppress=missingInclude", "--suppress=unmatchedSuppression",
            "--suppress=checkersReport",
        ]
        if self.options.get("exhaustive", False):
            cmd.append("--check-level=exhaustive")
        if self.options.get("gnu_library", True):
            # GCC/Clang toolchains: GNU builtins and attributes (__builtin_expect behind likely()/unlikely(),
            # __attribute__) are known to cppcheck instead of reading as undeclared functions (MISRA 17.3)
            cmd.append("--library=gnu")
        defines = p.all_defines
        include_dirs = p.all_include_dirs
        sources = [p.root / f for f in files]
        reach = active_include_dirs(sources, include_dirs, defines, estimate=False)
        if reach.exact and self.options.get("prune_includes", True) and len(reach.used_dirs) < len(include_dirs):
            # headers only behind inactive #if branches are never part of the analysed configuration, but cppcheck
            # would still load and tokenise them (in multi-target code: every device family's register headers)
            unused = len(include_dirs) - len(reach.used_dirs)
            include_dirs = [d for d in include_dirs if d in reach.used_dirs]
            out.notes.append(
                f"cppcheck: {unused} başlık dizini include yoluna eklenmedi; analiz edilen yapılandırmada etkin "
                "hiçbir #include bu dizinlere çözümlenmiyor (yalnızca seçilmeyen #if dallarında geçiyorlar)."
            )
        elif not reach.exact:
            out.notes.append(f"cppcheck: include yolu daraltılmadı (hesaplanan #include çözülemedi: {reach.reason}).")
        overlay_root = work / "overlay"
        if reach.exact and self.options.get("prune_includes", True):
            # device packs keep all part headers of a family in one directory: hide the inactive files too
            include_dirs, saved = build_overlay(include_dirs, reach, sources, overlay_root)
            if saved:
                out.notes.append(
                    f"cppcheck: etkin olmayan #if dallarındaki başlıklar ({human_bytes(saved)}) yüklenmiyor; "
                    "aynı dizindeki etkin başlıklar bir bağlantı katmanı üzerinden veriliyor."
                )
        ov_prefix = str(overlay_root) + "/"

        def unmap(path: str) -> str:
            return "/" + path[len(ov_prefix):] if path.startswith(ov_prefix) else path

        max_load, heavy_unit = max_unit_load(sources, include_dirs)
        for d in include_dirs:
            cmd.append(f"-I{d}")
        for d in defines:
            cmd.append(f"-D{d}")
        if not defines:
            # without -D cppcheck checks up to 12 #ifdef combinations per file; analyse the configuration a build
            # without extra defines compiles, as with -D (the include pruning above assumes exactly this)
            cmd.append(f"--max-configs={int(self.options.get('max_configs', 1))}")
        extra, rejected = cppcheck_args(self.options.get("extra_args", []))
        cmd += extra
        if rejected:
            out.notes.append(rejected_note("cppcheck.extra_args", rejected))
        if misra:
            addon_dir = _find_addon_dir()
            addon = {"script": str(addon_dir / "misra.py") if addon_dir else "misra.py", "args": []}
            rule_texts = p.config.analyzer("misra").options.get("rule_texts")
            if rule_texts:
                rt = (p.root / rule_texts).resolve()
                if rt.is_file():
                    addon["args"].append(f"--rule-texts={rt}")
            addon_json = work / "misra.json"
            addon_json.write_text(json.dumps(addon))
            cmd.append(f"--addon={addon_json}")
        jobs = max(1, self.ctx.jobs)
        worker = _MEM_WORKER_BASE + _MEM_PER_LOADED_BYTE[misra] * max_load
        avail = available_memory_bytes()
        if avail:
            fit = max(1, int(avail * _MEM_SHARE // worker))
            if fit < jobs:
                jobs = fit
                out.notes.append(
                    f"cppcheck: paralel iş sayısı {self.ctx.jobs} yerine {jobs}; en büyük çeviri birimi "
                    f"({p.rel(str(heavy_unit or ''))}) {human_bytes(max_load)} kaynak yüklüyor, "
                    f"iş başına tahmini bellek {human_bytes(worker)}, kullanılabilir bellek {human_bytes(avail)}."
                )
        cmd += [f"-j{jobs}", f"--cppcheck-build-dir={self._build_dir(cmd, work)}"]
        # file list via a list file (avoids command line length limits)
        lst = work / "files.txt"
        lst.write_text("\n".join(str(p.root / f) for f in files))
        cmd.append(f"--file-list={lst}")

        self.ctx.progress(self.name, 0.1, f"cppcheck: {len(files)} dosya")
        res = run_cmd(cmd, cwd=p.root, timeout=self.timeout)
        (work / "cppcheck.xml").write_text(res.stderr)
        if res.timed_out:
            raise RuntimeError(f"cppcheck timeout after {self.timeout}s")
        xml_start = res.stderr.find("<?xml")
        if xml_start < 0:
            raise RuntimeError(f"cppcheck produced no XML (rc={res.returncode}): {res.stderr[-500:]}")
        root = ET.fromstring(res.stderr[xml_start:])
        misra_by_rule: dict[str, int] = {}
        linker_skipped: dict[str, int] = {}
        layout_disproved: list[str] = []
        implicit_disproved: list[str] = []
        for err in root.iter("error"):
            cid = err.get("id", "")
            if cid in _IGNORED_IDS:
                continue
            if cid == "misra-config":
                out.notes.append("MISRA add-on configuration warning: " + err.get("msg", ""))
                continue
            locs = err.findall("location")
            if not locs:
                continue
            l0 = locs[0]
            file = unmap(l0.get("file", ""))
            line = int(l0.get("line", "0") or 0)
            col = int(l0.get("column", "0") or 0)
            related = [
                Location(file=p.rel(unmap(loc.get("file", ""))), line=int(loc.get("line", "0") or 0),
                         column=int(loc.get("column", "0") or 0), note=loc.get("info"))
                for loc in locs[1:]
            ]
            msg = err.get("verbose") or err.get("msg") or cid
            info = cppcheck_rule(cid)
            cwe = list(info.cwe)
            if err.get("cwe"):
                try:
                    c = int(err.get("cwe"))
                    if c and c not in cwe:
                        cwe.insert(0, c)
                except ValueError:
                    pass
            m = _MISRA_RE.match(cid)
            standards: dict[str, list[str]] = {}
            if m:
                rule = m.group(1).replace("dir-", "Dir ")
                if rule == "17.3" and self._declared_for_compiler(file, line):
                    implicit_disproved.append(f"{p.rel(file)}:{line}")
                    continue
                rinfo = MISRA_RULES.get(rule, {"summary": "MISRA C:2012 rule", "category": "Required"})
                misra_by_rule[rule] = misra_by_rule.get(rule, 0) + 1
                standards["MISRA C:2012"] = [f"Rule {rule}" if not rule.startswith("Dir") else rule]
                title = f"MISRA C:2012 {'Rule ' if not rule.startswith('Dir') else ''}{rule}: {rinfo['summary']}"
                if "use --rule-texts" in msg or msg.startswith("misra violation"):
                    msg = f"{rinfo['summary']} ({rinfo['category']})."
                f = self.finding(
                    rule_id=cid, title=title, message=msg, file=file, line=line, column=col,
                    severity=misra_severity(rule), kind="misra", category=Category.QUALITY, cwe=[],
                    standards=standards, recommendation=advice_for("misra"), confidence=Confidence.HIGH,
                    related=related, tool="cppcheck-misra", extra={"misra_category": rinfo["category"]},
                )
                out.findings.append(f)
                continue
            if cid in _LINKER_SYMBOL_IDS and self._about_linker_symbols(cid, err, locs, unmap):
                linker_skipped[cid] = linker_skipped.get(cid, 0) + 1
                continue
            if cid == "bufferAccessOutOfBounds" and self._disproved_by_layout(err, file, line):
                layout_disproved.append(f"{p.rel(file)}:{line}")
                continue
            if info.cert:
                standards["CERT C"] = list(info.cert)
            if info.misra:
                standards["MISRA C:2012"] = [r if r.startswith("Dir") else f"Rule {r}" for r in info.misra]
            if cwe:
                standards["CWE"] = [f"CWE-{c}" for c in cwe]
            sev = info.severity or _SEV.get(err.get("severity", "style"), "low")
            conf = Confidence.LOW if err.get("inconclusive") == "true" else Confidence.HIGH
            kind = info.kind if info.kind != "general" else {"style": "style", "performance": "performance", "portability": "portability"}.get(err.get("severity", ""), "compiler-warning")
            cat = None
            from ..knowledge import SECURITY_KINDS

            cat = Category.SECURITY if kind in SECURITY_KINDS else Category.QUALITY
            out.findings.append(
                self.finding(
                    rule_id=f"cppcheck:{cid}", title=err.get("msg", cid), message=msg, file=file, line=line,
                    column=col, severity=sev, kind=kind, category=cat, cwe=cwe, standards=standards,
                    recommendation=advice_for(kind), confidence=conf, related=related, tool="cppcheck",
                    extra={"cppcheck_id": cid, "cppcheck_severity": err.get("severity")},
                )
            )
        if implicit_disproved:
            out.notes.append(
                f"{len(implicit_disproved)} MISRA 17.3 (örtük fonksiyon bildirimi) bulgusu atlandı: clang, projenin "
                "bayrakları ve araç zincirinin sistem başlıklarıyla birimi hatasız ayrıştırdı ve o satırda örtük "
                "bildirim yok (cppcheck sistem başlıklarını okumaz; bzero gibi POSIX/BSD fonksiyonlarının "
                f"bildirimini göremez): {', '.join(implicit_disproved[:5])}"
            )
        if layout_disproved:
            out.notes.append(
                f"{len(layout_disproved)} cppcheck bufferAccessOutOfBounds bulgusu atlandı: kopyalanan boyut ve "
                "tamponun boyutu derleme zamanı sabiti, clang'ın hedef yerleşimine göre erişim sınır içinde "
                f"(cppcheck bazı tiplerin sizeof değerini yanlış hesaplar): {', '.join(layout_disproved[:5])}"
            )
        if linker_skipped:
            detail = ", ".join(f"{n} {cid}" for cid, n in sorted(linker_skipped.items()))
            out.notes.append(
                f"{sum(linker_skipped.values())} cppcheck bulgusu atlandı ({detail}): işaret edilen nesneler linker "
                "sembolleri (ör. _log_start/_log_stop, _sdata/_edata); aralarındaki çıkarma, karşılaştırma ve "
                "indeksleme linker'ın yerleştirdiği bir bölümü dolaşır."
            )
        out.metrics = {
            "linker_symbol_findings_skipped": linker_skipped,
            "misra_by_rule": misra_by_rule, "files_analyzed": len(files), "misra_enabled": misra,
            "include_dirs": len(include_dirs), "include_dirs_configured": len(p.all_include_dirs), "jobs": jobs,
            "max_unit_load_bytes": max_load,
        }
        return out
