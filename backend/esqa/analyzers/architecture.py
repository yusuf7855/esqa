"""Software architecture analysis.

* function call graph (direct + calls through constant function tables)
* module dependency graph (real symbol usage) and include graph
* circular dependencies (include cycles and module cycles, Tarjan SCC)
* recursion (MISRA C:2012 Rule 17.2)
* unused (never called / never referenced) functions
* global variable usage (who reads/writes what, from which modules)
* coupling metrics (Ca, Ce, instability) and excessive dependencies
* unnecessary #include directives
"""

from __future__ import annotations

import re
from collections import defaultdict

from ..core.codemodel import get_code_model
from ..core.graph import adjacency, cycles, find_cycle_path
from ..core.utils import glob_any
from ..knowledge import advice_for
from ..models import Category, Confidence, Location
from .base import Analyzer, AnalyzerOutput, register

_STRIP = re.compile(r"/\*.*?\*/|//[^\n]*|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'", re.S)
_IDENT = re.compile(r"[A-Za-z_]\w*")
_NOT_TYPE = {"return", "if", "while", "for", "switch", "else", "case", "goto", "sizeof", "do", "defined"}


def _hidden_uses(p, model, candidates) -> dict[str, tuple[str, int]]:
    """Uses of otherwise unreferenced functions that the AST cannot see.

    * the name is an argument of a macro invocation (registration macros such as ``DECL_COMMAND(fn, ...)``,
      ``SYS_INIT(fn, ...)``, shell command tables) that stringify or paste it, so no expression refers to it;
    * the name appears in a translation unit clang parsed with errors (a missing generated header such as
      autoconf.h makes expressions invalid, and clang drops the calls inside them).

    Declarations and the definitions of every function of that name are not uses. Returns key -> first use site.
    """
    if not candidates:
        return {}
    wanted = {f.name for f in candidates}
    defs: dict[str, set[tuple[str, int]]] = defaultdict(set)
    for f in model.functions.values():
        if f.name in wanted:
            defs[f.name].add((f.file, f.line))
    error_units = getattr(model, "error_units", set())
    sites: dict[str, list[tuple[str, int]]] = defaultdict(list)
    for sf in p.first_party_files():
        text = "\n".join(p.lines(sf.rel))
        if not any(n in text for n in wanted):
            continue
        text = _STRIP.sub(lambda m: "\n" * m.group(0).count("\n"), text)
        for no, line in enumerate(text.split("\n"), 1):
            names = wanted.intersection(_IDENT.findall(line))
            for name in names:
                if (sf.rel, no) in defs[name]:
                    continue
                for m in re.finditer(rf"\b{re.escape(name)}\b", line):
                    before = line[:m.start()]
                    words = _IDENT.findall(before)
                    after = line[m.end():].lstrip()
                    if words and words[0] not in _NOT_TYPE and after.startswith("(") and \
                            re.fullmatch(r"\s*(?:[A-Za-z_]\w*[\s*]+)+", before):
                        continue                                # declaration or one-line definition
                    in_macro = re.search(r"\b[A-Z_][A-Z0-9_]*\s*\([^()]*$", before) is not None
                    # several definitions of one name are configuration alternatives (per-architecture files,
                    # a static inline stub in a header for a disabled feature); a call bound to one of them in
                    # the analysed configuration calls another in a different build
                    if in_macro or sf.rel in error_units or len(defs[name]) > 1:
                        sites[name].append((sf.rel, no))
                        break
    hidden: dict[str, tuple[str, int]] = {}
    for f in candidates:
        own = [s for s in sites.get(f.name, []) if not f.is_static or s[0] == f.file or not f.file.endswith((".c", ".cpp", ".cc"))]
        if own:
            hidden[f.key] = own[0]
    return hidden


# attributes that make a function reachable without a call: start-up sections run by the C runtime (AVR .initN,
# .init_array, .preinit_array), constructors/destructors, 'used' / 'externally_visible' (and their usual macros)
_ENTRY_ATTR = re.compile(r"section\s*\(\s*\"\.(?:init\d*|preinit_array|init_array|fini\d*|fini_array|ctors|dtors)\b"
                         r"|\b(?:constructor|destructor|externally_visible|__visible|__used)\b|__attribute__\s*\(\(\s*used\b")


def _entry_by_attribute(p, f) -> bool:
    lines = p.lines(f.file)
    head = " ".join(lines[max(0, f.line - 4):f.line])
    return bool(_ENTRY_ATTR.search(head))


ENTRY_PATTERNS = [
    r"^main$", r".*_IRQHandler$", r".*_Handler$", r"^SystemInit$", r"^vApplication\w*Hook$",
    r"^vApplicationGet\w+Memory$", r"^(Default|Reset)_?Handler$", r"^_(sbrk|write|read|close|lseek|fstat|isatty|getpid|kill|exit|open|wait|unlink|times|stat|link|fork|execve|gettimeofday)$",
    r"^__io_(putchar|getchar)$", r"^HAL_\w*(Callback|MspInit|MspDeInit)$", r"^HAL_IncTick$", r"^HAL_InitTick$",
    r"^HAL_GetTick$", r"^assert_failed$", r"^Error_Handler$", r"^__libc_init_array$", r"^_init$", r"^_fini$",
    r"^SystemClock_Config$", r"^configureTimerForRunTimeStats$", r"^getRunTimeCounterValue$",
]
ISR_PATTERNS = [r".*_IRQHandler$", r"^(NMI|HardFault|MemManage|BusFault|UsageFault|SVC|DebugMon|PendSV|SysTick)_Handler$"]


def is_isr(name: str, extra: list[str] | None = None) -> bool:
    return any(re.match(p, name) for p in ISR_PATTERNS + (extra or []))


@register
class ArchitectureAnalyzer(Analyzer):
    name = "architecture"
    title = "Architecture analysis"
    description = "Call graph, module dependencies, circular dependencies, recursion, unused functions and global variable usage."
    category = Category.ARCHITECTURE
    after = ("build",)

    def run(self) -> AnalyzerOutput:
        out = AnalyzerOutput()
        p = self.project
        th = p.config.thresholds
        model = get_code_model(self.ctx)
        if model.backend == "unavailable":
            raise RuntimeError("libclang is not available - install the 'libclang' Python package")
        if model.parse_errors:
            out.notes.extend(model.parse_errors[:10])
        self.ctx.progress(self.name, 0.6, "çağrı grafiği")

        funcs = model.functions
        edges = model.call_edges()
        callers: dict[str, set[str]] = defaultdict(set)
        callees: dict[str, set[str]] = defaultdict(set)
        edge_sites: dict[tuple[str, str], list] = defaultdict(list)
        for a, b, site in edges:
            callees[a].add(b)
            callers[b].add(a)
            edge_sites[(a, b)].append(site)

        # ---------------------------------------------------------- recursion
        internal_adj = {k: [c for c in callees.get(k, ()) if c in funcs] for k in funcs}
        recursive_funcs: set[str] = set()
        for comp in cycles(funcs.keys(), internal_adj):
            path = find_cycle_path(comp, internal_adj)
            recursive_funcs.update(comp)
            closing = edge_sites.get((path[-2], path[-1])) or []
            site = closing[0] if closing else None
            f0 = funcs[path[-2]]
            chain = " → ".join(funcs[x].name for x in path)
            out.findings.append(self.finding(
                rule_id="esqa:arch.recursion", title=f"Özyineleme (recursion): {chain}",
                message=f"Fonksiyon kendisini doğrudan veya dolaylı olarak çağırıyor: {chain}. "
                        "Stack kullanımı statik olarak sınırlandırılamaz.",
                file=site.file if site else f0.file, line=site.line if site else f0.line,
                severity="medium", kind="recursion", category=Category.MEMORY, cwe=[674],
                standards={"MISRA C:2012": ["Rule 17.2"], "IEC 61508-3": ["Table B.1 (limited use of recursion)"],
                           "EN 50716": ["Table A.12 (limited use of recursion)"]},
                recommendation=advice_for("recursion"), confidence=Confidence.HIGH, function=f0.name,
                related=[Location(file=funcs[x].file, line=funcs[x].line, note=funcs[x].name) for x in comp],
            ))

        # ---------------------------------------------------- unused functions
        extra_entries = list(self.options.get("entry_points", []))
        entry_res = [re.compile(x) for x in ENTRY_PATTERNS + extra_entries]
        unused = []
        candidates = [f for k, f in funcs.items() if not f.third_party and not callers.get(k) and not f.address_taken
                      and not any(r.match(f.name) for r in entry_res) and not _entry_by_attribute(p, f)]
        hidden = _hidden_uses(p, model, candidates)
        for f in candidates:
            if hidden.get(f.key):
                continue
            unused.append(f)
            out.findings.append(self.finding(
                rule_id="esqa:arch.unused-function",
                title=f"Kullanılmayan fonksiyon: {f.name}",
                message=f"'{f.name}' ({'static' if f.is_static else 'extern'}) hiçbir yerden çağrılmıyor ve adresi alınmıyor.",
                file=f.file, line=f.line, end_line=f.end_line, severity="low", kind="unused-function",
                cwe=[561], standards={"MISRA C:2012": ["Rule 2.1" if f.is_static else "Rule 2.2"]},
                recommendation=advice_for("unused-function"),
                confidence=Confidence.MEDIUM if not f.is_static else Confidence.HIGH, function=f.name,
                category=Category.QUALITY,
            ))

        # ------------------------------------------------------------ modules
        module_files: dict[str, set[str]] = defaultdict(set)
        for sf in p.first_party_files():
            module_files[p.module_of(sf.rel)].add(sf.rel)
        mod_edges: dict[tuple[str, str], dict] = {}
        for (a, b), n in model.module_refs.items():
            if a in module_files and b in module_files:
                mod_edges.setdefault((a, b), {"refs": 0, "calls": 0, "includes": 0})["refs"] += n
        for a, b, site in edges:
            fa = funcs.get(a)
            fb = funcs.get(b)
            if fa and fb and fa.module != fb.module and not fb.third_party:
                mod_edges.setdefault((fa.module, fb.module), {"refs": 0, "calls": 0, "includes": 0})["calls"] += 1
        inc_adj: dict[str, list[str]] = defaultdict(list)
        inc_lines: dict[tuple[str, str], int] = {}
        for e in model.includes:
            if p.is_third_party(e.dst) or p.is_third_party(e.src):
                continue
            if e.dst not in inc_adj[e.src]:
                inc_adj[e.src].append(e.dst)
                inc_lines[(e.src, e.dst)] = e.line
            ma, mb = p.module_of(e.src), p.module_of(e.dst)
            if ma != mb:
                mod_edges.setdefault((ma, mb), {"refs": 0, "calls": 0, "includes": 0})["includes"] += 1

        # ----------------------------------------------- circular dependencies
        cycle_list = []
        for comp in cycles(list(inc_adj.keys()), inc_adj):
            path = find_cycle_path(comp, inc_adj)
            chain = " → ".join(path)
            cycle_list.append({"type": "include", "nodes": path})
            src, dst = path[0], path[1]
            out.findings.append(self.finding(
                rule_id="esqa:arch.include-cycle", title=f"Döngüsel #include bağımlılığı: {chain}",
                message=f"Başlık dosyaları birbirini içeriyor: {chain}. Include guard derlemeyi kurtarsa da "
                        "bildirim sırası kırılgan hale gelir ve modüller birbirinden ayrılamaz.",
                file=src, line=inc_lines.get((src, dst), 1), severity="medium", kind="circular-dependency",
                cwe=[1047], recommendation=advice_for("circular-dependency"), confidence=Confidence.HIGH,
                standards={"ISO/IEC 25010": ["Maintainability / Modularity"], "IEC 61508-3": ["Table B.9 (modular approach)"]},
                related=[Location(file=a, line=inc_lines.get((a, b), 1), note=f"#include → {b}") for a, b in zip(path, path[1:])],
            ))
        mod_adj = adjacency([(a, b) for (a, b), v in mod_edges.items() if v["calls"] or v["refs"]])
        for comp in cycles(list(module_files.keys()), mod_adj):
            path = find_cycle_path(comp, mod_adj)
            chain = " → ".join(path)
            cycle_list.append({"type": "module", "nodes": path})
            # locate a call site that closes the cycle
            site = None
            for a, b, s in edges:
                fa, fb = funcs.get(a), funcs.get(b)
                if fa and fb and fa.module == path[-2] and fb.module == path[-1]:
                    site = s
                    break
            any_file = sorted(module_files[path[0]])[0]
            out.findings.append(self.finding(
                rule_id="esqa:arch.module-cycle", title=f"Döngüsel modül bağımlılığı: {chain}",
                message=f"Modüller karşılıklı olarak birbirini kullanıyor: {chain}.",
                file=site.file if site else any_file, line=site.line if site else 1, severity="medium",
                kind="circular-dependency", cwe=[1047], recommendation=advice_for("circular-dependency"),
                confidence=Confidence.HIGH, standards={"ISO/IEC 25010": ["Maintainability / Modularity"]},
                related=[Location(file=sorted(module_files[m])[0], line=1, note=m) for m in comp],
            ))

        # ---------------------------------------------------- coupling metrics
        modules = []
        ca: dict[str, set] = defaultdict(set)
        ce: dict[str, set] = defaultdict(set)
        for (a, b) in mod_edges:
            ce[a].add(b)
            ca[b].add(a)
        cyc_mods = {m for c in cycle_list if c["type"] == "module" for m in c["nodes"]}
        for m, files in sorted(module_files.items()):
            fns = [f for f in funcs.values() if f.module == m]
            c_a, c_e = len(ca[m]), len(ce[m])
            modules.append({
                "name": m, "files": sorted(files), "functions": len(fns), "afferent": c_a, "efferent": c_e,
                "instability": round(c_e / (c_a + c_e), 2) if (c_a + c_e) else 0.0, "in_cycle": m in cyc_mods,
                "globals": sum(1 for g in model.globals.values() if g.module == m and g.owner_function is None),
            })
            if c_e > th.module_fan_out_warning:
                f0 = sorted(files)[0]
                out.findings.append(self.finding(
                    rule_id="esqa:arch.module-fan-out", title=f"Aşırı modül bağımlılığı: {m} ({c_e} modül)",
                    message=f"'{m}' modülü {c_e} farklı modüle bağımlı (eşik {th.module_fan_out_warning}): {', '.join(sorted(ce[m]))}.",
                    file=f0, line=1, severity="low", kind="coupling", recommendation=advice_for("coupling"),
                    confidence=Confidence.HIGH, standards={"ISO/IEC 25010": ["Maintainability / Modularity"]},
                ))

        # ------------------------------------------------- function fan in/out
        fn_nodes = []
        for k, f in funcs.items():
            fo = {c for c in callees.get(k, ())}
            fn_nodes.append({
                "id": k, "name": f.name, "file": f.file, "line": f.line, "module": f.module, "static": f.is_static,
                "fan_in": len(callers.get(k, ())), "fan_out": len(fo), "recursive": k in recursive_funcs,
                "unused": f in unused, "isr": is_isr(f.name), "address_taken": f.address_taken,
            })
            if len(fo) > th.fan_out_warning and not f.third_party:
                out.findings.append(self.finding(
                    rule_id="esqa:arch.fan-out", title=f"Yüksek fan-out: {f.name} ({len(fo)} fonksiyon çağırıyor)",
                    message=f"'{f.name}' {len(fo)} farklı fonksiyonu çağırıyor (eşik {th.fan_out_warning}); sorumluluk fazlalığı.",
                    file=f.file, line=f.line, severity="info", kind="fan-out", function=f.name,
                    recommendation=advice_for("fan-out"), confidence=Confidence.HIGH,
                ))
        external = {}
        for a, b, site in edges:
            if b not in funcs and not str(b).startswith("<indirect"):
                external.setdefault(b, 0)
                external[b] += 1
        call_edges = []
        agg: dict[tuple[str, str], dict] = {}
        for a, b, site in edges:
            e = agg.setdefault((a, str(b)), {"source": a, "target": str(b), "count": 0, "indirect": site.indirect, "lines": []})
            e["count"] += 1
            if len(e["lines"]) < 5:
                e["lines"].append({"file": site.file, "line": site.line})
        call_edges = list(agg.values())

        # ----------------------------------------------------------- globals
        accesses_by_var: dict[str, list] = defaultdict(list)
        for f in funcs.values():
            for acc in f.accesses:
                accesses_by_var[acc.var].append(acc)
        globals_table = []
        for usr, g in model.globals.items():
            if g.third_party:
                continue
            accs = accesses_by_var.get(usr, [])
            mods = sorted({funcs[a.function].module for a in accs if a.function in funcs})
            fns = sorted({funcs[a.function].name for a in accs if a.function in funcs})
            writes = sum(1 for a in accs if a.kind in ("write", "rmw", "addr"))
            reads = sum(1 for a in accs if a.kind in ("read", "rmw"))
            globals_table.append({
                "name": g.name, "file": g.file, "line": g.line, "type": g.type, "size": g.size,
                "static": g.is_static, "volatile": g.is_volatile, "const": g.is_const,
                "owner_function": funcs[g.owner_function].name if g.owner_function in funcs else None,
                "modules": mods, "functions": fns, "reads": reads, "writes": writes, "module": g.module,
            })
            if not g.is_const and len(mods) > th.global_access_warning:
                out.findings.append(self.finding(
                    rule_id="esqa:arch.global-shared", title=f"Çok modülden erişilen global değişken: {g.name}",
                    message=f"'{g.name}' {len(mods)} modülden erişiliyor ({', '.join(mods)}); bağımlılığı ve hata yayılımını artırır.",
                    file=g.file, line=g.line, severity="low", kind="global-variable",
                    recommendation=advice_for("global-variable"), confidence=Confidence.HIGH,
                    standards={"EN 50716": ["Table A.12 (limited use of global variables)"]},
                ))
            elif not g.is_static and not g.is_const and g.owner_function is None and len(mods) > 1 and writes > 0:
                writer_mods = sorted({funcs[a.function].module for a in accs if a.function in funcs and a.kind in ("write", "rmw")})
                if len(writer_mods) > 1:
                    out.findings.append(self.finding(
                        rule_id="esqa:arch.global-multi-writer", title=f"Birden fazla modül tarafından yazılan global: {g.name}",
                        message=f"'{g.name}' {', '.join(writer_mods)} modüllerinde değiştiriliyor; sahiplik belirsiz.",
                        file=g.file, line=g.line, severity="info", kind="global-variable",
                        recommendation=advice_for("global-variable"), confidence=Confidence.HIGH,
                        standards={"EN 50716": ["Table A.12 (limited use of global variables)"]},
                    ))

        # ----------------------------------------------- unnecessary includes
        unused_includes = []
        direct: dict[str, list[tuple[str, int]]] = defaultdict(list)
        for e in model.includes:
            direct[e.src].append((e.dst, e.line))
        for tu_file, used in model.used_headers.items():
            for hdr, line in direct.get(tu_file, []):
                if p.is_third_party(hdr) or hdr == tu_file:
                    continue
                closure = {hdr}
                stack = [hdr]
                while stack:
                    n = stack.pop()
                    for d, _ in direct.get(n, []):
                        if d not in closure:
                            closure.add(d)
                            stack.append(d)
                if not any(h in used for h in closure):
                    unused_includes.append({"file": tu_file, "line": line, "header": hdr})
                    out.findings.append(self.finding(
                        rule_id="esqa:arch.unused-include", title=f"Gereksiz #include: {hdr}",
                        message=f"'{tu_file}' dosyası '{hdr}' başlığını içeriyor fakat ondan (veya onun içerdiklerinden) hiçbir bildirim kullanmıyor.",
                        file=tu_file, line=line, severity="info", kind="coupling", recommendation="Kullanılmayan #include satırını kaldırın; derleme süresini ve sahte bağımlılıkları azaltır.",
                        confidence=Confidence.LOW,
                    ))

        out.metrics = {
            "modules": modules,
            "module_edges": [{"source": a, "target": b, **v} for (a, b), v in sorted(mod_edges.items())],
            "include_edges": [{"source": a, "target": b, "line": inc_lines.get((a, b))} for a, bs in inc_adj.items() for b in bs],
            "call_graph": {"nodes": fn_nodes, "edges": call_edges, "external": dict(sorted(external.items(), key=lambda kv: -kv[1])[:200])},
            "cycles": cycle_list,
            "globals": sorted(globals_table, key=lambda g: (-len(g["modules"]), g["name"])),
            "unused_functions": [{"name": f.name, "file": f.file, "line": f.line, "static": f.is_static} for f in unused],
            "recursive_functions": sorted(funcs[k].name for k in recursive_funcs),
            "unused_includes": unused_includes,
            "summary": {
                "modules": len(modules), "functions": len(funcs), "call_edges": len(call_edges),
                "cycles": len(cycle_list), "globals": len(globals_table), "unused_functions": len(unused),
                "max_fan_out": max((n["fan_out"] for n in fn_nodes), default=0),
                "max_fan_in": max((n["fan_in"] for n in fn_nodes), default=0),
                "translation_units": model.tu_count,
            },
        }
        _ = glob_any
        return out
