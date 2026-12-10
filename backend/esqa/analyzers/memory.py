"""RAM / Flash usage analysis from the linked ELF and the GNU ld map file."""

from __future__ import annotations

import os
from pathlib import Path

from ..core.mapfile import Region, parse_elf, parse_map, parse_size
from ..knowledge import advice_for
from ..models import Category, Confidence
from .base import Analyzer, AnalyzerOutput, register

FLASH_HINTS = ("FLASH", "ROM", "ITCM_FLASH")
RAM_HINTS = ("RAM", "SRAM", "DTCM", "CCM", "ITCMRAM", "BKP")


def _region_kind(r: Region, cfg) -> str:
    n = r.name.upper()
    if r.name in cfg.memory.flash_regions or any(h in n for h in FLASH_HINTS) or ("x" in r.attributes and "w" not in r.attributes):
        return "flash"
    if r.name in cfg.memory.ram_regions or any(h in n for h in RAM_HINTS) or "w" in r.attributes:
        return "ram"
    return "other"


def _find_artifact(root: Path, explicit: str | None, patterns: tuple[str, ...]) -> Path | None:
    if explicit:
        p = (root / explicit).resolve()
        return p if p.is_file() else None
    cands = []
    for pat in patterns:
        for p in root.glob(pat):
            if p.is_file() and ".esqa" not in p.parts:
                cands.append(p)
    if not cands:
        return None
    return max(cands, key=lambda p: p.stat().st_mtime)


@register
class MemoryAnalyzer(Analyzer):
    name = "memory"
    title = "RAM / Flash usage"
    description = "Region usage, section breakdown, per-module and per-symbol memory consumption, heap and stack reservations."
    category = Category.MEMORY
    after = ("build",)

    def run(self) -> AnalyzerOutput:
        out = AnalyzerOutput()
        p = self.project
        cfg = p.config
        elf = _find_artifact(p.root, cfg.build.elf, ("build/*.elf", "Debug/*.elf", "Release/*.elf", "*.elf", "build/**/*.elf"))
        mapf = _find_artifact(p.root, cfg.build.map, ("build/*.map", "Debug/*.map", "Release/*.map", "*.map", "build/**/*.map"))
        if not elf and not mapf:
            out.notes.append("ELF/map dosyası bulunamadı: esqa.yml içinde build.elf / build.map belirtin veya build.command tanımlayın.")
            out.metrics = {"available": False}
            return out
        mi = parse_map(mapf) if mapf else None
        regions: list[Region] = []
        if cfg.memory.regions:
            for r in cfg.memory.regions:
                regions.append(Region(r["name"], parse_size(r["origin"]), parse_size(r["length"]), r.get("attributes", "")))
        elif mi and mi.regions:
            regions = mi.regions
        for r in regions:
            r.kind = _region_kind(r, cfg)
            r.used = 0

        sections_out = []
        symbols_out = []
        elf_secs: dict[str, object] = {}
        if elf:
            secs, syms, header = parse_elf(elf)
            elf_secs = {s.name: s for s in secs}
            for s in secs:
                if not s.alloc or s.size == 0:
                    continue
                vma_r = next((r for r in regions if r.contains(s.addr)), None)
                lma_r = next((r for r in regions if r.contains(s.lma)), None)
                if vma_r:
                    vma_r.used += s.size
                if lma_r and lma_r is not vma_r and not s.nobits:
                    lma_r.used += s.size
                sections_out.append({
                    "name": s.name, "addr": hex(s.addr), "lma": hex(s.lma), "size": s.size,
                    "region": vma_r.name if vma_r else None, "load_region": lma_r.name if lma_r and lma_r is not vma_r else None,
                    "type": "bss" if s.nobits else ("code" if s.execute else ("data" if s.write else "rodata")),
                })
            for sym in sorted(syms, key=lambda s: -s.size)[:400]:
                r = next((r for r in regions if r.contains(sym.addr)), None)
                symbols_out.append({"name": sym.name, "size": sym.size, "type": sym.type, "section": sym.section,
                                    "addr": hex(sym.addr), "region": r.name if r else None, "kind": r.kind if r else None})
        elif mi:
            for name, (addr, size) in mi.output_sections.items():
                if size == 0 or addr == 0:
                    continue
                r = next((r for r in regions if r.contains(addr)), None)
                if r:
                    r.used += size
                sections_out.append({"name": name, "addr": hex(addr), "size": size, "region": r.name if r else None})

        # per object / module contribution (from the map file)
        modules: dict[str, dict[str, int]] = {}
        if mi:
            src_index = {os.path.splitext(f.rel)[0]: f.rel for f in p.files if not f.is_header}
            for ins in mi.inputs:
                if ins.size == 0 or not ins.output:
                    continue
                es = elf_secs.get(ins.output)
                if es is not None and not es.alloc:
                    continue  # debug / comment / attribute sections do not occupy target memory
                if es is None and ins.output.startswith((".debug", ".comment", ".ARM.attributes", ".stab", ".note.gnu.build-id")):
                    continue
                region = next((r for r in regions if r.contains(ins.addr)), None)
                if region is None:
                    continue
                obj = ins.obj
                mod = None
                if ".a(" in obj:
                    mod = "lib:" + os.path.basename(obj.split("(")[0])
                else:
                    stem = os.path.splitext(obj.replace("\\", "/"))[0]
                    for k, rel in src_index.items():
                        if stem.endswith(k):
                            mod = ("3rd:" if p.is_third_party(rel) else "") + p.module_of(rel)
                            break
                    if mod is None:
                        mod = os.path.basename(obj)
                if region.kind == "ram":
                    nobits = es.nobits if es is not None else ins.output.startswith((".bss", "COMMON", "._user_heap", "._main_stack", ".noinit"))
                    kind = "ram" if nobits else "both"  # initialised data also occupies its flash load image
                else:
                    kind = "flash"
                d = modules.setdefault(mod, {"flash": 0, "ram": 0})
                if kind in ("flash", "both"):
                    d["flash"] += ins.size
                if kind in ("ram", "both"):
                    d["ram"] += ins.size
        mod_list = sorted(({"module": k, **v} for k, v in modules.items()), key=lambda m: -(m["flash"] + m["ram"]))

        th = cfg.thresholds
        reg_out = []
        ram_used = ram_total = flash_used = flash_total = 0
        # LENGTH = 0 regions are placeholders of a shared linker script (Crazyflie: FLASHPATCH, EXTMEMB0..3 for other
        # boards); listing them adds rows at 0 % that hold nothing
        placeholders = [r.name for r in regions if r.length == 0 and r.used == 0]
        if placeholders:
            out.notes.append(f"uzunluğu 0 olan {len(placeholders)} bellek bölgesi gösterilmiyor (linker betiğinde yer "
                             f"tutucu): {', '.join(placeholders)}")
        for r in regions:
            if r.length == 0 and r.used == 0:
                continue
            pct = round(100.0 * r.used / r.length, 2) if r.length else 0.0
            reg_out.append({"name": r.name, "origin": hex(r.origin), "length": r.length, "used": r.used, "free": max(0, r.length - r.used),
                            "pct": pct, "kind": r.kind, "attributes": r.attributes})
            if r.kind == "ram":
                ram_used += r.used
                ram_total += r.length
            elif r.kind == "flash":
                flash_used += r.used
                flash_total += r.length
            warn = th.ram_warning_pct if r.kind == "ram" else th.flash_warning_pct
            err = th.ram_error_pct if r.kind == "ram" else th.flash_error_pct
            if r.kind in ("ram", "flash") and pct >= warn:
                out.findings.append(self.finding(
                    rule_id=f"esqa:mem.{r.kind}-budget", title=f"{r.name} bellek bölgesi %{pct:.1f} dolu",
                    message=f"{r.name}: {r.used} / {r.length} bayt kullanılıyor (uyarı eşiği %{warn}, hata eşiği %{err}).",
                    file=cfg.build.map or (str(mapf.relative_to(p.root)) if mapf else ""), line=0,
                    severity="high" if pct >= err else "medium", kind="memory-budget", category=Category.MEMORY,
                    cwe=[400, 770], recommendation=advice_for("memory-budget"), confidence=Confidence.HIGH,
                ))
        heap = {}
        if mi:
            for k in ("_Min_Heap_Size", "__heap_size__", "_heap_size", "__HEAP_SIZE"):
                if k in mi.symbols:
                    heap["c_heap_reserved"] = mi.symbols[k]
                    break
            for k in ("_Min_Stack_Size", "__stack_size__", "_stack_size", "__STACK_SIZE"):
                if k in mi.symbols:
                    heap["main_stack_reserved"] = mi.symbols[k]
                    break
        for s in symbols_out:
            if s["name"] in ("ucHeap", "xHeap", "ucHeap1"):
                heap["rtos_heap"] = s["size"]
        largest_ram = [s for s in symbols_out if s["kind"] == "ram" and s["type"] == "OBJECT"][:25]
        largest_flash = [s for s in symbols_out if s["kind"] == "flash"][:25]
        out.metrics = {
            "available": True,
            "elf": str(elf.relative_to(p.root)) if elf and elf.is_relative_to(p.root) else (str(elf) if elf else None),
            "map": str(mapf.relative_to(p.root)) if mapf and mapf.is_relative_to(p.root) else (str(mapf) if mapf else None),
            "regions": reg_out, "sections": sections_out, "modules": mod_list[:100],
            "largest_ram_symbols": largest_ram, "largest_flash_symbols": largest_flash,
            "ram": {"used": ram_used, "total": ram_total, "pct": round(100.0 * ram_used / ram_total, 2) if ram_total else None},
            "flash": {"used": flash_used, "total": flash_total, "pct": round(100.0 * flash_used / flash_total, 2) if flash_total else None},
            "heap": heap,
            "linker_symbols": {k: v for k, v in (mi.symbols.items() if mi else []) if not k.startswith("__")} if mi else {},
        }
        self.ctx.put("memory_regions", reg_out)
        return out
