"""GNU ld map file and ELF parsing for RAM/Flash analysis."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

_SIZE_SUFFIX = {"K": 1024, "k": 1024, "M": 1024 * 1024, "m": 1024 * 1024}


def parse_size(v) -> int:
    if isinstance(v, int):
        return v
    s = str(v).strip()
    m = re.match(r"^(0[xX][0-9a-fA-F]+|\d+)\s*([KkMm]?)$", s)
    if not m:
        raise ValueError(f"invalid size: {v}")
    return int(m.group(1), 0) * _SIZE_SUFFIX.get(m.group(2), 1)


@dataclass
class Region:
    name: str
    origin: int
    length: int
    attributes: str = ""
    used: int = 0
    kind: str = "other"  # flash | ram | other

    def contains(self, addr: int) -> bool:
        return self.origin <= addr < self.origin + self.length


@dataclass
class InputSection:
    section: str
    output: str
    addr: int
    size: int
    obj: str


@dataclass
class MapInfo:
    regions: list[Region] = field(default_factory=list)
    symbols: dict[str, int] = field(default_factory=dict)  # linker script assignments
    inputs: list[InputSection] = field(default_factory=list)
    output_sections: dict[str, tuple[int, int]] = field(default_factory=dict)  # name -> (addr, size)


_MEMCFG_RE = re.compile(r"^(\S+)\s+0x([0-9a-fA-F]+)\s+0x([0-9a-fA-F]+)\s*(\S*)\s*$")
_ASSIGN_RE = re.compile(r"^\s+0x([0-9a-fA-F]+)\s+(?:PROVIDE\s*\(\s*)?([A-Za-z_][\w.]*)\s*=")
_OUT_RE = re.compile(r"^(\.[\w.$]+|[A-Za-z_][\w.$]*)\s+0x([0-9a-fA-F]+)\s+0x([0-9a-fA-F]+)")
_OUT_NAME_ONLY = re.compile(r"^(\.[\w.$]+)\s*$")
_IN_RE = re.compile(r"^ (\.[\w.$\-]+|COMMON|\*\(COMMON\))\s+0x([0-9a-fA-F]+)\s+0x([0-9a-fA-F]+)\s+(\S.*)$")
_IN_NAME_ONLY = re.compile(r"^ (\.[\w.$\-]+|COMMON)\s*$")
_IN_CONT = re.compile(r"^\s{10,}0x([0-9a-fA-F]+)\s+0x([0-9a-fA-F]+)\s+(\S.*)$")


def parse_map(path: Path) -> MapInfo:
    info = MapInfo()
    text = path.read_text(encoding="utf-8", errors="replace").splitlines()
    state = "start"
    current_out = None
    pending_in = None
    pending_out = None
    for line in text:
        if line.startswith("Memory Configuration"):
            state = "memcfg"
            continue
        if line.startswith("Linker script and memory map"):
            state = "map"
            continue
        if state == "memcfg":
            m = _MEMCFG_RE.match(line.strip())
            if m and m.group(1) not in ("Name", "*default*"):
                info.regions.append(Region(m.group(1), int(m.group(2), 16), int(m.group(3), 16), m.group(4)))
            continue
        if state != "map":
            continue
        m = _ASSIGN_RE.match(line)
        if m:
            info.symbols.setdefault(m.group(2), int(m.group(1), 16))
        if pending_out is not None:
            m2 = re.match(r"^\s+0x([0-9a-fA-F]+)\s+0x([0-9a-fA-F]+)", line)
            if m2:
                info.output_sections[pending_out] = (int(m2.group(1), 16), int(m2.group(2), 16))
                current_out = pending_out
            pending_out = None
        m = _OUT_RE.match(line)
        if m and not line.startswith(" "):
            current_out = m.group(1)
            info.output_sections[current_out] = (int(m.group(2), 16), int(m.group(3), 16))
            continue
        m = _OUT_NAME_ONLY.match(line)
        if m and not line.startswith(" "):
            pending_out = m.group(1)
            continue
        if pending_in is not None:
            m = _IN_CONT.match(line)
            if m:
                info.inputs.append(InputSection(pending_in, current_out or "", int(m.group(1), 16), int(m.group(2), 16), m.group(3).strip()))
            pending_in = None
            continue
        m = _IN_RE.match(line)
        if m:
            info.inputs.append(InputSection(m.group(1), current_out or "", int(m.group(2), 16), int(m.group(3), 16), m.group(4).strip()))
            continue
        m = _IN_NAME_ONLY.match(line)
        if m:
            pending_in = m.group(1)
    return info


@dataclass
class ElfSection:
    name: str
    addr: int
    lma: int
    size: int
    alloc: bool
    write: bool
    execute: bool
    nobits: bool


@dataclass
class ElfSymbol:
    name: str
    addr: int
    size: int
    type: str  # FUNC | OBJECT
    section: str


def parse_elf(path: Path) -> tuple[list[ElfSection], list[ElfSymbol], dict]:
    from elftools.elf.elffile import ELFFile
    from elftools.elf.sections import SymbolTableSection

    sections: list[ElfSection] = []
    symbols: list[ElfSymbol] = []
    with open(path, "rb") as fh:
        elf = ELFFile(fh)
        header = {"machine": elf["e_machine"], "class": elf.elfclass, "entry": elf["e_entry"]}
        segs = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
        names = []
        for sec in elf.iter_sections():
            flags = sec["sh_flags"]
            alloc = bool(flags & 0x2)
            addr, size = sec["sh_addr"], sec["sh_size"]
            lma = addr
            if alloc and sec["sh_type"] != "SHT_NOBITS":
                for sg in segs:
                    if sg["p_vaddr"] <= addr < sg["p_vaddr"] + max(sg["p_memsz"], 1):
                        lma = sg["p_paddr"] + (addr - sg["p_vaddr"])
                        break
            sections.append(ElfSection(sec.name, addr, lma, size, alloc, bool(flags & 0x1), bool(flags & 0x4),
                                       sec["sh_type"] == "SHT_NOBITS"))
            names.append(sec.name)
        for sec in elf.iter_sections():
            if not isinstance(sec, SymbolTableSection):
                continue
            for sym in sec.iter_symbols():
                t = sym["st_info"]["type"]
                if t not in ("STT_FUNC", "STT_OBJECT") or sym["st_size"] == 0:
                    continue
                shndx = sym["st_shndx"]
                sname = names[shndx] if isinstance(shndx, int) and shndx < len(names) else str(shndx)
                symbols.append(ElfSymbol(sym.name, sym["st_value"] & ~1 if t == "STT_FUNC" else sym["st_value"],
                                         sym["st_size"], "FUNC" if t == "STT_FUNC" else "OBJECT", sname))
    return sections, symbols, header
