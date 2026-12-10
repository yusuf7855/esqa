"""Project model: source discovery, third-party classification, compile flags
and toolchain detection.
"""

from __future__ import annotations

import functools
import json
import os
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path

from ..config import DEFAULT_EXCLUDES, DEFAULT_THIRD_PARTY, ProjectConfig, load_config
from .utils import glob_any, host_gcc, log, run_cmd, which

HEADER_EXT = {".h", ".hpp", ".hh", ".hxx", ".inc"}
CXX_EXT = {".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx"}


@dataclass
class SourceFile:
    path: Path
    rel: str
    is_header: bool
    third_party: bool
    language: str  # "c" | "c++"
    size: int = 0


@dataclass
class CompileEntry:
    file: str  # project relative
    directory: str
    arguments: list[str]
    include_dirs: list[str] = field(default_factory=list)  # absolute
    defines: list[str] = field(default_factory=list)
    other_flags: list[str] = field(default_factory=list)


@dataclass
class Toolchain:
    kind: str  # "arm-none-eabi" | "host"
    cc: str | None
    size: str | None
    objdump: str | None
    nm: str | None
    system_includes: list[str]
    target_flags: list[str]  # e.g. -mcpu=cortex-m7 -mthumb
    clang_target: str | None  # e.g. arm-none-eabi


def _split_flags(args: list[str], directory: str) -> tuple[list[str], list[str], list[str]]:
    incs: list[str] = []
    defs: list[str] = []
    other: list[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        nxt = args[i + 1] if i + 1 < len(args) else None
        if a in ("-I", "-isystem", "-iquote") and nxt is not None:
            incs.append(os.path.normpath(os.path.join(directory, nxt)))
            i += 2
            continue
        if a.startswith("-I"):
            incs.append(os.path.normpath(os.path.join(directory, a[2:])))
        elif a.startswith("-isystem") and len(a) > 8:
            incs.append(os.path.normpath(os.path.join(directory, a[8:])))
        elif a == "-D" and nxt is not None:
            defs.append(nxt)
            i += 2
            continue
        elif a.startswith("-D"):
            defs.append(a[2:])
        elif a in ("-o", "-MF", "-MT", "-MQ") and nxt is not None:
            i += 2
            continue
        elif a in ("-c", "-MD", "-MMD", "-MP") or a.startswith("-o"):
            pass
        elif a.startswith("-m") or a.startswith("-std") or a.startswith("-f") and "stack-usage" not in a and "callgraph" not in a:
            other.append(a)
        i += 1
    return incs, defs, other


def _unique(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))


def _common_context(entries: list[CompileEntry]) -> tuple[list[str], list[str], list[str]]:
    """Build context for a source the compile database does not list: every include directory of the database
    (generated headers such as Kconfig's autoconf.h live in one of them) and the defines and target/language flags
    that every compiled unit shares (-mcpu, -DSTM32F40_41xxx, -std); per-file values are left out."""
    if not entries:
        return [], [], []
    incs = _unique([d for e in entries for d in e.include_dirs])
    shared_defs = set(entries[0].defines).intersection(*(e.defines for e in entries[1:]))
    shared_other = set(entries[0].other_flags).intersection(*(e.other_flags for e in entries[1:]))
    defs = [d for d in _unique(entries[0].defines) if d in shared_defs]
    other = [o for o in _unique(entries[0].other_flags) if o in shared_other]
    return incs, defs, other


def _isabs(path: str) -> bool:
    return os.path.isabs(path) or bool(re.match(r"^[A-Za-z]:[\\/]", path))


def _reroot(value: str, remap: tuple[str, str]) -> str:
    """Replace the old checkout prefix in a path or in a ``-I<path>`` style argument."""
    old, new = remap
    v = value.replace("\\", "/")
    for flag in ("", "-I", "-isystem", "-iquote", "-include", "-imacros", "--sysroot="):
        head = flag + old
        if v == head:
            return flag + new
        if v.startswith(head + "/"):
            return flag + new + v[len(head):]
    return value


# Build descriptions that name the sources a build compiles (make/Kbuild/CMake/meson/SCons, Eclipse/Keil/IAR projects)
_BUILD_FILE_RE = re.compile(
    r"^(?:(?:GNU)?[Mm]akefile.*|Kbuild.*|CMakeLists\.txt|meson\.build|SCons(?:truct|cript)|\.cproject"
    r"|.*\.(?:mk|mak|cmake|uvprojx|uvproj|ewp))$")
_HEAP_RE = re.compile(r"\bheap_([1-5])(?![0-9A-Za-z_])")


@dataclass
class RtosPortSelection:
    """The part of a vendored FreeRTOS kernel's ``portable/`` layer that the build uses.

    A kernel tree carries every port (GCC/IAR/Keil, ARM_CM0 ... ARM_CM85, MPU variants) and all five heap
    implementations; only one port and one heap are compiled. Analysing the others would add duplicate
    definitions (``PendSV_Handler``, ``pvPortMalloc``) to the call graph and to the ISR and stack tables.
    """
    kernel: str                      # project relative kernel directory ("" for the root)
    ports: list[str]                 # "GCC/ARM_CM4F" - from the include path or the compile database
    heap: str | None                 # "heap_4"
    heap_source: str | None          # where the heap choice comes from
    excluded: list[str] = field(default_factory=list)

    def note(self) -> str:
        where = f"{self.kernel}/portable" if self.kernel else "portable"
        heap = f"{self.heap} ({self.heap_source})" if self.heap else "belirlenemedi"
        return (f"FreeRTOS {where}: kullanılan port {', '.join(self.ports) or 'belirlenemedi'}, heap {heap}; "
                f"{len(self.excluded)} kullanılmayan port/heap dosyası analiz dışı")


def _strip_build_comments(name: str, text: str) -> str:
    if name.endswith((".cproject", ".uvprojx", ".uvproj", ".ewp")):
        return re.sub(r"<!--.*?-->", "", text, flags=re.S)
    return "\n".join(line.split("#", 1)[0] for line in text.splitlines())


def select_freertos_ports(rels: list[str], include_dirs: list[str], compiled: set[str],
                          build_texts: dict[str, str]) -> list[RtosPortSelection]:
    """Decide which files of each FreeRTOS ``portable/`` directory belong to the build.

    Evidence, strongest first: the compile database (files it compiles, include directories it uses), the
    configured include directories (``.../portable/GCC/ARM_CM4F``), build descriptions outside the kernel that
    name one ``heap_N`` and, for the heap, a tree with a single ``heap_N.c``. Without evidence nothing is
    dropped, so analysing the kernel repository itself keeps every port.
    """
    files = set(rels)
    kernels = sorted({r[: -len("tasks.c")].rstrip("/") for r in rels
                      if (r == "tasks.c" or r.endswith("/tasks.c"))
                      and any(x.startswith(r[: -len("tasks.c")] + "portable/") for x in files)})
    out: list[RtosPortSelection] = []
    for kernel in kernels:
        base = f"{kernel}/portable/" if kernel else "portable/"
        ports: set[str] = set()
        for d in include_dirs:
            d = d.replace("\\", "/").strip("/")
            d = d[2:] if d.startswith("./") else d
            if d.startswith(base) and not d[len(base):].startswith(("MemMang", "Common")):
                ports.add(d[len(base):].strip("/"))
        for c in compiled:
            if c.startswith(base) and c.endswith("/port.c"):
                ports.add(c[len(base):-len("/port.c")])
        heaps = sorted(r for r in files if r.startswith(base + "MemMang/") and re.search(r"/heap_[1-5]\.c$", r))
        heap = source = None
        built = sorted({Path(c).stem for c in compiled if c in heaps})
        if len(built) == 1:
            heap, source = built[0], "compile_commands.json"
        if heap is None:
            named: dict[str, str] = {}
            for name, text in sorted(build_texts.items()):
                if kernel and (name.startswith(kernel + "/")):
                    continue  # the kernel's own build files list every heap
                for m in _HEAP_RE.finditer(_strip_build_comments(name, text)):
                    named.setdefault(f"heap_{m.group(1)}", name)
            if len(named) == 1:
                heap, source = next(iter(named.items()))
        if heap is None and len(heaps) == 1:
            heap, source = Path(heaps[0]).stem, "ağaçtaki tek heap dosyası"
        excluded: list[str] = []
        mpu = any("MPU" in p.upper() for p in ports)
        for r in sorted(files):
            if not r.startswith(base):
                continue
            sub = r[len(base):]
            if sub.startswith("MemMang/"):
                keep = heap is None or not re.search(r"/heap_[1-5]\.c$", r) or Path(r).stem == heap
            elif sub.startswith("Common/"):
                keep = not ports or mpu or r in compiled
            else:
                keep = not ports or any(sub.startswith(p + "/") for p in ports) or r in compiled
            if not keep:
                excluded.append(r)
        if ports or heap:
            out.append(RtosPortSelection(kernel, sorted(ports), heap, source, excluded))
    return out


class Project:
    """A C/C++ embedded project rooted at ``root``."""

    def __init__(self, root: Path | str, config: ProjectConfig | None = None, config_path: Path | None = None):
        self.root = Path(root).resolve()
        if not self.root.is_dir():
            raise FileNotFoundError(f"project directory not found: {self.root}")
        self.config = config or load_config(self.root, config_path)
        self._files: list[SourceFile] | None = None
        self._compile_db: dict[str, CompileEntry] | None = None
        self._lines_cache: dict[str, list[str]] = {}
        self._toolchain: Toolchain | None = None
        self._rtos_ports: list[RtosPortSelection] = []

    # ------------------------------------------------------------------ files
    @property
    def name(self) -> str:
        return self.config.name or self.root.name

    def _excluded(self, rel: str) -> bool:
        return glob_any(rel, DEFAULT_EXCLUDES + self.config.sources.exclude)

    def is_third_party(self, rel: str) -> bool:
        return glob_any(rel, self.config.sources.third_party or []) or glob_any(rel, DEFAULT_THIRD_PARTY)

    @property
    def files(self) -> list[SourceFile]:
        if self._files is None:
            self._files = self._discover()
        return self._files

    def _discover(self) -> list[SourceFile]:
        exts = {e.lower() for e in self.config.sources.extensions}
        result: list[SourceFile] = []
        build_files: list[str] = []
        for dirpath, dirnames, filenames in os.walk(self.root):
            rel_dir = os.path.relpath(dirpath, self.root).replace(os.sep, "/")
            rel_dir = "" if rel_dir == "." else rel_dir
            # prune excluded/hidden directories early
            keep = []
            for d in sorted(dirnames):
                rd = f"{rel_dir}/{d}" if rel_dir else d
                if d.startswith(".") or self._excluded(rd + "/x"):
                    continue
                keep.append(d)
            dirnames[:] = keep
            for fn in sorted(filenames):
                ext = os.path.splitext(fn)[1].lower()
                if _BUILD_FILE_RE.match(fn):
                    build_files.append(f"{rel_dir}/{fn}" if rel_dir else fn)
                if ext not in exts:
                    continue
                rel = f"{rel_dir}/{fn}" if rel_dir else fn
                if self._excluded(rel) or not glob_any(rel, self.config.sources.include or ["**"]):
                    continue
                p = Path(dirpath) / fn
                result.append(
                    SourceFile(
                        path=p,
                        rel=rel,
                        is_header=ext in HEADER_EXT,
                        third_party=self.is_third_party(rel),
                        language="c++" if ext in CXX_EXT else "c",
                        size=p.stat().st_size,
                    )
                )
        self._rtos_ports = self._select_rtos_ports([f.rel for f in result], build_files)
        dropped = {rel for sel in self._rtos_ports for rel in sel.excluded}
        return [f for f in result if f.rel not in dropped] if dropped else result

    @property
    def rtos_ports(self) -> list[RtosPortSelection]:
        """FreeRTOS port/heap selection made during file discovery (see ``select_freertos_ports``)."""
        _ = self.files
        return self._rtos_ports

    def _select_rtos_ports(self, rels: list[str], build_files: list[str]) -> list[RtosPortSelection]:
        inc_rel: list[str] = list(self.config.sources.include_dirs)
        compiled: set[str] = set()
        for e in self._raw_compile_db.values():
            compiled.add(e.file)
            for d in e.include_dirs:
                r = os.path.relpath(d, self.root).replace(os.sep, "/")
                if not r.startswith(".."):
                    inc_rel.append(r)
        texts: dict[str, str] = {}
        for bf in build_files:
            try:
                path = self.root / bf
                if path.stat().st_size <= 2_000_000:
                    texts[bf] = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
        return select_freertos_ports(rels, inc_rel, compiled, texts)

    def sources(self, include_third_party: bool | None = None, headers: bool = False) -> list[SourceFile]:
        if include_third_party is None:
            include_third_party = self.config.sources.analyze_third_party
        out = []
        for f in self.files:
            if f.is_header and not headers:
                continue
            if f.third_party and not include_third_party:
                continue
            out.append(f)
        return out

    def first_party_files(self, headers: bool = True) -> list[SourceFile]:
        return [f for f in self.files if not f.third_party and (headers or not f.is_header)]

    def rel(self, path: str | Path) -> str:
        """Normalise a path reported by a tool to a project relative POSIX path."""
        p = str(path).replace("\\", "/")
        try:
            pp = Path(p)
            if not pp.is_absolute():
                pp = self.root / pp
            return pp.resolve().relative_to(self.root).as_posix()
        except (ValueError, OSError):
            return p

    def abspath(self, rel: str) -> Path:
        return (self.root / rel).resolve()

    def lines(self, rel: str) -> list[str]:
        if rel not in self._lines_cache:
            try:
                self._lines_cache[rel] = (self.root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                self._lines_cache[rel] = []
        return self._lines_cache[rel]

    def line_text(self, rel: str, line: int) -> str:
        ls = self.lines(rel)
        return ls[line - 1] if 0 < line <= len(ls) else ""

    def module_of(self, rel: str) -> str:
        depth = self.config.sources.module_depth
        parts = rel.split("/")
        if depth <= 0:
            stem = os.path.splitext(parts[-1])[0]
            return stem
        return "/".join(parts[:-1][:depth]) or parts[0]

    # --------------------------------------------------------------- includes
    @functools.cached_property
    def generated_include_dir(self) -> str | None:
        """Directory holding ``sources.generated_headers`` (written on first use, stale files removed)."""
        headers = self.config.sources.generated_headers
        if not headers:
            return None
        base = self.root / ".esqa" / "generated" / "include"
        # the analysed repository may be untrusted: never write or delete through a planted symlink
        chain = [self.root / ".esqa", base.parent, base]
        for name in headers:
            rel = Path(name.replace("\\", "/"))
            chain += [base.joinpath(*rel.parts[:i]) for i in range(1, len(rel.parts))]
        if any(c.is_symlink() for c in chain) or not str(base.resolve()).startswith(str(self.root.resolve()) + os.sep):
            log.warning("generated_headers ignored: %s is a symbolic link or outside the project", base)
            return None
        wanted = {Path(name.replace("\\", "/")) for name in headers}
        if base.is_dir():
            for old in base.rglob("*"):
                if (old.is_file() or old.is_symlink()) and old.relative_to(base) not in wanted:
                    old.unlink()
        for name, text in headers.items():
            target = base / name.replace("\\", "/")
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.is_symlink():
                target.unlink()
            text = text if text.endswith("\n") else text + "\n"
            if not target.is_file() or target.read_text(encoding="utf-8", errors="replace") != text:
                target.write_text(text, encoding="utf-8")  # unchanged files keep their mtime (tool caches)
        return str(base.resolve())

    @functools.cached_property
    def include_dirs(self) -> list[str]:
        """Absolute include directories (configured or auto-detected), generated headers last."""
        if self.config.sources.include_dirs:
            dirs = [str((self.root / d).resolve()) for d in self.config.sources.include_dirs]
        else:
            dirs = sorted({str(f.path.parent) for f in self.files if f.is_header})
        if self.generated_include_dir:
            dirs.append(self.generated_include_dir)
        return dirs

    # ---------------------------------------------------------- compile db
    def find_compile_commands(self) -> Path | None:
        if self.config.build.compile_commands:
            p = self.root / self.config.build.compile_commands
            return p if p.is_file() else None
        for cand in ("compile_commands.json", "build/compile_commands.json", "Debug/compile_commands.json"):
            p = self.root / cand
            if p.is_file():
                return p
        return None

    @property
    def compile_db(self) -> dict[str, CompileEntry]:
        if self._compile_db is None:
            self._compile_db = self._load_compile_db()
        return self._compile_db

    def _load_compile_db(self) -> dict[str, CompileEntry]:
        self.__dict__.pop("_raw_compile_db", None)   # re-read: a build may have produced a new database
        db = dict(self._raw_compile_db)
        # synthesize entries for sources missing from the database (files the build configuration does not compile,
        # e.g. drivers disabled in Kconfig): they get the build's context, not only the auto-detected header dirs
        base_incs, base_defs, base_other = _common_context(list(db.values()))
        incs = _unique(base_incs + list(self.include_dirs))
        defs = _unique(base_defs + list(self.config.sources.defines))
        other = _unique(base_other + list(self.config.build.cflags))
        for f in self.sources(include_third_party=True):
            if f.rel not in db:
                db[f.rel] = CompileEntry(f.rel, str(self.root), [], list(incs), list(defs), list(other))
        return db

    @functools.cached_property
    def _raw_compile_db(self) -> dict[str, CompileEntry]:
        """Entries of compile_commands.json only (no synthesized entries); independent of file discovery."""
        db: dict[str, CompileEntry] = {}
        path = self.find_compile_commands()
        if path:
            try:
                entries = json.loads(path.read_text(encoding="utf-8"))
                remap: tuple[str, str] | None = None
                for e in entries:
                    directory = e.get("directory", str(self.root))
                    args = e.get("arguments") or shlex.split(e.get("command", ""))
                    fpath = e.get("file", "")
                    absf = fpath if _isabs(fpath) else os.path.join(directory, fpath)
                    if remap is None and not os.path.exists(absf):
                        remap = self._foreign_prefix(absf)
                        if remap:
                            log.warning("%s was generated in %s; paths are mapped to %s", path, remap[0], remap[1])
                    if remap:
                        directory, absf = _reroot(directory, remap), _reroot(absf, remap)
                        args = [_reroot(a, remap) for a in args]
                    rel = self.rel(absf)
                    incs, defs, other = _split_flags(args[1:], directory)
                    if self.generated_include_dir and self.generated_include_dir not in incs:
                        incs.append(self.generated_include_dir)
                    db[rel] = CompileEntry(rel, directory, args, incs, defs, other)
                log.info("loaded %d compile commands from %s", len(db), path)
            except (OSError, ValueError) as exc:
                log.warning("cannot read %s: %s", path, exc)
        return db

    @property
    def built_sources(self) -> frozenset[str]:
        """Project-relative files compile_commands.json lists (empty without a database)."""
        return frozenset(self._raw_compile_db)

    def _foreign_prefix(self, absf: str) -> tuple[str, str] | None:
        """``compile_commands.json`` produced in another checkout (developer machine, other CI
        workspace): find the old root by matching the longest path suffix that exists here."""
        norm = absf.replace("\\", "/")
        parts = [x for x in norm.split("/") if x]
        lead = "/" if norm.startswith("/") else ""
        # keep at least one directory of the old root: never map "/" or "C:" as a whole
        for i in range(1 if lead else 2, len(parts)):
            if self.root.joinpath(*parts[i:]).is_file():
                return (lead + "/".join(parts[:i]), str(self.root))
        return None

    def flags_for(self, rel: str) -> CompileEntry:
        e = self.compile_db.get(rel)
        if e is None:
            e = CompileEntry(rel, str(self.root), [], list(self.include_dirs), list(self.config.sources.defines), list(self.config.build.cflags))
        return e

    @functools.cached_property
    def all_defines(self) -> list[str]:
        seen: dict[str, None] = {}
        for e in self.compile_db.values():
            for d in e.defines:
                seen.setdefault(d, None)
        for d in self.config.sources.defines:
            seen.setdefault(d, None)
        return list(seen)

    @functools.cached_property
    def all_include_dirs(self) -> list[str]:
        seen: dict[str, None] = {}
        for e in self.compile_db.values():
            for d in e.include_dirs:
                seen.setdefault(d, None)
        for d in self.include_dirs:
            seen.setdefault(d, None)
        return list(seen)

    # ------------------------------------------------------------- toolchain
    @property
    def toolchain(self) -> Toolchain:
        if self._toolchain is None:
            self._toolchain = detect_toolchain(self)
        return self._toolchain

    def is_embedded_target(self) -> bool:
        return self.toolchain.kind == "arm-none-eabi"


def _looks_like_arm_project(project: Project) -> bool:
    if project.config.target.cpu or project.config.target.mcu:
        return True
    pat = re.compile(r"core_cm\d|stm32|cortex-m|__arm__|CMSIS|FreeRTOSConfig", re.I)
    for f in project.files[:400]:
        if pat.search(f.rel):
            return True
    for p in list(project.root.glob("*.ld")) + list(project.root.glob("**/startup_*.s"))[:3]:
        if p.exists():
            return True
    return False


def _system_includes(cc: str) -> list[str]:
    r = run_cmd([cc, "-xc", "-E", "-v", "-"], timeout=60, input_text="")
    text = r.stderr
    out, on = [], False
    for line in text.splitlines():
        if line.startswith("#include <...> search starts here"):
            on = True
            continue
        if line.startswith("End of search list"):
            break
        if on:
            out.append(os.path.normpath(line.strip()))
    return out


# Flags that change how the code is parsed or laid out (target, ABI, char signedness, enum size, half floats).
# They must reach every tool, or sizes, types and stack frames differ from the real build.
TARGET_FLAG_PREFIXES = ("-mcpu", "-mthumb", "-mfpu", "-mfloat-abi", "-march", "-mabi", "-mtune", "-mlittle-endian",
                        "-mbig-endian", "-mfp16-format", "-funsigned-char", "-fsigned-char", "-fshort-enums",
                        "-fno-short-enums", "-fshort-wchar", "-fno-short-wchar", "-ffreestanding", "-fno-builtin",
                        "-fms-extensions", "-fno-common", "-fcommon", "-fpack-struct", "-fno-strict-aliasing")
_GCC_ONLY_FLAGS = ("-mfp16-format", "-mtune")   # clang rejects these (and supports __fp16 natively on ARM)


def target_flags(flags: list[str], *, for_clang: bool = False) -> list[str]:
    """The target / semantics subset of a compiler command line, for a gcc or a clang-based tool."""
    out = [a for a in flags if a.startswith(TARGET_FLAG_PREFIXES)]
    if for_clang:
        out = [a for a in out if not a.startswith(_GCC_ONLY_FLAGS)]
    return out


def _cpu_flags(project: Project) -> list[str]:
    for e in project.compile_db.values():
        flags = target_flags(e.other_flags)
        if any(a.startswith("-mcpu") or a.startswith("-march") for a in flags):
            return flags
    cpu = project.config.target.cpu
    flags = target_flags(project.config.build.cflags)
    if flags:
        return flags
    if cpu:
        return [f"-mcpu={cpu}", "-mthumb"]
    return ["-mcpu=cortex-m4", "-mthumb"]


def detect_toolchain(project: Project) -> Toolchain:
    pref = project.config.target.toolchain
    arm_cc = which("arm-none-eabi-gcc")
    use_arm = pref == "arm-none-eabi" or (pref == "auto" and arm_cc and _looks_like_arm_project(project))
    if use_arm and arm_cc:
        return Toolchain(
            kind="arm-none-eabi",
            cc=arm_cc,
            size=which("arm-none-eabi-size"),
            objdump=which("arm-none-eabi-objdump"),
            nm=which("arm-none-eabi-nm"),
            system_includes=_system_includes(arm_cc),
            target_flags=_cpu_flags(project),
            clang_target="arm-none-eabi",
        )
    host_cc = host_gcc()
    return Toolchain(
        kind="host",
        cc=host_cc,
        size=which("size"),
        objdump=which("objdump"),
        nm=which("nm"),
        system_includes=_system_includes(host_cc) if host_cc else [],
        target_flags=[],
        clang_target=None,
    )
