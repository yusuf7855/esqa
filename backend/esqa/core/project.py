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
from .utils import glob_any, log, run_cmd, which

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
        return result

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
        # synthesize entries for sources missing from the database
        for f in self.sources(include_third_party=True):
            if f.rel in db:
                continue
            incs = list(self.include_dirs)
            defs = list(self.config.sources.defines)
            other = list(self.config.build.cflags)
            db[f.rel] = CompileEntry(f.rel, str(self.root), [], incs, defs, other)
        return db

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
    host_cc = which("gcc") or which("cc")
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
