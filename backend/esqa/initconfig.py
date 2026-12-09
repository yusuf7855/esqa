"""``esqa init``: generate a commented esqa.yml from what can be detected in a project tree."""

from __future__ import annotations

import re
from pathlib import Path

_CPU_BY_FAMILY = [
    (r"STM32(F7|H7)", "cortex-m7"), (r"STM32(F4|L4|G4|WB|WL|F3)", "cortex-m4"), (r"STM32(F1|F2|L1)", "cortex-m3"),
    (r"STM32(F0|G0|C0)", "cortex-m0"), (r"STM32L0", "cortex-m0plus"), (r"STM32(U5|L5|H5)", "cortex-m33"),
    (r"NRF52", "cortex-m4"), (r"NRF53|NRF91", "cortex-m33"), (r"SAM(D2|C2)", "cortex-m0plus"), (r"SAM(E5|D5)", "cortex-m4"),
    (r"LPC17", "cortex-m3"), (r"LPC54|K6|K2", "cortex-m4"), (r"RP2040", "cortex-m0plus"),
]
_SKIP_DIRS = {".git", "build", "Debug", "Release", ".esqa", "node_modules", "cmake-build-debug", "out"}

# directories that commonly hold code copied from elsewhere; marked third party only with evidence (see vendored_dirs)
_VENDOR_CONTAINERS = {"lib", "libs", "libraries", "vendor", "vendors", "third_party", "thirdparty", "3rdparty",
                      "third-party", "external", "externals", "extern", "ext", "deps", "contrib", "sdk"}
_KNOWN_PACKAGE = re.compile(
    r"^(cmsis[\w.-]*|fatfs[\w.-]*|lwip[\w.-]*|freertos[\w.-]*|mbedtls|tinyusb|pico-sdk|hal|\w+_hal_driver|"
    r"stm32\w*|nrfx|nrf5\w*|sam[a-z]?\d\w*|lpc\d\w*|esp-idf|littlefs|cjson|nanopb|segger\w*|unity|cmock|"
    r"googletest|catch2|libopencm3|chibios\w*|u8g2|lvgl|can2040|wolfssl|micro-ecc|tinycbor)$", re.I)
_README_VENDOR = re.compile(
    r"\b(?:external|third[- ]party|vendor(?:ed)?|upstream)\s+(?:library|libraries|code|sources?|projects?|"
    r"dependenc\w*|packages?)\b|\b(?:taken|copied|imported) from\b", re.I)
_README_OWN = re.compile(r"project[- ]specific|private\)? librar", re.I)   # PlatformIO's lib/README
# per-architecture source directories of multi-target firmware (one of them is built per configuration)
_ARCH_DIRS = {"avr", "arm", "stm32", "atsam", "atsamd", "sam", "rp2040", "lpc176x", "lpc", "esp32", "esp8266", "nrf",
              "nrf52", "linux", "posix", "simulator", "sim", "x86", "riscv", "hc32f460", "ar100", "pru", "msp430",
              "pic", "mips", "teensy", "kinetis", "imxrt", "gd32", "ch32", "native", "host"}
# CMSIS device headers: stm32f407xx.h, stm32f103xb.h, stm32h7a3xx.h (not the family header stm32f4xx.h)
_DEVICE_HEADER = re.compile(r"^(stm32(?:[a-z]\d|wba|wb|wl)[0-9a-z]{1,2})x([0-9a-z])\.h$", re.I)
_DEVICE_MACRO = re.compile(r"^STM32(?:[A-Z]\d|WBA|WB|WL)[0-9A-Z]{1,2}x[0-9A-Zx]$")


def _walk(root: Path, pattern: str, limit: int = 2000, skip: tuple[str, ...] = ()):
    n = 0
    for p in root.rglob(pattern):
        rel = p.relative_to(root)
        if any(part in _SKIP_DIRS for part in rel.parts[:-1]):
            continue
        if skip and any(str(rel).startswith(s + "/") for s in skip):
            continue
        yield p
        n += 1
        if n >= limit:
            return


def vendored_dirs(root: Path) -> list[tuple[str, str]]:
    """Directories holding external code that the default third-party patterns do not already cover.

    Evidence: a git submodule; or a conventionally named container (lib/, vendor/, deps/ ...) at depth <= 2 whose
    README says the code is external, or that holds a known package (CMSIS, FatFs, pico-sdk, vendor device packs ...).
    A PlatformIO-style lib/ of the project's own libraries has neither and stays first party.
    """
    from .config import DEFAULT_THIRD_PARTY
    from .core.utils import glob_any

    found: dict[str, str] = {}
    gm = root / ".gitmodules"
    if gm.is_file():
        for m in re.finditer(r"^\s*path\s*=\s*(.+?)\s*$", gm.read_text(encoding="utf-8", errors="replace"), re.M):
            found[m.group(1).strip("/")] = "git submodule"
    candidates = [d for d in root.iterdir() if d.is_dir()] if root.is_dir() else []
    candidates += [c for d in candidates if d.name not in _SKIP_DIRS and not d.name.startswith(".")
                   for c in d.iterdir() if c.is_dir()]
    for d in sorted(candidates):
        if d.name.lower() not in _VENDOR_CONTAINERS:
            continue
        rel = d.relative_to(root).as_posix()
        readme = next((p for p in d.iterdir() if p.is_file() and p.name.lower().startswith("readme")), None)
        packages = sorted(c.name for c in d.iterdir() if c.is_dir() and _KNOWN_PACKAGE.match(c.name))
        text = readme.read_text(encoding="utf-8", errors="replace")[:4000] if readme else ""
        if text and _README_VENDOR.search(text) and not _README_OWN.search(text):
            found.setdefault(rel, f"{readme.name} dış kaynaklı kod olduğunu belirtiyor")
        elif packages:
            shown = ", ".join(packages[:4]) + (" ..." if len(packages) > 4 else "")
            found.setdefault(rel, f"bilinen paketler: {shown}")
    return [(p, why) for p, why in sorted(found.items()) if not glob_any(f"{p}/x.c", DEFAULT_THIRD_PARTY)]


def _arch_dirs(root: Path, skip: tuple[str, ...]) -> list[tuple[str, list[str]]]:
    """Directories (depth <= 2) with three or more per-architecture subdirectories (multi-target firmware)."""
    out = []
    level1 = [d for d in root.iterdir() if d.is_dir() and not d.name.startswith(".") and d.name not in _SKIP_DIRS]
    for d in [root] + level1:
        rel = "" if d == root else d.relative_to(root).as_posix()
        if rel in skip:
            continue
        archs = sorted(c.name for c in d.iterdir() if c.is_dir() and c.name.lower() in _ARCH_DIRS)
        if len(archs) >= 3:
            out.append((rel, archs))
    return out


_HOST_INCLUDE = re.compile(r"^\s*#\s*include\s*<(pthread\.h|poll\.h|termios\.h|Python\.h|dlfcn\.h|windows\.h|"
                           r"sys/(?:socket|ioctl|epoll|prctl|mman|wait|inotify|timerfd|eventfd)\.h|"
                           r"linux/[\w/]+\.h|netinet/\w+\.h|arpa/inet\.h)>", re.M)


def _host_dirs(root: Path, skip: tuple[str, ...]) -> list[str]:
    """Directories whose C files mostly include POSIX/Linux/Windows-only headers: code that runs on the host."""
    per_dir: dict[str, list[bool]] = {}
    for c in _walk(root, "*.c", 4000, skip):
        rel = c.parent.relative_to(root).as_posix()
        if rel == ".":
            continue
        try:
            head = c.read_text(encoding="utf-8", errors="replace")[:6000]
        except OSError:
            continue
        per_dir.setdefault(rel, []).append(bool(_HOST_INCLUDE.search(head)))
    # half of the files, or three of them (a host library mixes portable computation files with a few OS ones)
    hosts = sorted(d for d, flags in per_dir.items() if any(flags) and (sum(flags) * 2 >= len(flags) or sum(flags) >= 3))
    return [d for d in hosts if not any(d.startswith(o + "/") for o in hosts)]


def _family(mcu: str) -> str:
    """STM32F407VG -> STM32F4, STM32H7A3 -> STM32H7, STM32WB55 -> STM32WB, STM32MP157 -> STM32MP1."""
    m = re.match(r"(STM32(?:WBA|WB|WL|MP\d|[A-Z]\d))", mcu, re.I)
    return m.group(1).upper() if m else mcu.upper()


def _pick_linker_script(lds: list[Path], mcu: str | None, root: Path) -> str | None:
    """The flash linker script of the target; None when the scripts belong to several targets and none is named."""
    if not lds:
        return None
    if mcu:
        named = [p for p in lds if p.stem.upper().startswith(mcu.upper()[:9])]
        lds = named or lds
    flash = [p for p in lds if "FLASH" in p.stem.upper()] or lds
    if len({p.parent for p in flash}) > 1 and not mcu:
        return None
    return str(sorted(flash, key=lambda p: (len(p.parts), str(p)))[0].relative_to(root))


def _device_macro(part: str, size: str) -> str:
    """stm32f103 + b -> STM32F103xB (CMSIS device macro spelling)."""
    return f"{part.upper()}x{size.upper() if size.lower() != 'x' else 'x'}"


# families whose CMSIS device macro is always <part>xx; the others encode a flash density (STM32F103xB, STM32F030x6)
_XX_FAMILIES = re.compile(r"STM32(F2|F4|F7|H7|H5|G0|G4|L0|L4|L5|U5|WB|WL|C0)", re.I)


def _device_define(mcu: str, headers: set[str]) -> str | None:
    """CMSIS device macro for an MCU name; None when it cannot be derived reliably (the user sets it)."""
    if _DEVICE_MACRO.match(mcu):
        return mcu
    m = re.match(r"(STM32(?:[A-Z]\d|WBA|WB|WL)[0-9A-Z]{1,2})[A-Z][0-9A-Z]$", mcu.upper())
    if not m or len(mcu) < 11:
        return None
    base = m.group(1)
    same = sorted(h for h in headers if h.upper().startswith(base.upper() + "X"))
    if f"{base}xx" in same or (not same and _XX_FAMILIES.match(base)):
        return f"{base}xx"
    return same[0] if len(same) == 1 else None


def detect(root: Path) -> dict:
    info: dict = {"name": root.resolve().name}
    vendored = vendored_dirs(root)
    skip = tuple(p for p, _ in vendored)
    info["vendored"] = vendored
    lds = list(_walk(root, "*.ld", 50, skip))
    # MCU evidence from the project's own files: CubeMX .ioc, linker script names, -D defines in build files
    mcus: list[str] = []
    for ioc in _walk(root, "*.ioc", 5, skip):
        m = re.search(r"^Mcu\.UserName=(STM32\w+?)(Tx|x)?\s*$", ioc.read_text(encoding="utf-8", errors="replace"), re.M)
        if m:
            mcus.append(m.group(1).upper())
    for ld in lds:
        m = re.match(r"(STM32\w+?)(Tx|x)?_FLASH", ld.stem, re.I)
        if m:
            mcus.append(m.group(1).upper())
    macros: list[str] = []
    if not mcus:
        for pat in ("Makefile", "makefile", "*.mk", "CMakeLists.txt", "*.cmake"):
            for bf in _walk(root, pat, 50, skip):
                text = bf.read_text(encoding="utf-8", errors="replace")
                macros += [m.group(1) for m in re.finditer(r"-D\s*(STM32(?:[A-Z]\d|WBA|WB|WL)[0-9A-Z]{1,2}x[0-9A-Zx])\b", text)]
        mcus = list(macros)
    # device headers (also in vendored dirs) only name the target when they belong to one family; a device pack
    # ships every part of its family, so several part headers of one family give the family, not the part
    headers = {_device_macro(m.group(1), m.group(2)) for h in _walk(root, "stm32*.h", 600)
               if (m := _DEVICE_HEADER.match(h.name))}
    families = sorted({_family(p) for p in headers})
    mcu = None
    if len({_family(m) for m in mcus}) == 1:
        mcu = mcus[0]
    elif not mcus and len(families) == 1:
        mcu = next(iter(headers)) if len(headers) == 1 else families[0]
    info["mcu"] = mcu
    targets = sorted({_family(m) for m in mcus}) if len({_family(m) for m in mcus}) > 1 else families
    info["targets"] = targets if mcu is None and len(targets) > 1 else []
    cpu = None
    if mcu:
        for pat, c in _CPU_BY_FAMILY:
            if re.match(pat, mcu, re.I):
                cpu = c
                break
    info["cpu"] = cpu
    info["linker_script"] = _pick_linker_script(lds, mcu, root)
    frc = next(iter(_walk(root, "FreeRTOSConfig.h", 5)), None)
    info["freertos_config"] = str(frc.relative_to(root)) if frc else None
    info["arch_dirs"] = _arch_dirs(root, skip)
    info["host_dirs"] = _host_dirs(root, skip)
    if (root / "CMakeLists.txt").is_file():
        info["build"] = "cmake -S . -B build -G Ninja -DCMAKE_EXPORT_COMPILE_COMMANDS=ON && cmake --build build"
        info["compile_commands"] = "build/compile_commands.json"
    elif (root / "Makefile").is_file() or (root / "makefile").is_file():
        info["build"] = "make -j"
        info["compile_commands"] = None
    else:
        info["build"] = None
        info["compile_commands"] = None
    info["cubeide"] = (root / ".cproject").is_file()
    defines = []
    if mcu and mcu.upper().startswith("STM32"):
        device = _device_define(mcu, headers)
        if device:
            defines.append(device)
        else:
            info["device_hint"] = mcu
        has_hal = any(True for _ in _walk(root, "*_hal.h", 1)) or any(True for _ in _walk(root, "*_HAL_Driver", 1))
        if has_hal:
            defines.append("USE_HAL_DRIVER")
    info["defines"] = defines
    return info


def generate_config(root: Path) -> str:
    d = detect(root)
    q = lambda v: "null" if v is None else f'"{v}"'  # noqa: E731
    build_cmd = q(d["build"])
    defines = "\n".join(f"    - {x}" for x in d["defines"]) or "    []"
    elf_hint = '"Debug/*.elf"' if d["cubeide"] else "null"
    mcu_note = ""
    if d["targets"]:
        shown = ", ".join(d["targets"][:8]) + (" ..." if len(d["targets"]) > 8 else "")
        mcu_note = f"  # birden fazla hedef ailesi bulundu ({shown}); analiz edilen hedefi yazın"
    if d["vendored"]:
        third_party = "\n" + "\n".join(f'    - "{p}/**"{" " * max(1, 28 - len(p))}# {why}' for p, why in d["vendored"])
    else:
        third_party = " []"
    multi = ""
    excl: list[str] = []
    for base, archs in d["arch_dirs"]:
        where = f"{base}/" if base else "kök dizin/"
        keep = next((a for a in archs if a.lower() == "stm32"), archs[0])
        excl += [f"{base + '/' if base else ''}{a}/**" for a in archs if a != keep]
        multi += (f"  # Birden fazla hedef mimari dizini var ({where}: {', '.join(archs)}). Her yapılandırmada yalnız biri\n"
                  f"  # derlenir; derlenmeyenler analize girerse yinelenen tanımlar ve yanlış bulgular oluşur.\n")
    host = [h for h in d["host_dirs"] if not any(h + "/**" == e or h.startswith(e[:-2]) for e in excl)]
    if host:
        excl += [f"{h}/**" for h in host]
        multi += (f"  # Ana makinede (host) çalışan kod: {', '.join(host)} (POSIX/Linux başlıkları kullanıyor). Hedef\n"
                  f"  # derleyiciyle derlenemez; ayrı bir esqa.yml ile (toolchain: host) analiz edin veya hariç tutun.\n")
    if excl:
        keep_note = f" (yalnız {keep} hedefi analiz edilir)" if d["arch_dirs"] else ""
        multi += f"  # Önerilen{keep_note}:\n  # exclude: [{', '.join(repr(e).replace(chr(39), chr(34)) for e in excl)}]\n"
    return f"""# esqa – Embedded Software Quality & Security Analyzer yapılandırması
# Otomatik oluşturuldu (esqa init). Tüm alanlar isteğe bağlıdır; ayrıntı: docs/03-kullanim-kilavuzu.md

name: {d['name']}
description: null
version: null

target:
  mcu: {q(d['mcu'])}{mcu_note}
  cpu: {q(d['cpu'])}            # cortex-m0/m0plus/m3/m4/m7/m33 – derleyici hedef bayraklarını belirler
  toolchain: auto               # auto | arm-none-eabi | host
  word_size: 4

sources:
  include: ["**"]
  exclude: []                   # build/, Debug/, .git/ … her zaman hariçtir
{multi}  # Middlewares/, Drivers/CMSIS, HAL, FreeRTOS, vendor/, external/ varsayılan olarak üçüncü taraftır
  third_party:{third_party}
  include_dirs: []              # boşsa compile_commands.json veya başlık dizinlerinden otomatik
  defines:
{defines}
  analyze_third_party: false

build:
  command: {build_cmd}          # ELF/map ve .su/.ci (stack) dosyaları için; -fstack-usage -fcallgraph-info=su önerilir
  workdir: .
  timeout_s: 900
  compile_commands: {q(d['compile_commands'])}
  elf: {elf_hint}
  map: null
  stack_usage_dir: null

memory:
  freertos_config: {q(d['freertos_config'])}
  runtime_stats: null           # vTaskList / vTaskGetRunTimeStats çıktısı (CPU yükü ve HWM için)
  stack_type_size: 4

thresholds:
  ccn_warning: 10
  ccn_error: 20
  nloc_warning: 80
  function_stack_warning: 512
  function_stack_error: 2048
  task_stack_margin_pct: 20
  ram_warning_pct: 80
  flash_warning_pct: 85

analyzers:                      # her analizör true/false veya {{enabled, options, timeout_s}}
  cppcheck: true
  misra: true
  clang_tidy: true
  gcc: true
  gcc_analyzer: true
  semgrep: true
  gitleaks: true
  complexity: true
  duplication: true
  architecture: true
  insecure_api: true
  concurrency: true
  memory: true
  stack: true
  freertos: true
  sbom: true
  dependency_vulns: true
  # CodeQL vb. dış araçların SARIF sonuçları (dosya verilmezse çalışmaz; komut satırında --sarif):
  # sarif_import: {{options: {{files: [codeql-results/*.sarif]}}}}

standards: [MISRA-C:2012, CERT-C, CWE, ISO-IEC-12207, ISO-IEC-25010, EN-50716, EN-50126, IEC-61508, AQAP-2210, IEC-62443]

quality_gate:
  enabled: true
  only_new: true                # birleştirme isteklerinde yalnızca yeni bulgular değerlendirilir
  max_new: {{critical: 0, high: 0}}
  max_total: {{}}
  min_score: null
  max_ram_pct: 90
  max_flash_pct: 90
  block_on_secrets: true
  block_on_cycles: false

suppressions: []
# - rule: "misra-c2012-11.4"
#   path: "Core/Src/stm32*_it.c"
#   reason: "Çevre birimi register erişimi – onaylı sapma DEV-012"
#   author: "ad.soyad"
#   expires: "2027-06-30"

components: []                  # SBOM'a elle eklenecek bileşenler (ör. ikili kütüphaneler)
"""
