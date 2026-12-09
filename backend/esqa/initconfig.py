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


def _walk(root: Path, pattern: str, limit: int = 2000):
    n = 0
    for p in root.rglob(pattern):
        if any(part in _SKIP_DIRS for part in p.relative_to(root).parts[:-1]):
            continue
        yield p
        n += 1
        if n >= limit:
            return


def detect(root: Path) -> dict:
    info: dict = {"name": root.name}
    lds = list(_walk(root, "*.ld", 50))
    mcu = None
    for ld in lds:
        m = re.match(r"(STM32\w+?)(Tx|x)?_FLASH", ld.stem, re.I)
        if m:
            mcu = m.group(1).upper()
            break
    if mcu is None:
        for h in _walk(root, "stm32*xx.h", 20):
            mcu = h.stem.upper().replace("XX", "xx")
            break
    info["mcu"] = mcu
    cpu = None
    if mcu:
        for pat, c in _CPU_BY_FAMILY:
            if re.match(pat, mcu, re.I):
                cpu = c
                break
    info["cpu"] = cpu
    info["linker_script"] = str(lds[0].relative_to(root)) if lds else None
    frc = next(iter(_walk(root, "FreeRTOSConfig.h", 5)), None)
    info["freertos_config"] = str(frc.relative_to(root)) if frc else None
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
    if mcu and mcu.startswith("STM32"):
        fam = re.match(r"(STM32[A-Z]\d)(\d)", mcu)
        if fam:
            defines.append(f"{mcu[:9]}xx" if len(mcu) >= 9 else mcu)
        defines.append("USE_HAL_DRIVER")
    info["defines"] = defines
    return info


def generate_config(root: Path) -> str:
    d = detect(root)
    q = lambda v: "null" if v is None else f'"{v}"'  # noqa: E731
    build_cmd = q(d["build"])
    defines = "\n".join(f"    - {x}" for x in d["defines"]) or "    []"
    elf_hint = '"Debug/*.elf"' if d["cubeide"] else "null"
    return f"""# esqa – Embedded Software Quality & Security Analyzer yapılandırması
# Otomatik oluşturuldu (esqa init). Tüm alanlar isteğe bağlıdır; ayrıntı: docs/03-kullanim-kilavuzu.md

name: {d['name']}
description: null
version: null

target:
  mcu: {q(d['mcu'])}
  cpu: {q(d['cpu'])}            # cortex-m0/m0plus/m3/m4/m7/m33 – derleyici hedef bayraklarını belirler
  toolchain: auto               # auto | arm-none-eabi | host
  word_size: 4

sources:
  include: ["**"]
  exclude: []                   # build/, Debug/, .git/ … her zaman hariçtir
  third_party: []               # Middlewares/, Drivers/CMSIS, HAL, FreeRTOS kaynakları varsayılan olarak üçüncü taraftır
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
