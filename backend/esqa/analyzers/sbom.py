"""Software Bill of Materials (CycloneDX 1.5) for vendored embedded components.

Embedded C projects rarely use a package manager: third-party code is copied
into the tree (FreeRTOS, CMSIS, the vendor HAL, lwIP, mbedTLS, FatFs ...).
This analyzer identifies such components from their well-known version
headers, determines version, license and location, adds the toolchain and any
component declared in ``esqa.yml`` (``components:``) and emits a CycloneDX
document. The component list is shared with ``dependency_vulns``.
"""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .. import __version__
from ..config import DEFAULT_EXCLUDES, DEFAULT_THIRD_PARTY
from ..core.utils import run_cmd
from ..models import Category, Confidence
from .base import Analyzer, AnalyzerOutput, register


@dataclass
class Component:
    key: str  # stable identifier used by the vulnerability DB
    name: str
    version: str | None
    supplier: str
    path: str  # project relative directory
    evidence: str  # file the version was read from
    license: str | None = None
    purl: str | None = None
    cpe: str | None = None
    type: str = "library"
    description: str = ""
    properties: dict[str, str] = field(default_factory=dict)
    source: str = "detected"  # detected | config | toolchain


def _read(path: Path, limit: int = 400_000) -> str:
    try:
        return path.read_text(errors="replace")[:limit]
    except OSError:
        return ""


def _define(text: str, name: str) -> str | None:
    m = re.search(rf"^\s*#\s*define\s+{name}\s+(.+?)\s*(?:/[/*].*)?$", text, re.M)
    if not m:
        return None
    return m.group(1).strip().strip("()")


def _int_define(text: str, name: str) -> int | None:
    v = _define(text, name)
    if v is None:
        return None
    v = re.sub(r"[uUlL]+$", "", v.strip("()").strip())
    try:
        return int(v, 0)
    except ValueError:
        return None


_LICENSE_PATTERNS = [
    ("BSD-3-Clause OR LicenseRef-ST-Proprietary", r"dual licensed.{0,200}Proprietary.{0,200}BSD 3-clause"),
    ("Apache-2.0", r"Apache License,?\s+Version 2\.0|SPDX-License-Identifier:\s*Apache-2\.0"),
    ("MIT", r"Permission is hereby granted, free of charge|SPDX-License-Identifier:\s*MIT\b"),
    ("BSD-3-Clause", r"SPDX-License-Identifier:\s*BSD-3-Clause|Neither the name of .{0,80} nor the names of its"),
    ("BSD-2-Clause", r"SPDX-License-Identifier:\s*BSD-2-Clause"),
    ("GPL-2.0-or-later", r"GNU General Public License.{0,200}version 2.{0,80}any later version"),
    ("GPL-3.0-or-later", r"GNU General Public License.{0,200}version 3"),
    ("LicenseRef-ST-SLA0044", r"SLA0044|www\.st\.com/SLA0044"),
    ("LicenseRef-ST-SLA0048", r"SLA0048"),
    ("LicenseRef-ST-MCD-ST-Liberty-SW-2", r"MCD-ST Liberty SW License Agreement"),
]


def _detect_license(*texts: str) -> str | None:
    for t in texts:
        if not t:
            continue
        for spdx, pat in _LICENSE_PATTERNS:
            if re.search(pat, t, re.S | re.I):
                return spdx
    return None


def _license_near(path: Path, root: Path) -> str | None:
    """License of a vendored component: a license file in its directory (or up to two parents, never the
    analysed project's own root, whose license is not the component's), else the license text in its sources."""
    start = path if path.is_dir() else path.parent
    cur = start
    for _ in range(3):
        if cur == root or root not in cur.parents:
            break
        for name in ("LICENSE", "LICENSE.md", "LICENSE.txt", "License.txt", "COPYING", "LICENCE", "LICENSE.rst"):
            f = cur / name
            if f.is_file():
                lic = _detect_license(_read(f, 20_000))
                if lic:
                    return lic
        cur = cur.parent
    if path.is_file():
        return _detect_license(_read(path, 8_000))
    for i, src in enumerate(sorted(x for x in start.rglob("*") if x.suffix in (".c", ".h"))):
        if i >= 8:
            break
        lic = _detect_license(_read(src, 8_000))
        if lic:
            return lic
    return None


class _Detector:
    """One detector per component family: file name pattern + parser."""

    def __init__(self, filename: str, fn, path_hint: str | None = None):
        self.filename = filename
        self.fn = fn
        self.path_hint = path_hint


def _freertos(p: Path, text: str, root: Path) -> Component | None:
    v = _define(text, "tskKERNEL_VERSION_NUMBER")
    if v is None:
        return None
    ver = v.strip('"').lstrip("Vv")
    src = p.parent.parent  # .../Source/include/task.h -> Source
    props: dict[str, str] = {}
    port = None
    portable = src / "portable"
    if portable.is_dir():
        ports = sorted({str(x.parent.relative_to(portable)) for x in portable.rglob("port.c")})
        if ports:
            port = ";".join(ports)
            props["freertos:port"] = port
        heaps = sorted(x.stem for x in portable.rglob("heap_*.c"))
        if heaps:
            props["freertos:heap"] = ",".join(heaps)
    return Component(
        key="freertos-kernel", name="FreeRTOS-Kernel", version=ver, supplier="Amazon Web Services / FreeRTOS",
        path=str(src.relative_to(root)), evidence=str(p.relative_to(root)),
        purl=f"pkg:github/FreeRTOS/FreeRTOS-Kernel@V{ver}", cpe=f"cpe:2.3:o:amazon:freertos:{ver}:*:*:*:*:*:*:*",
        license=_license_near(src, root) or "MIT", description="Real-time operating system kernel", properties=props,
        type="framework",
    )


def _cmsis(p: Path, text: str, root: Path) -> Component | None:
    major = _int_define(text, "__CM_CMSIS_VERSION_MAIN")
    minor = _int_define(text, "__CM_CMSIS_VERSION_SUB")
    if major is None:
        return None
    ver = f"{major}.{minor or 0}"
    return Component(
        key="cmsis-core", name="CMSIS-Core", version=ver, supplier="Arm Limited", path=str(p.parent.relative_to(root)),
        evidence=str(p.relative_to(root)), purl=f"pkg:github/ARM-software/CMSIS_5@{ver}",
        license=_license_near(p, root) or "Apache-2.0", description="Cortex Microcontroller Software Interface Standard",
    )


def _stm32_hal(p: Path, text: str, root: Path) -> Component | None:
    m = re.search(r"#define\s+__(STM32\w+?)_HAL_VERSION_MAIN\s+\((0x[0-9A-Fa-f]+)U?\)", text)
    if not m:
        return None
    fam = m.group(1)
    parts = []
    for part in ("MAIN", "SUB1", "SUB2", "RC"):
        val = _int_define(text, f"__{fam}_HAL_VERSION_{part}")
        parts.append(val if val is not None else 0)
    ver = f"{parts[0]}.{parts[1]}.{parts[2]}" + (f"-rc{parts[3]}" if parts[3] else "")
    drv = p.parent.parent
    return Component(
        key=f"{fam.lower()}-hal", name=f"{fam} HAL Driver", version=ver, supplier="STMicroelectronics",
        path=str(drv.relative_to(root)), evidence=str(p.relative_to(root)),
        purl=f"pkg:github/STMicroelectronics/{fam.lower()}xx_hal_driver@v{ver}",
        license=_license_near(drv, root) or "BSD-3-Clause", description="Vendor hardware abstraction layer",
    )


def _lwip(p: Path, text: str, root: Path) -> Component | None:
    maj = _int_define(text, "LWIP_VERSION_MAJOR")
    mnr = _int_define(text, "LWIP_VERSION_MINOR")
    rev = _int_define(text, "LWIP_VERSION_REVISION")
    if maj is None:
        return None
    ver = f"{maj}.{mnr or 0}.{rev or 0}"
    base = p
    for _ in range(4):
        base = base.parent
        if (base / "src").is_dir() or base.name.lower().startswith("lwip"):
            break
    return Component(
        key="lwip", name="lwIP", version=ver, supplier="lwIP project (Savannah)", path=str(base.relative_to(root)),
        evidence=str(p.relative_to(root)), purl=f"pkg:generic/lwip@{ver}",
        cpe=f"cpe:2.3:a:lwip_project:lwip:{ver}:*:*:*:*:*:*:*", license=_license_near(p, root) or "BSD-3-Clause",
        description="Lightweight TCP/IP stack",
    )


def _mbedtls(p: Path, text: str, root: Path) -> Component | None:
    v = _define(text, "MBEDTLS_VERSION_STRING")
    if v is None:
        return None
    ver = v.strip('"')
    base = p.parent.parent.parent
    return Component(
        key="mbedtls", name="Mbed TLS", version=ver, supplier="Trusted Firmware / Arm", path=str(base.relative_to(root)),
        evidence=str(p.relative_to(root)), purl=f"pkg:github/Mbed-TLS/mbedtls@v{ver}",
        cpe=f"cpe:2.3:a:arm:mbed_tls:{ver}:*:*:*:*:*:*:*", license=_license_near(base, root) or "Apache-2.0",
        description="TLS / cryptography library", type="library",
    )


# FF_DEFINED / _FATFS revision IDs as published in ChaN's ff.h (fallback when the banner line is missing)
_FATFS_REVISIONS = {
    88100: "R0.12", 80186: "R0.12a", 68020: "R0.12b", 68300: "R0.12c", 87030: "R0.13", 89352: "R0.13a",
    63463: "R0.13b", 86604: "R0.13c", 86606: "R0.14", 80196: "R0.14a", 86631: "R0.14b", 80286: "R0.15",
}


def _fatfs(p: Path, text: str, root: Path) -> Component | None:
    rid = _int_define(text, "FF_DEFINED") or _int_define(text, "_FATFS")
    if rid is None:
        return None
    banner = re.search(r"FatFs\b[^\n]{0,80}?\b(R0\.\d+[a-z]?)\b", text[:3000])
    ver = banner.group(1) if banner else _FATFS_REVISIONS.get(rid, f"revision-{rid}")
    return Component(
        key="fatfs", name="FatFs", version=ver, supplier="ChaN", path=str(p.parent.relative_to(root)),
        evidence=str(p.relative_to(root)), purl=f"pkg:generic/fatfs@{ver}", license="LicenseRef-FatFs",
        description="Generic FAT file system module", properties={"fatfs:revision_id": str(rid)},
    )


def _stm32_spl(p: Path, text: str, root: Path) -> Component | None:
    """Legacy STM32 Standard Peripheral Library (version in the CMSIS device header, e.g. stm32f4xx.h)."""
    m = re.search(r"#define\s+__(STM32\w+?)_STDPERIPH_VERSION_MAIN\s+\((0x[0-9A-Fa-f]+)U?\)", text)
    if not m:
        return None
    fam = m.group(1)
    parts = [_int_define(text, f"__{fam}_STDPERIPH_VERSION_{x}") or 0 for x in ("MAIN", "SUB1", "SUB2", "RC")]
    ver = f"{parts[0]}.{parts[1]}.{parts[2]}" + (f"-rc{parts[3]}" if parts[3] else "")
    drv = next((d for d in sorted(root.rglob(f"{fam[:7]}*StdPeriph_Driver")) if d.is_dir()), None)
    path = drv if drv is not None else p.parent
    return Component(
        key=f"{fam.lower()}-stdperiph", name=f"{fam} Standard Peripheral Library", version=ver,
        supplier="STMicroelectronics", path=str(path.relative_to(root)), evidence=str(p.relative_to(root)),
        purl=f"pkg:generic/stmicroelectronics/{fam.lower()}-stdperiph@{ver}",
        license=_license_near(path, root), description="Legacy vendor peripheral library",
    )


def _doc_version(text: str) -> str | None:
    m = re.search(r"@version\s+V?(\d+\.\d+(?:\.\d+)?)", text[:4000])
    return m.group(1) if m else None


def _st_usb_device(p: Path, text: str, root: Path) -> Component | None:
    ver = _doc_version(text)
    if ver is None or "STMicroelectronics" not in text[:4000]:
        return None
    lib = p.parent.parent.parent if p.parent.name == "src" else p.parent
    return Component(
        key="st-usb-device-library", name="STM32 USB Device Library", version=ver, supplier="STMicroelectronics",
        path=str(lib.relative_to(root)), evidence=str(p.relative_to(root)),
        purl=f"pkg:generic/stmicroelectronics/stm32-usb-device-library@{ver}",
        license=_license_near(lib, root), description="USB device stack",
    )


def _st_usb_otg(p: Path, text: str, root: Path) -> Component | None:
    ver = _doc_version(text)
    if ver is None or "STMicroelectronics" not in text[:4000] or "otg" not in str(p).lower():
        return None
    lib = p.parent.parent if p.parent.name == "src" else p.parent
    return Component(
        key="st-usb-otg-driver", name="STM32 USB OTG Driver", version=ver, supplier="STMicroelectronics",
        path=str(lib.relative_to(root)), evidence=str(p.relative_to(root)),
        purl=f"pkg:generic/stmicroelectronics/stm32-usb-otg-driver@{ver}",
        license=_license_near(lib, root), description="USB OTG low-level driver",
    )


def _vl53l1(p: Path, text: str, root: Path) -> Component | None:
    maj = _int_define(text, "VL53L1_IMPLEMENTATION_VER_MAJOR")
    if maj is None:
        return None
    ver = f"{maj}.{_int_define(text, 'VL53L1_IMPLEMENTATION_VER_MINOR') or 0}.{_int_define(text, 'VL53L1_IMPLEMENTATION_VER_SUB') or 0}"
    rev = _int_define(text, "VL53L1_IMPLEMENTATION_VER_REVISION")
    lib = p.parent.parent.parent if p.parent.name == "inc" and p.parent.parent.name == "core" else p.parent
    return Component(
        key="st-vl53l1-api", name="ST VL53L1 Time-of-Flight API", version=ver, supplier="STMicroelectronics",
        path=str(lib.relative_to(root)), evidence=str(p.relative_to(root)),
        purl=f"pkg:generic/stmicroelectronics/vl53l1-api@{ver}", license=_license_near(lib, root),
        description="Sensor driver API", properties={"vl53l1:revision": str(rev)} if rev is not None else {},
    )


def _module_json(p: Path, text: str, root: Path) -> Component | None:
    """Vendored library with a module.json / library.json manifest (yotta, PlatformIO) giving name/version."""
    try:
        meta = json.loads(text)
    except ValueError:
        return None
    if not isinstance(meta, dict) or not meta.get("version"):
        return None
    lib = p.parent
    if lib == root:
        return None  # the analysed project's own manifest, not a dependency
    name = str(meta.get("name") or lib.name)
    return Component(
        key=re.sub(r"[^a-z0-9.+-]+", "-", name.lower()), name=name, version=str(meta["version"]),
        supplier=str((meta.get("author") or {}).get("name") if isinstance(meta.get("author"), dict) else meta.get("author") or "unknown"),
        path=str(lib.relative_to(root)), evidence=str(p.relative_to(root)), purl=f"pkg:generic/{name.lower()}@{meta['version']}",
        license=meta.get("license") if isinstance(meta.get("license"), str) else _license_near(lib, root),
        description=str(meta.get("description", ""))[:200],
    )


def _cjson(p: Path, text: str, root: Path) -> Component | None:
    maj = _int_define(text, "CJSON_VERSION_MAJOR")
    if maj is None:
        return None
    ver = f"{maj}.{_int_define(text, 'CJSON_VERSION_MINOR') or 0}.{_int_define(text, 'CJSON_VERSION_PATCH') or 0}"
    return Component(
        key="cjson", name="cJSON", version=ver, supplier="Dave Gamble and cJSON contributors",
        path=str(p.parent.relative_to(root)), evidence=str(p.relative_to(root)),
        purl=f"pkg:github/DaveGamble/cJSON@v{ver}", cpe=f"cpe:2.3:a:cjson_project:cjson:{ver}:*:*:*:*:*:*:*",
        license=_license_near(p, root) or "MIT", description="JSON parser",
    )


def _tinyusb(p: Path, text: str, root: Path) -> Component | None:
    maj = _int_define(text, "TUSB_VERSION_MAJOR")
    if maj is None:
        return None
    ver = f"{maj}.{_int_define(text, 'TUSB_VERSION_MINOR') or 0}.{_int_define(text, 'TUSB_VERSION_REVISION') or 0}"
    return Component(
        key="tinyusb", name="TinyUSB", version=ver, supplier="hathach / TinyUSB contributors",
        path=str(p.parent.parent.relative_to(root)), evidence=str(p.relative_to(root)),
        purl=f"pkg:github/hathach/tinyusb@{ver}", license=_license_near(p, root) or "MIT", description="USB stack",
    )


DETECTORS = [
    _Detector("task.h", _freertos),
    _Detector("cmsis_version.h", _cmsis),
    _Detector("core_cm*.h", _cmsis),
    _Detector("stm32*xx_hal.c", _stm32_hal),
    _Detector("init.h", _lwip, "lwip"),
    _Detector("version.h", _mbedtls, "mbedtls"),
    _Detector("build_info.h", _mbedtls, "mbedtls"),
    _Detector("ff.h", _fatfs),
    _Detector("cJSON.h", _cjson),
    _Detector("tusb_option.h", _tinyusb),
    _Detector("stm32*.h", _stm32_spl),
    _Detector("usbd_core.c", _st_usb_device),
    _Detector("usb_core.c", _st_usb_otg),
    _Detector("vl53l1_def.h", _vl53l1),
    _Detector("module.json", _module_json),
    _Detector("library.json", _module_json),
]


def _apply_port_selection(comp: Component, selections) -> None:
    """Record the port and heap the build uses (see Project.rtos_ports) instead of every port in the tree;
    the tree's list stays available as ``freertos:ports_in_tree``."""
    sel = next((x for x in selections if x.kernel == comp.path), None)
    if sel is None:
        return
    if sel.ports:
        if "freertos:port" in comp.properties:
            comp.properties["freertos:ports_in_tree"] = comp.properties["freertos:port"]
        comp.properties["freertos:port"] = ";".join(sel.ports)
    if sel.heap:
        comp.properties["freertos:heap"] = sel.heap


def detect_components(root: Path, excludes: list[str] | None = None, max_files: int = 200_000,
                      shipped: list[str] | None = None) -> list[Component]:
    """Vendored components under ``root``. A path matching ``excludes`` is skipped unless it also matches
    ``shipped`` (third-party patterns): vendor code left out of the analysis is still part of the firmware."""
    from ..core.utils import glob_any

    found: dict[tuple[str, str], Component] = {}
    seen = 0
    for det in DETECTORS:
        for p in root.rglob(det.filename):
            seen += 1
            if seen > max_files:
                break
            rel = str(p.relative_to(root))
            if excludes and glob_any(rel, excludes) and not (shipped and glob_any(rel, shipped)):
                continue
            if det.path_hint and det.path_hint not in rel.lower():
                continue
            text = _read(p)
            try:
                comp = det.fn(p, text, root)
            except Exception:  # noqa: BLE001 - malformed headers must not stop the run
                comp = None
            if comp is None:
                continue
            k = (comp.key, comp.path)
            if k not in found:
                found[k] = comp
    return sorted(found.values(), key=lambda c: (c.key, c.path))


def toolchain_component(project) -> Component | None:
    tc = project.toolchain
    if not tc or not tc.cc:
        return None
    res = run_cmd([tc.cc, "--version"], timeout=15)
    if res.returncode != 0:
        return None
    first = res.stdout.splitlines()[0] if res.stdout else tc.cc
    m = re.search(r"(\d+\.\d+(?:\.\d+)?)", first)
    ver = m.group(1) if m else None
    name = Path(tc.cc).name
    comps = Component(
        key="toolchain-" + name, name=name, version=ver, supplier="GNU / Arm" if "arm" in name else "GNU",
        path="", evidence=first.strip(), type="application", source="toolchain",
        description="Compiler toolchain (runtime library linked into the firmware: libgcc, newlib)",
        license="GPL-3.0-or-later WITH GCC-exception-3.1",
    )
    return comps


def to_cyclonedx(project_name: str, comps: list[Component], project_version: str | None = None) -> dict:
    def comp_json(c: Component) -> dict:
        d: dict = {
            "type": c.type, "bom-ref": f"{c.key}@{c.version or 'unknown'}:{c.path}", "name": c.name,
            "supplier": {"name": c.supplier},
        }
        if c.version:
            d["version"] = c.version
        if c.description:
            d["description"] = c.description
        if c.license:
            if re.search(r"\s(WITH|AND|OR)\s", c.license):
                d["licenses"] = [{"expression": c.license}]
            elif c.license.startswith("LicenseRef"):
                d["licenses"] = [{"license": {"name": c.license}}]
            else:
                d["licenses"] = [{"license": {"id": c.license}}]
        if c.purl:
            d["purl"] = c.purl
        if c.cpe:
            d["cpe"] = c.cpe
        props = [{"name": "esqa:path", "value": c.path}, {"name": "esqa:evidence", "value": c.evidence},
                 {"name": "esqa:source", "value": c.source}]
        props += [{"name": k, "value": v} for k, v in c.properties.items()]
        d["properties"] = props
        return d

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [{"type": "application", "name": "esqa", "version": __version__}]},
            "component": {"type": "firmware", "name": project_name, "bom-ref": "root",
                          **({"version": project_version} if project_version else {})},
        },
        "components": [comp_json(c) for c in comps],
        "dependencies": [{"ref": "root", "dependsOn": [f"{c.key}@{c.version or 'unknown'}:{c.path}" for c in comps]}],
    }


@register
class SbomAnalyzer(Analyzer):
    name = "sbom"
    title = "SBOM (CycloneDX)"
    description = "Identifies vendored third-party components (FreeRTOS, CMSIS, STM32 HAL/SPL/USB, lwIP, mbedTLS, FatFs, cJSON, TinyUSB, VL53L1, module.json/library.json manifests) and emits a CycloneDX 1.5 SBOM."
    category = Category.SECURITY
    metrics_key = "sbom"

    def run(self) -> AnalyzerOutput:
        out = AnalyzerOutput()
        root = self.project.root
        cfg = self.project.config.sources
        comps = detect_components(root, DEFAULT_EXCLUDES + cfg.exclude, shipped=DEFAULT_THIRD_PARTY + cfg.third_party)
        for extra in self.project.config.components:
            try:
                comps.append(Component(
                    key=str(extra.get("key") or extra.get("name", "component")).lower(), name=str(extra.get("name")),
                    version=str(extra["version"]) if extra.get("version") is not None else None,
                    supplier=str(extra.get("supplier", "unknown")), path=str(extra.get("path", "")),
                    evidence="esqa.yml", license=extra.get("license"), purl=extra.get("purl"), cpe=extra.get("cpe"),
                    description=str(extra.get("description", "")), source="config",
                ))
            except (KeyError, TypeError) as exc:
                out.notes.append(f"ignored malformed component entry {extra!r}: {exc}")
        for c in comps:
            if c.key == "freertos-kernel":
                _apply_port_selection(c, self.project.rtos_ports)
        tc = toolchain_component(self.project) if self.options.get("include_toolchain", True) else None
        if tc:
            comps.append(tc)
        self.ctx.put("components", comps)
        doc = to_cyclonedx(self.project.config.name or root.name, comps)
        path = self.ctx.work_dir / "sbom.cdx.json"
        path.write_text(json.dumps(doc, indent=2))
        for c in comps:
            if c.source != "toolchain" and not c.version:
                out.findings.append(self.finding(
                    rule_id="esqa:sbom.unknown-version", title=f"Bileşen sürümü belirlenemedi: {c.name}",
                    message=f"{c.name} ({c.path}) bileşeninin sürümü tespit edilemedi; zafiyet taraması yapılamaz.",
                    file=c.evidence if c.evidence != "esqa.yml" else "", line=1, severity="low",
                    kind="vulnerable-dependency", cwe=[1104], confidence=Confidence.MEDIUM,
                    recommendation="Sürümü esqa.yml 'components:' bölümünde açıkça belirtin.",
                ))
                out.findings[-1].third_party = False
        out.metrics = {
            "components": [asdict(c) for c in comps],
            "count": len(comps),
            "file": str(path),
            "format": "CycloneDX 1.5",
            "licenses": sorted({c.license for c in comps if c.license}),
        }
        return out
