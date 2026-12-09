"""Component detection (SBOM) and known-vulnerability matching."""

from __future__ import annotations

from pathlib import Path

import pytest

from esqa.analyzers.dependency_vulns import load_db, parse_version, version_affected
from esqa.service import AnalysisRequest, analyze

from conftest import FAST_CONFIG, write_tree


@pytest.mark.parametrize("raw,key", [
    ("V10.4.1", (10, 4, 1)), ("10.4.0", (10, 4)), ("v2.28.3", (2, 28, 3)), ("R0.13c", (0, 13, "c")),
    ("1.7.15-rc1", (1, 7, 15)), ("", ()), (None, ()), ("abc", ()),
])
def test_parse_version(raw, key) -> None:
    assert parse_version(raw) == key


@pytest.mark.parametrize("version,affected", [
    ("10.4.2", True), ("10.4.3", False), ("10.5", False), ("9.0.0", True), ("garbage", False),
])
def test_version_range_fixed(version: str, affected: bool) -> None:
    assert version_affected(version, [{"introduced": "0", "fixed": "10.4.3"}]) is affected


def test_version_ranges_multiple_branches() -> None:
    ranges = [{"introduced": "0", "fixed": "2.28.2"}, {"introduced": "3.0.0", "fixed": "3.3.0"}]
    assert version_affected("2.28.1", ranges)
    assert not version_affected("2.28.2", ranges)
    assert version_affected("3.2.9", ranges)
    assert not version_affected("3.3.0", ranges)
    assert version_affected("1.0", [{"introduced": "0.9", "last_affected": "1.0"}])
    assert not version_affected("1.0.1", [{"introduced": "0.9", "last_affected": "1.0"}])
    assert not version_affected("0.8", [{"introduced": "0.9", "last_affected": "1.0"}])


def test_offline_database_is_well_formed() -> None:
    db = load_db()
    assert len(db) >= 10
    ids = [v["id"] for v in db]
    assert len(ids) == len(set(ids))
    for v in db:
        assert v["component"] and v["affected"] and v["summary"] and v["references"]
        for r in v["affected"]:
            assert parse_version(str(r.get("fixed", r.get("last_affected", "")))), v["id"]


def test_extra_database_is_merged(tmp_path: Path) -> None:
    (tmp_path / "own.json").write_text('{"vulnerabilities": [{"id": "INT-1", "component": "x", "affected": []}]}')
    db = load_db(["own.json"], tmp_path)
    assert db[-1]["id"] == "INT-1"


TASK_H = '#define tskKERNEL_VERSION_NUMBER "{v}"\n'


def _freertos_project(root: Path, version: str, port: str) -> Path:
    base = "Middlewares/Third_Party/FreeRTOS/Source"
    return write_tree(root, {
        "esqa.yml": FAST_CONFIG,
        "Core/Src/main.c": "int main(void) { return 0; }\n",
        f"{base}/include/task.h": TASK_H.format(v=version),
        f"{base}/tasks.c": "int x;\n",
        f"{base}/portable/GCC/{port}/port.c": "int port;\n",
        f"{base}/portable/MemMang/heap_4.c": "int heap;\n",
    })


def test_freertos_component_and_vulnerabilities(tmp_path: Path) -> None:
    root = _freertos_project(tmp_path / "fw", "V10.3.1", "ARM_CM7/r0p1")
    run, _gate = analyze(AnalysisRequest(root=root, baseline="none", only=["dependency_vulns"], run_build=False))
    assert run.status == "completed", run.error
    comps = run.metrics["sbom"]["components"]
    rtos = next(c for c in comps if c["key"] == "freertos-kernel")
    assert rtos["version"] == "10.3.1"
    assert rtos["properties"]["freertos:heap"] == "heap_4"
    vulns = {f.extra["vuln_id"]: f for f in run.findings if f.kind == "vulnerable-dependency"}
    assert {"CVE-2021-31571", "CVE-2021-31572", "CVE-2021-32020"} <= set(vulns)
    assert vulns["CVE-2021-31571"].severity.value == "critical" and vulns["CVE-2021-31571"].is_active
    # MPU-only advisories are reported for traceability but are not applicable to the non-MPU CM7 port
    assert vulns["CVE-2021-43997"].severity.value == "info"
    assert vulns["CVE-2021-43997"].extra["applicable"] is False
    assert vulns["CVE-2021-43997"].location.file.endswith("include/task.h")


def test_fixed_freertos_version_has_no_vulnerabilities(tmp_path: Path) -> None:
    root = _freertos_project(tmp_path / "fw", "V11.1.0", "ARM_CM4F")
    run, _ = analyze(AnalysisRequest(root=root, baseline="none", only=["dependency_vulns"], run_build=False))
    assert not [f for f in run.findings if f.kind == "vulnerable-dependency"]
    assert run.metrics["dependency_vulns"]["components_checked"] >= 1


def test_sbom_vendored_libraries_versions_and_licenses(tmp_path: Path) -> None:
    """Versions come from the components' own headers; the host project's license is never attributed to them."""
    from esqa.analyzers.sbom import detect_components

    root = write_tree(tmp_path / "fw", {
        "LICENSE": "GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n... GNU General Public License ... version 3 ...\n",
        "module.json": '{"name": "fw", "version": "2.0"}\n',                       # the product itself
        "src/lib/FatFS/ff.h": "/ FatFs - Generic FAT Filesystem module  R0.14a  /\n#define FF_DEFINED\t80196\t/* Revision ID */\n",
        "src/lib/CMSIS/Include/stm32f4xx.h": "#define __STM32F4XX_STDPERIPH_VERSION_MAIN   (0x01)\n"
                                             "#define __STM32F4XX_STDPERIPH_VERSION_SUB1   (0x08)\n"
                                             "#define __STM32F4XX_STDPERIPH_VERSION_SUB2   (0x00)\n",
        "src/lib/STM32F4xx_StdPeriph_Driver/src/stm32f4xx_gpio.c":
            "/* COPYRIGHT 2016 STMicroelectronics\n * Licensed under MCD-ST Liberty SW License Agreement V2 */\n",
        "src/lib/STM32_USB_Device_Library/Core/src/usbd_core.c":
            "/**\n  * @version V1.2.1\n  * (c) STMicroelectronics\n  * licensed by ST under Ultimate Liberty license SLA0044\n  */\n",
        "vendor/libdw1000/module.json": '{"name": "libdw1000", "version": "1.0"}\n',
        "vendor/libdw1000/LICENSE.md": "Apache License, Version 2.0\n",
    })
    comps = {c.key: c for c in detect_components(root, ["vendor/**"], shipped=["vendor/**", "src/lib/**"])}
    assert "fw" not in comps                                   # own manifest is not a dependency
    assert comps["fatfs"].version == "R0.14a"                  # banner wins; 80196 is R0.14a, not R0.15
    spl = comps["stm32f4xx-stdperiph"]
    assert (spl.version, spl.path) == ("1.8.0", "src/lib/STM32F4xx_StdPeriph_Driver")
    assert spl.license == "LicenseRef-ST-MCD-ST-Liberty-SW-2"
    usb = comps["st-usb-device-library"]
    assert (usb.version, usb.license) == ("1.2.1", "LicenseRef-ST-SLA0044")
    assert comps["libdw1000"].version == "1.0" and comps["libdw1000"].license == "Apache-2.0"  # excluded but shipped
    assert all(c.license != "GPL-3.0-or-later" for c in comps.values())


def test_port_specific_advisories_follow_the_port_that_is_built(tmp_path: Path) -> None:
    """A vendored kernel carries every port; MPU-only CVEs do not apply when the include path selects ARM_CM4F."""
    base = "vendor/FreeRTOS"
    root = write_tree(tmp_path / "fw", {
        "esqa.yml": FAST_CONFIG.rstrip("\n") + f"\nsources:\n  include_dirs: [{base}/include, {base}/portable/GCC/ARM_CM4F]\n",
        "src/main.c": "int main(void) { return 0; }\n",
        f"{base}/include/task.h": TASK_H.format(v="V10.4.1"),
        f"{base}/portable/GCC/ARM_CM4F/port.c": "int port;\n",
        f"{base}/portable/GCC/ARM_CM4F/portmacro.h": "#define portX 1\n",
        f"{base}/portable/GCC/ARM_CM4_MPU/port.c": "int port;\n",
        f"{base}/portable/GCC/ARM_CM4_MPU/portmacro.h": "#define portX 1\n",
    })
    run, _ = analyze(AnalysisRequest(root=root, baseline="none", only=["dependency_vulns"], run_build=False))
    assert run.status == "completed", run.error
    vulns = {f.extra["vuln_id"]: f for f in run.findings if f.kind == "vulnerable-dependency"}
    for cve in ("CVE-2021-43997", "CVE-2024-28115"):
        assert vulns[cve].extra["applicable"] is False and vulns[cve].severity.value == "info", cve
        assert "GCC/ARM_CM4F" in vulns[cve].message and "derlemede kullanılan port" in vulns[cve].message
    assert vulns["CVE-2021-31571"].extra["applicable"] is True          # generic kernel bug still applies
