"""esqa init: target, vendored code and multi-target detection, and the generated esqa.yml."""

from __future__ import annotations

from pathlib import Path

import yaml

from conftest import write_tree
from esqa.config import ProjectConfig, load_config
from esqa.initconfig import detect, generate_config

_PACK = {f"Drivers/CMSIS/Device/ST/STM32F4xx/Include/{h}": "" for h in
         ("stm32f4xx.h", "stm32f401xc.h", "stm32f407xx.h", "stm32f429xx.h")}


def _valid_yaml(root: Path) -> ProjectConfig:
    return ProjectConfig.model_validate(yaml.safe_load(generate_config(root)))


def test_cubemx_project(tmp_path: Path) -> None:
    root = write_tree(tmp_path / "board", {
        **_PACK,
        "board.ioc": "Mcu.Family=STM32F4\nMcu.UserName=STM32F407VGTx\n",
        "STM32F407VGTX_FLASH.ld": "", "STM32F407VGTX_RAM.ld": "",
        "Drivers/STM32F4xx_HAL_Driver/Inc/stm32f4xx_hal.h": "",
        "Core/Src/main.c": "int main(void) { return 0; }\n",
        "Makefile": "all:\n",
    })
    d = detect(root)
    assert d["mcu"] == "STM32F407VG" and d["cpu"] == "cortex-m4"
    assert d["defines"] == ["STM32F407xx", "USE_HAL_DRIVER"]
    assert d["linker_script"] == "STM32F407VGTX_FLASH.ld"
    assert d["vendored"] == [] and d["targets"] == [] and d["arch_dirs"] == [] and d["host_dirs"] == []
    cfg = _valid_yaml(root)
    assert cfg.target.mcu == "STM32F407VG" and cfg.sources.defines == ["STM32F407xx", "USE_HAL_DRIVER"]


def test_density_suffixed_device_macros(tmp_path: Path) -> None:
    # F1 parts use a flash-density macro (STM32F103xB), never STM32F103xx
    mk = write_tree(tmp_path / "mk", {"Makefile": "C_DEFS = -DUSE_HAL_DRIVER -DSTM32F103xB\n", "src/main.c": ""})
    d = detect(mk)
    assert d["mcu"] == "STM32F103xB" and d["defines"] == ["STM32F103xB"] and d["cpu"] == "cortex-m3"
    pack = {f"Drivers/CMSIS/Device/ST/STM32F1xx/Include/{h}": "" for h in
            ("stm32f1xx.h", "stm32f103x6.h", "stm32f103xb.h", "stm32f103xe.h")}
    ioc = write_tree(tmp_path / "ioc", {**pack, "bp.ioc": "Mcu.UserName=STM32F103C8Tx\n", "src/main.c": ""})
    d = detect(ioc)
    assert d["mcu"] == "STM32F103C8"
    assert d["defines"] == [] and d["device_hint"] == "STM32F103C8"   # density not derivable from three headers
    one = write_tree(tmp_path / "one", {**{k: "" for k in pack if k.endswith(("stm32f1xx.h", "xb.h"))},
                                        "bp.ioc": "Mcu.UserName=STM32F103C8Tx\n"})
    assert detect(one)["defines"] == ["STM32F103xB"]


def test_multi_target_firmware_with_vendored_libraries(tmp_path: Path) -> None:
    root = write_tree(tmp_path / "fw", {
        "lib/README": "This directory contains external library code.\n",
        "lib/stm32f4/include/stm32f4xx.h": "", "lib/stm32f4/include/stm32f405xx.h": "",
        "lib/stm32h7/include/stm32h7xx.h": "", "lib/stm32h7/include/stm32h743xx.h": "",
        "src/stm32/main.c": '#include "internal.h"\n', "src/stm32/stm32f4.ld": "",
        "src/avr/main.c": "", "src/rp2040/main.c": "", "src/rp2040/rp2040_link.ld": "",
        "src/generic/alloc.c": "",
        "host/chelper/serialqueue.c": "#include <pthread.h>\n#include <poll.h>\n",
        "host/chelper/pyhelper.c": "#include <sys/prctl.h>\n",
        "host/chelper/kin_a.c": "#include <math.h>\n", "host/chelper/kin_b.c": "#include <math.h>\n",
        "host/chelper/kin_c.c": "#include <math.h>\n", "host/chelper/kin_d.c": "#include <math.h>\n",
        "host/chelper/io.c": "#include <termios.h>\n",
        "Makefile": "all:\n",
    })
    d = detect(root)
    assert d["vendored"] == [("lib", "README dış kaynaklı kod olduğunu belirtiyor")]
    assert d["mcu"] is None and d["targets"] == ["STM32F4", "STM32H7"]
    assert d["defines"] == [] and d["linker_script"] is None
    assert d["arch_dirs"] == [("src", ["avr", "rp2040", "stm32"])]
    assert d["host_dirs"] == ["host/chelper"]
    text = generate_config(root)
    assert '- "lib/**"' in text
    assert '# exclude: ["src/avr/**", "src/rp2040/**", "host/chelper/**"]' in text
    cfg = _valid_yaml(root)
    assert cfg.sources.third_party == ["lib/**"] and cfg.target.mcu is None


def test_project_libraries_are_first_party(tmp_path: Path) -> None:
    pio = write_tree(tmp_path / "pio", {
        "lib/README": "This directory is intended for project specific (private) libraries.\n"
                      "PlatformIO will compile them to static libraries and link into executable file.\n",
        "lib/motor/motor.c": "", "src/main.c": "",
    })
    assert detect(pio)["vendored"] == []
    pkgs = write_tree(tmp_path / "pkgs", {"libs/FreeRTOS-Kernel/tasks.c": "", "libs/mydrv/drv.c": "",
                                          ".gitmodules": '[submodule "ext"]\n\tpath = ext/sdk\n\turl = x\n'})
    vendored = dict(detect(pkgs)["vendored"])
    assert vendored["libs"].startswith("bilinen paketler: FreeRTOS-Kernel")
    assert vendored["ext/sdk"] == "git submodule"


def test_zero_config_run_marks_vendored_code_third_party(tmp_path: Path) -> None:
    root = write_tree(tmp_path / "fw", {"lib/README": "Third-party code copied from upstream projects.\n",
                                        "lib/fatfs/ff.c": "", "src/main.c": ""})
    assert load_config(root).sources.third_party == ["lib/**"]
    (root / "esqa.yml").write_text("sources:\n  third_party: []\n", encoding="utf-8")
    assert load_config(root).sources.third_party == []      # an explicit configuration wins
