"""Write an esqa.yml for Klipper's STM32F407 (USB serial) firmware without running its Kconfig or Makefile.

Usage:  python3 make_esqa_yml.py <klipper checkout>

Klipper generates out/autoconf.h from Kconfig and links out/board -> src/<arch>, out/board-generic/board ->
src/generic at build time. Both are reproduced with sources.generated_headers: an autoconf.h with the options of
this configuration (every other CONFIG_ symbol the sources use is defined as 0, as Klipper's generator does) and
one wrapper per board header. The option values are a typical STM32F407 + USB choice, not a verified .config.
"""
import re
import sys

import yaml
from pathlib import Path
root = Path(sys.argv[1])
conf = {
 "MACH_STM32": 1, "MACH_STM32F4": 1, "MACH_STM32F4x5": 1, "MACH_STM32F407": 1, "BOARD_DIRECTORY": '"stm32"',
 "MCU": '"stm32f407xx"', "CLOCK_FREQ": 168000000, "FLASH_SIZE": "0x80000", "FLASH_BOOT_ADDRESS": "0x8000000",
 "FLASH_APPLICATION_ADDRESS": "0x8008000", "RAM_START": "0x20000000", "RAM_SIZE": "0x20000", "STACK_SIZE": 512,
 "STM32_SELECT": 1, "STM32_FLASH_START_8000": 1, "STM32_CLOCK_REF_8M": 1, "CLOCK_REF_FREQ": 8000000,
 "STM32_DFU_ROM_ADDRESS": "0x1fff0000", "USBSERIAL": 1, "USB": 1, "STM32_USB_PA11_PA12": 1, "HAVE_STM32_USBOTG": 1,
 "HAVE_STM32_CANBUS": 1, "USB_VENDOR_ID": "0x1d50", "USB_DEVICE_ID": "0x614e", "USB_SERIAL_NUMBER_CHIPID": 1,
 "USB_SERIAL_NUMBER": '"12345"', "SERIAL_BAUD": 250000, "CANBUS_FREQUENCY": 1000000, "INITIAL_PINS": '""',
 "HAVE_GPIO": 1, "HAVE_GPIO_ADC": 1, "HAVE_GPIO_SPI": 1, "HAVE_GPIO_SDIO": 1, "HAVE_GPIO_I2C": 1,
 "HAVE_GPIO_HARD_PWM": 1, "HAVE_STRICT_TIMING": 1, "HAVE_CHIPID": 1, "HAVE_BOOTLOADER_REQUEST": 1,
 "HAVE_STEPPER_OPTIMIZED_BOTH_EDGE": 1, "INLINE_STEPPER_HACK": 1, "WANT_STEPPER_OPTIMIZED_BOTH_EDGE": 1,
 "WANT_GPIO_BITBANGING": 1, "WANT_DISPLAYS": 1, "WANT_SENSORS": 1, "WANT_SOFTWARE_I2C": 1, "WANT_SOFTWARE_SPI": 1,
 "WANT_ADC": 1, "WANT_SPI": 1, "WANT_I2C": 1, "WANT_HARD_PWM": 1, "WANT_BUTTONS": 1, "WANT_TMCUART": 1,
 "WANT_NEOPIXEL": 1, "WANT_PULSE_COUNTER": 1, "WANT_ST7920": 1, "WANT_HD44780": 1, "WANT_ADXL345": 1,
 "WANT_LIS2DW": 1, "WANT_MPU9250": 1, "WANT_ICM20948": 1, "WANT_THERMOCOUPLE": 1, "WANT_HX71X": 1,
 "WANT_ADS1220": 1, "WANT_LDC1612": 1, "WANT_SENSOR_ANGLE": 1, "NEED_SENSOR_BULK": 1, "WANT_TRIGGER_ANALOG": 1,
 "CANBUS_FILTER": 1,
}
autoconf = "/* STM32F407, USB serial: values a 'make menuconfig' with these choices produces (written for esqa) */\n"
autoconf += "".join(f"#define CONFIG_{k} {v}\n" for k, v in conf.items())
used = set()
for p in [f for d in ("src", "src/generic", "src/stm32") for f in (root / d).glob("*.[ch]")]:
    used |= set(re.findall(r"\bCONFIG_([A-Z0-9_]+)", p.read_text(errors="replace")))
autoconf += "".join(f"#define CONFIG_{k} 0\n" for k in sorted(used - set(conf)))   # Klipper defines disabled options as 0
gen = {"autoconf.h": autoconf}
for d in ("generic", "stm32"):          # out/board -> src/stm32 wins over out/board-generic/board -> src/generic
    for h in sorted((root / "src" / d).glob("*.h")):
        gen[f"board/{h.name}"] = f'#include "../../../../src/{d}/{h.name}"\n'
archs = ["ar100", "atsam", "atsamd", "avr", "hc32f460", "linux", "lpc176x", "pru", "rp2040", "simulator"]
cfg = {
 "name": "klipper-stm32f407",
 "target": {"mcu": "STM32F407VG", "cpu": "cortex-m4", "toolchain": "auto"},
 "sources": {"exclude": [f"src/{a}/**" for a in archs] + ["klippy/**", "scripts/**", "test/**", "docs/**"],
             "third_party": ["lib/**"],
             "include_dirs": ["src", "lib/stm32f4/include", "lib/cmsis-core", "lib/fast-hash", "lib/can2040"],
             "defines": ["STM32F407xx"],
             "generated_headers": gen},
 "build": {"command": None},
}
(root / "esqa.yml").write_text(yaml.safe_dump(cfg, sort_keys=False, allow_unicode=True))
print(len(gen), "generated headers")
