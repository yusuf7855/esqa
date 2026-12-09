# ESQA demo firmware - STM32F767ZI / FreeRTOS 10.4.1
#   make            build ELF, map, .su (stack usage) and .ci (call graph) files
#   make compiledb  write build/compile_commands.json
#   make clean

TARGET   := demo-firmware
BUILD    := build
PREFIX   ?= arm-none-eabi-
CC       := $(PREFIX)gcc
SIZE     := $(PREFIX)size
OBJCOPY  := $(PREFIX)objcopy

CPU      := -mcpu=cortex-m7 -mthumb -mfpu=fpv5-d16 -mfloat-abi=hard
FREERTOS := Middlewares/Third_Party/FreeRTOS/Source

C_SOURCES := \
  $(wildcard Core/Src/*.c) \
  $(wildcard App/Src/*.c) \
  $(FREERTOS)/tasks.c \
  $(FREERTOS)/queue.c \
  $(FREERTOS)/list.c \
  $(FREERTOS)/timers.c \
  $(FREERTOS)/event_groups.c \
  $(FREERTOS)/stream_buffer.c \
  $(FREERTOS)/portable/MemMang/heap_4.c \
  $(FREERTOS)/portable/GCC/ARM_CM7/r0p1/port.c

INCLUDES := -ICore/Inc -IApp/Inc -I$(FREERTOS)/include -I$(FREERTOS)/portable/GCC/ARM_CM7/r0p1
DEFINES  := -DSTM32F767xx

CFLAGS := $(CPU) $(DEFINES) $(INCLUDES) -std=gnu11 -O2 -g3 \
          -Wall -Wextra -ffunction-sections -fdata-sections \
          -fstack-usage -fcallgraph-info=su
LDFLAGS := $(CPU) -TSTM32F767ZITx_FLASH.ld --specs=nano.specs --specs=nosys.specs \
           -Wl,-Map=$(BUILD)/$(TARGET).map,--cref -Wl,--gc-sections -Wl,--print-memory-usage

OBJECTS := $(addprefix $(BUILD)/obj/,$(C_SOURCES:.c=.o))

all: $(BUILD)/$(TARGET).elf $(BUILD)/$(TARGET).bin

$(BUILD)/obj/%.o: %.c Makefile
	@mkdir -p $(dir $@)
	$(CC) -c $(CFLAGS) $< -o $@

$(BUILD)/$(TARGET).elf: $(OBJECTS) STM32F767ZITx_FLASH.ld
	$(CC) $(OBJECTS) $(LDFLAGS) -o $@
	$(SIZE) -A -x $@ > $(BUILD)/$(TARGET).size.txt
	$(SIZE) $@

$(BUILD)/$(TARGET).bin: $(BUILD)/$(TARGET).elf
	$(OBJCOPY) -O binary $< $@

compiledb:
	@mkdir -p $(BUILD)
	@echo "[" > $(BUILD)/compile_commands.json
	@first=1; for f in $(C_SOURCES); do \
	  if [ $$first -eq 0 ]; then echo "," >> $(BUILD)/compile_commands.json; fi; first=0; \
	  printf '  {"directory": "%s", "file": "%s", "command": "%s -c %s %s -o %s"}' \
	    "$(CURDIR)" "$$f" "$(CC)" "$(CFLAGS)" "$$f" "$(BUILD)/obj/$${f%.c}.o" >> $(BUILD)/compile_commands.json; \
	done; echo "" >> $(BUILD)/compile_commands.json; echo "]" >> $(BUILD)/compile_commands.json
	@echo "wrote $(BUILD)/compile_commands.json"

clean:
	$(RM) -r ./$(BUILD)

.PHONY: all clean compiledb
