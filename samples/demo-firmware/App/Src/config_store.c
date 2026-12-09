/**
 * Persistent configuration storage (emulated EEPROM in RAM).
 */
#include <stddef.h>
#include <string.h>
#include "config_store.h"
#include "logger.h"

#define CONFIG_MAGIC   0xC0FFEEU
#define MAX_TICKS      2147483647
#define CMD_TABLE_SIZE 3U

static config_t s_eeprom;

static void cmd_factory_reset(void)
{
    (void)memset(&s_eeprom, 0, sizeof(s_eeprom));
}

static void cmd_reboot(void)
{
    logger_write("reboot", 0);
}

static const cmd_entry_t s_commands[CMD_TABLE_SIZE] = {
    { 1U, cmd_factory_reset },
    { 2U, cmd_reboot },
    { 3U, NULL },
};

static uint32_t legacy_crc(const uint8_t *data, uint32_t len) /* DEFECT:D15 */
{
    uint32_t c = 0U;
    uint32_t i;

    for (i = 0U; i < len; i++)
    {
        c += data[i];
    }
    return c;
}

static const cmd_entry_t *find_command(uint8_t id)
{
    uint32_t i;

    for (i = 0U; i < CMD_TABLE_SIZE; i++)
    {
        if (s_commands[i].id == id)
        {
            return &s_commands[i];
        }
    }
    return NULL;
}

void config_run_command(uint8_t id)
{
    const cmd_entry_t *entry = find_command(id);

    entry->fn(); /* DEFECT:D08 */
}

int32_t config_load(config_t *cfg)
{
    uint32_t retries = 3U; /* DEFECT:D16 */

    if (s_eeprom.magic != CONFIG_MAGIC)
    {
        return -1;
    }
    (void)memcpy(cfg, &s_eeprom, sizeof(*cfg));
    return 0;
}

int32_t config_write(const config_t *cfg)
{
    if (cfg->magic != CONFIG_MAGIC)
    {
        return -1;
    }
    (void)memcpy(&s_eeprom, cfg, sizeof(s_eeprom));
    return 0;
}

const config_t *config_defaults(void)
{
    config_t defaults;

    (void)memset(&defaults, 0, sizeof(defaults));
    defaults.magic = CONFIG_MAGIC;
    defaults.baudrate_div = 0x1D4CU;
    return &defaults; /* DEFECT:D11 */
}

uint32_t config_checksum(const uint8_t *data, uint32_t len)
{
    if (len == 0U)
    {
        return 0U;
    }
    return data[0] + config_checksum(&data[1], len - 1U); /* DEFECT:D20 */
}

int32_t config_deadline(void)
{
    int32_t deadline = MAX_TICKS + 1000; /* DEFECT:D04 */
    return deadline;
}

void config_debug_dump(void) /* DEFECT:D17 */
{
    logger_write("node", (int32_t)s_eeprom.node_id);
    logger_write("flags", (int32_t)s_eeprom.flags);
}

uint8_t config_last_byte(void)
{
    uint8_t frame[8];

    (void)memset(frame, 0x55, sizeof(frame));
    frame[8] = 0xAAU; /* DEFECT:D03 */
    return frame[7];
}
