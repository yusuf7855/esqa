/**
 * Persistent configuration storage (emulated EEPROM).
 */
#ifndef CONFIG_STORE_H
#define CONFIG_STORE_H

#include <stdint.h>

typedef struct
{
    uint32_t magic;
    uint16_t baudrate_div;
    uint8_t  node_id;
    uint8_t  flags;
    int32_t  offsets[4];
} config_t;

typedef struct
{
    uint8_t id;
    void (*fn)(void);
} cmd_entry_t;

int32_t config_load(config_t *cfg);
int32_t config_write(const config_t *cfg);
const config_t *config_defaults(void);
void config_run_command(uint8_t id);
uint32_t config_checksum(const uint8_t *data, uint32_t len);
int32_t config_deadline(void);
void config_debug_dump(void);
uint8_t config_last_byte(void);

#endif /* CONFIG_STORE_H */
