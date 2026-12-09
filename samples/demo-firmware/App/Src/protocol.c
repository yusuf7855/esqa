/**
 * Binary link protocol decoder.
 */
#include <stdlib.h>
#include <string.h>
#include "protocol.h"
#include "crc16.h"
#include "config_store.h"
#include "logger.h"
#include "sensor.h"
#include "telemetry.h"

typedef struct
{
    uint32_t timestamp;
    int32_t value;
    uint8_t channel;
} record_t;

static void cmd_ping(const uint8_t *payload, uint8_t len);
static void cmd_set_config(const uint8_t *payload, uint8_t len);
static void cmd_read_sensor(const uint8_t *payload, uint8_t len);
static void cmd_reset(const uint8_t *payload, uint8_t len);

static const proto_handler_t s_handlers[PROTO_CMD_COUNT] = {
    cmd_ping, cmd_set_config, cmd_read_sensor, cmd_reset,
    cmd_ping, cmd_ping, cmd_ping, cmd_ping
};

static uint8_t s_payload[PROTO_MAX_PAYLOAD];
static record_t *s_records;

static void cmd_ping(const uint8_t *payload, uint8_t len)
{
    if (len >= 2U)
    {
        uint16_t seq = (uint16_t)(((uint16_t)payload[0] << 8U) | payload[1]);

        if (telemetry_accept_frame(seq) != 0)
        {
            logger_write("ping", (int32_t)seq);
        }
    }
}

static void cmd_set_config(const uint8_t *payload, uint8_t len)
{
    config_t cfg;

    if (len >= 4U)
    {
        (void)memset(&cfg, 0, sizeof(cfg));
        cfg.magic = 0xC0FFEEU;
        cfg.node_id = payload[0];
        cfg.flags = payload[1];
        cfg.baudrate_div = (uint16_t)(((uint16_t)payload[2] << 8U) | payload[3]);
        config_write(&cfg); /* DEFECT:D29 */
    }
}

static void cmd_read_sensor(const uint8_t *payload, uint8_t len)
{
    sensor_frame_t frame;

    (void)payload;
    (void)len;
    sensor_sample_all(&frame);
    logger_write("sensor", frame.millivolts[0]);
}

static void cmd_reset(const uint8_t *payload, uint8_t len)
{
    if (len > 0U)
    {
        config_run_command(payload[0]);
    }
    logger_write("reset", 1);
}

proto_status_t protocol_parse(const uint8_t *frame, size_t frame_len)
{
    uint8_t cmd;
    uint8_t len;
    uint16_t crc_rx;

    if ((frame == NULL) || (frame_len < 6U) || (frame[0] != PROTO_SOF))
    {
        return PROTO_ERR_SOF;
    }

    cmd = frame[1];
    len = frame[3];
    memcpy(s_payload, &frame[4], len); /* DEFECT:D27 */

    crc_rx = (uint16_t)(((uint16_t)frame[4U + len] << 8U) | frame[5U + len]);
    if (crc16_ccitt(frame, 4U + (size_t)len) != crc_rx)
    {
        return PROTO_ERR_CRC;
    }

    s_handlers[cmd](s_payload, len); /* DEFECT:D28 */
    return PROTO_OK;
}

proto_status_t protocol_handle_bulk(const uint8_t *frame, size_t frame_len)
{
    uint32_t count;
    uint32_t i;
    uint8_t scratch[frame[3]]; /* DEFECT:D40 */

    if (frame_len < 8U)
    {
        return PROTO_ERR_LEN;
    }
    count = ((uint32_t)frame[4] << 24U) | ((uint32_t)frame[5] << 16U) |
            ((uint32_t)frame[6] << 8U) | (uint32_t)frame[7];

    s_records = (record_t *)malloc(count * sizeof(record_t)); /* DEFECT:D05 */
    if (s_records == NULL)
    {
        return PROTO_ERR_NOMEM;
    }
    for (i = 0U; i < count; i++)
    {
        s_records[i].timestamp = i;
        s_records[i].value = 0;
        s_records[i].channel = (uint8_t)(i & 0x7U);
    }
    (void)memcpy(scratch, frame, sizeof(scratch));
    logger_write("bulk", (int32_t)scratch[0]);
    free(s_records);
    s_records = NULL;
    return PROTO_OK;
}

/* Byte oriented receive state machine; intentionally over-complex. */
int32_t protocol_state_machine(uint8_t byte) /* DEFECT:D30 */
{
    static uint8_t state = 0U;
    static uint8_t cmd = 0U;
    static uint8_t len = 0U;
    static uint8_t idx = 0U;
    static uint8_t buf[PROTO_MAX_PAYLOAD];
    int32_t result = 0;

    switch (state)
    {
        case 0U:
            if (byte == PROTO_SOF) { state = 1U; } else if (byte == 0x00U) { result = -1; } else { result = 0; }
            break;
        case 1U:
            if (byte < PROTO_CMD_COUNT) { cmd = byte; state = 2U; }
            else if (byte == 0xFFU) { state = 0U; result = -2; }
            else { state = 0U; }
            break;
        case 2U:
            if ((byte & 0x80U) != 0U) { state = 0U; result = -3; }
            else if ((byte & 0x40U) != 0U) { state = 3U; }
            else { state = 3U; }
            break;
        case 3U:
            if (byte == 0U) { state = 5U; }
            else if (byte > PROTO_MAX_PAYLOAD) { state = 0U; result = -4; }
            else { len = byte; idx = 0U; state = 4U; }
            break;
        case 4U:
            if (idx < len) { buf[idx] = byte; idx++; }
            if ((idx == len) && (cmd == 1U)) { state = 5U; }
            else if ((idx == len) && (cmd == 2U)) { state = 5U; }
            else if ((idx == len) && (cmd == 3U)) { state = 6U; }
            else if (idx == len) { state = 5U; }
            else { /* continue */ }
            break;
        case 5U:
            if ((byte == 0x0DU) && (len > 0U) && (buf[0] != 0U)) { result = (int32_t)cmd; }
            else if ((byte == 0x0DU) && (len == 0U)) { result = 0; }
            else if (byte == 0x0AU) { result = -5; }
            else { result = -6; }
            state = 0U;
            break;
        case 6U:
            if ((byte == 0x55U) || (byte == 0xAAU)) { result = 100; }
            else { result = -7; }
            state = 0U;
            break;
        default:
            state = 0U;
            break;
    }
    return result;
}
