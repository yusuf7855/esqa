/**
 * Binary link protocol.
 *
 * Frame layout: | SOF 0xA5 | CMD | SEQ | LEN | PAYLOAD[LEN] | CRC16 (2) |
 */
#ifndef PROTOCOL_H
#define PROTOCOL_H

#include <stdint.h>
#include <stddef.h>

#define PROTO_SOF          0xA5U
#define PROTO_MAX_PAYLOAD  32U
#define PROTO_CMD_COUNT    8U

typedef enum
{
    PROTO_OK = 0,
    PROTO_ERR_SOF,
    PROTO_ERR_LEN,
    PROTO_ERR_CRC,
    PROTO_ERR_CMD,
    PROTO_ERR_NOMEM
} proto_status_t;

typedef void (*proto_handler_t)(const uint8_t *payload, uint8_t len);

proto_status_t protocol_parse(const uint8_t *frame, size_t frame_len);
proto_status_t protocol_handle_bulk(const uint8_t *frame, size_t frame_len);
int32_t protocol_state_machine(uint8_t byte);

#endif /* PROTOCOL_H */
