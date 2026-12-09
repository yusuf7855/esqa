/**
 * UART communication link (USART3, 115200 8N1).
 */
#ifndef COMM_H
#define COMM_H

#include <stdint.h>
#include <stddef.h>
#include "ringbuf.h"

#define COMM_MAX_FRAME 64U

extern ringbuf_t g_comm_rx;

void comm_init(void);
int32_t comm_send(const uint8_t *data, size_t len);
void comm_set_device_name(const char *name);
void comm_print(const char *msg);
void comm_task(void *arg);

#endif /* COMM_H */
