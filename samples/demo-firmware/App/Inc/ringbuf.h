/**
 * Lock-free single-producer / single-consumer byte ring buffer.
 */
#ifndef RINGBUF_H
#define RINGBUF_H

#include <stdint.h>
#include <stdbool.h>

#define RINGBUF_SIZE 256U /* must be a power of two */

typedef struct
{
    volatile uint16_t head;
    volatile uint16_t tail;
    uint8_t data[RINGBUF_SIZE];
} ringbuf_t;

void ringbuf_init(ringbuf_t *rb);
bool ringbuf_put(ringbuf_t *rb, uint8_t byte);
bool ringbuf_get(ringbuf_t *rb, uint8_t *byte);
uint16_t ringbuf_count(const ringbuf_t *rb);

#endif /* RINGBUF_H */
