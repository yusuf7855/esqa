/**
 * Lock-free SPSC ring buffer.
 *
 * Reference "clean" module: it is written to comply with the project coding
 * rules and is used to measure false positives of the analyzers.
 */
#include <stddef.h>
#include "ringbuf.h"

#define NULL_PTR_GUARD NULL

#define RINGBUF_MASK (RINGBUF_SIZE - 1U) /* essentially unsigned char (255U): no cast to a wider type, MISRA 10.8 */

void ringbuf_init(ringbuf_t *rb)
{
    if (rb != NULL_PTR_GUARD)
    {
        rb->head = 0U;
        rb->tail = 0U;
    }
}

bool ringbuf_put(ringbuf_t *rb, uint8_t byte)
{
    bool ok = false;

    if (rb != NULL_PTR_GUARD)
    {
        const uint16_t head = rb->head;
        const uint16_t next = (uint16_t)((head + 1U) & RINGBUF_MASK);

        if (next != rb->tail)
        {
            rb->data[head] = byte;
            rb->head = next;
            ok = true;
        }
    }
    return ok;
}

bool ringbuf_get(ringbuf_t *rb, uint8_t *byte)
{
    bool ok = false;

    if ((rb != NULL_PTR_GUARD) && (byte != NULL_PTR_GUARD))
    {
        const uint16_t tail = rb->tail;

        if (tail != rb->head)
        {
            *byte = rb->data[tail];
            rb->tail = (uint16_t)((tail + 1U) & RINGBUF_MASK);
            ok = true;
        }
    }
    return ok;
}

uint16_t ringbuf_count(const ringbuf_t *rb)
{
    uint16_t count = 0U;

    if (rb != NULL_PTR_GUARD)
    {
        count = (uint16_t)((rb->head - rb->tail) & RINGBUF_MASK);
    }
    return count;
}
