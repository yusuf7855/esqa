/**
 * Data shared between interrupt handlers and tasks.
 */
#ifndef ISR_SHARED_H
#define ISR_SHARED_H

#include <stdint.h>

extern uint32_t g_rx_count;      /* incremented in USART3_IRQHandler */
extern uint8_t g_tx_done;        /* set in USART3_IRQHandler, polled by comm_send */
extern volatile uint32_t g_tick_10ms; /* correctly volatile, written only in ISR */

#endif /* ISR_SHARED_H */
