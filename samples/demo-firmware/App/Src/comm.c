/**
 * UART communication link (USART3).
 */
#include <stdio.h>
#include <string.h>
#include "FreeRTOS.h"
#include "task.h"
#include "stm32f7_regs.h"
#include "isr_shared.h"
#include "main.h"
#include "comm.h"
#include "protocol.h"
#include "logger.h"

ringbuf_t g_comm_rx;
static char s_device_name[16];

void comm_init(void)
{
    ringbuf_init(&g_comm_rx);
    USART3->BRR = 0x1D4CU; /* 115200 baud @ 216 MHz / 4 */
    USART3->CR1 = USART_CR1_UE | USART_CR1_RE | USART_CR1_TE | USART_CR1_RXNEIE;
    nvic_enable_irq(USART3_IRQn, 6U);
}

int32_t comm_send(const uint8_t *data, size_t len)
{
    size_t i;

    for (i = 0U; i < len; i++)
    {
        g_tx_done = 0U;
        USART3->TDR = data[i];
        while (g_tx_done == 0U) /* DEFECT:D41 */
        {
            /* busy wait for TC interrupt */
        }
    }
    return (int32_t)len;
}

void comm_set_device_name(const char *name)
{
    char buf[16];

    strcpy(buf, name); /* DEFECT:D01 */
    memcpy(s_device_name, buf, sizeof(s_device_name));
}

void comm_print(const char *msg)
{
    char line[64];

    (void)snprintf(line, sizeof(line), msg); /* DEFECT:D24 */
    (void)comm_send((const uint8_t *)line, strlen(line));
}

void comm_task(void *arg)
{
    uint8_t frame[COMM_MAX_FRAME];
    size_t len = 0U;
    uint32_t last_count = 0U;

    (void)arg;
    comm_init();
    comm_set_device_name("WAYSIDE-UNIT-ANKARA-01");

    for (;;)
    {
        uint8_t byte;

        g_rx_count = g_rx_count - last_count; /* DEFECT:D21 */
        last_count = g_rx_count;

        while (ringbuf_get(&g_comm_rx, &byte))
        {
            if (len < sizeof(frame))
            {
                frame[len] = byte;
                len++;
            }
            if (byte == 0x0DU)
            {
                if (protocol_parse(frame, len) != PROTO_OK)
                {
                    logger_write("proto", (int32_t)frame[1]);
                    comm_print((const char *)&frame[4]);
                }
                len = 0U;
            }
        }
        vTaskDelay(pdMS_TO_TICKS(5));
    }
}
