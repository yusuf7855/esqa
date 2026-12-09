/**
 * Interrupt service routines.
 */
#include "stm32f7_regs.h"
#include "isr_shared.h"
#include "main.h"
#include "comm.h"

uint32_t g_rx_count;
uint8_t g_tx_done;
volatile uint32_t g_tick_10ms;

void USART3_IRQHandler(void)
{
    const uint32_t isr = USART3->ISR;

    if ((isr & USART_ISR_RXNE) != 0U)
    {
        (void)ringbuf_put(&g_comm_rx, (uint8_t)(USART3->RDR & 0xFFU));
        g_rx_count++; /* DEFECT:D21 */
    }
    if ((isr & USART_ISR_TC) != 0U)
    {
        g_tx_done = 1U; /* DEFECT:D41 */
        USART3->ICR = USART_ISR_TC;
    }
}

void TIM2_IRQHandler(void)
{
    if ((TIM2->SR & TIM_SR_UIF) != 0U)
    {
        TIM2->SR = ~TIM_SR_UIF;
        g_tick_10ms++;
        if (g_tick_10ms > 100000U)
        {
            g_error_count++; /* DEFECT:D47 */
        }
    }
}

void HardFault_Handler(void)
{
    for (;;)
    {
    }
}
