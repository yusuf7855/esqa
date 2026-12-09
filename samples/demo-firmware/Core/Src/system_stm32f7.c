/**
 * Clock / FPU initialisation.
 */
#include <stdint.h>
#include "stm32f7_regs.h"

#define SCB_CPACR (*(volatile uint32_t *)0xE000ED88UL)

uint32_t SystemCoreClock = 216000000UL;

void SystemInit(void)
{
    /* enable CP10/CP11 (FPU) full access */
    SCB_CPACR |= ((3UL << 20U) | (3UL << 22U));
    RCC->APB1ENR |= (1UL << 18U) | (1UL << 0U); /* USART3, TIM2 */
    RCC->APB2ENR |= (1UL << 8U);                /* ADC1 */
}
