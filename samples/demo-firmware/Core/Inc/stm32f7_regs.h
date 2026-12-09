/**
 * Minimal register map for the STM32F767ZI peripherals used by the demo
 * firmware. Only the registers that are actually touched are described.
 */
#ifndef STM32F7_REGS_H
#define STM32F7_REGS_H

#include <stdint.h>

typedef struct
{
    volatile uint32_t CR1;
    volatile uint32_t CR2;
    volatile uint32_t CR3;
    volatile uint32_t BRR;
    volatile uint32_t GTPR;
    volatile uint32_t RTOR;
    volatile uint32_t RQR;
    volatile uint32_t ISR;
    volatile uint32_t ICR;
    volatile uint32_t RDR;
    volatile uint32_t TDR;
} usart_regs_t;

typedef struct
{
    volatile uint32_t CR1;
    volatile uint32_t CR2;
    volatile uint32_t SMCR;
    volatile uint32_t DIER;
    volatile uint32_t SR;
    volatile uint32_t EGR;
    volatile uint32_t CCMR1;
    volatile uint32_t CCMR2;
    volatile uint32_t CCER;
    volatile uint32_t CNT;
    volatile uint32_t PSC;
    volatile uint32_t ARR;
} tim_regs_t;

typedef struct
{
    volatile uint32_t SR;
    volatile uint32_t CR1;
    volatile uint32_t CR2;
    volatile uint32_t SMPR1;
    volatile uint32_t SMPR2;
    volatile uint32_t JOFR[4];
    volatile uint32_t HTR;
    volatile uint32_t LTR;
    volatile uint32_t SQR1;
    volatile uint32_t SQR2;
    volatile uint32_t SQR3;
    volatile uint32_t JSQR;
    volatile uint32_t JDR[4];
    volatile uint32_t DR;
} adc_regs_t;

typedef struct
{
    volatile uint32_t CR;
    volatile uint32_t PLLCFGR;
    volatile uint32_t CFGR;
    volatile uint32_t CIR;
    volatile uint32_t AHB1RSTR;
    volatile uint32_t AHB2RSTR;
    volatile uint32_t AHB3RSTR;
    uint32_t RESERVED0;
    volatile uint32_t APB1RSTR;
    volatile uint32_t APB2RSTR;
    uint32_t RESERVED1[2];
    volatile uint32_t AHB1ENR;
    volatile uint32_t AHB2ENR;
    volatile uint32_t AHB3ENR;
    uint32_t RESERVED2;
    volatile uint32_t APB1ENR;
    volatile uint32_t APB2ENR;
} rcc_regs_t;

#define USART3 ((usart_regs_t *)0x40004800UL)
#define TIM2   ((tim_regs_t *)0x40000000UL)
#define ADC1   ((adc_regs_t *)0x40012000UL)
#define RCC    ((rcc_regs_t *)0x40023800UL)

#define USART_ISR_RXNE (1UL << 5U)
#define USART_ISR_TC   (1UL << 6U)
#define USART_ISR_TXE  (1UL << 7U)
#define USART_CR1_UE   (1UL << 0U)
#define USART_CR1_RE   (1UL << 2U)
#define USART_CR1_TE   (1UL << 3U)
#define USART_CR1_RXNEIE (1UL << 5U)
#define TIM_SR_UIF     (1UL << 0U)

#define NVIC_ISER_BASE ((volatile uint32_t *)0xE000E100UL)
#define NVIC_IPR_BASE  ((volatile uint8_t *)0xE000E400UL)

#define USART3_IRQn 39U
#define TIM2_IRQn   28U

static inline void nvic_enable_irq(uint32_t irqn, uint8_t prio)
{
    NVIC_IPR_BASE[irqn] = (uint8_t)(prio << 4U);
    NVIC_ISER_BASE[irqn >> 5U] = (1UL << (irqn & 0x1FU));
}

#endif /* STM32F7_REGS_H */
