/**
 * Motor driver (PWM on TIM2).
 */
#include "stm32f7_regs.h"
#include "motor.h"
#include "control.h"

static int32_t s_rpm;

void motor_set_speed(int32_t rpm)
{
    s_rpm = rpm;
    TIM2->ARR = (uint32_t)rpm;
}

int32_t motor_get_speed(void)
{
    return s_rpm;
}

void motor_check(void)
{
    if ((s_rpm > 6000) || (control_get_state() == CTRL_STOP))
    {
        control_on_motor_fault((uint32_t)s_rpm); /* motor -> control -> motor */
    }
}
