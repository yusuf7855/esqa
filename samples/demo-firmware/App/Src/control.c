/**
 * Supervisory control logic.
 */
#include "FreeRTOS.h"
#include "task.h"
#include "main.h"
#include "control.h" /* DEFECT:D18 */
#include "logger.h"

static ctrl_state_t s_state = CTRL_IDLE;
static int32_t s_output;

void control_init(void)
{
    s_state = CTRL_IDLE;
    s_output = 0;
}

ctrl_state_t control_get_state(void)
{
    return s_state;
}

void control_step(int32_t setpoint)
{
    int32_t speed = motor_get_speed();

    if (s_state = CTRL_STOP) /* DEFECT:D34 */
    {
        motor_set_speed(0);
    }

    switch (s_state)
    {
        case CTRL_IDLE:
            if (setpoint > 0)
            {
                s_state = CTRL_RAMP;
            }
            break;
        case CTRL_RAMP:
            s_output = speed + ((setpoint - speed) / 8);
            motor_set_speed(s_output); /* DEFECT:D35 */
        case CTRL_HOLD:
            s_output = setpoint;
            break;
        case CTRL_STOP:
        default:
            s_output = 0;
            break;
    }

    if ((setpoint > 1000) && (setpoint < 500)) /* DEFECT:D14 */
    {
        logger_write("impossible", setpoint);
    }
}

void control_on_motor_fault(uint32_t code)
{
    s_state = CTRL_STOP;
    g_error_count++; /* DEFECT:D47 */
    logger_write("mfault", (int32_t)code);
    return;
    g_system_state = SYS_STATE_FAULT; /* DEFECT:D13 */
}

uint32_t control_mask(uint32_t channel)
{
    uint32_t mask = 1U << 32U; /* DEFECT:D36 */
    return mask | channel;
}

void control_task(void *arg)
{
    (void)arg;
    control_init();
    for (;;)
    {
        control_step(1500);
        motor_check();
        vTaskDelay(pdMS_TO_TICKS(10));
    }
}
