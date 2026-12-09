/**
 * Supervisory control logic.
 */
#ifndef CONTROL_H
#define CONTROL_H

#include <stdint.h>
#include "motor.h"   /* circular: motor.h includes control.h */

typedef enum
{
    CTRL_IDLE = 0,
    CTRL_RAMP,
    CTRL_HOLD,
    CTRL_STOP
} ctrl_state_t;

void control_init(void);
void control_step(int32_t setpoint);
void control_on_motor_fault(uint32_t code);
uint32_t control_mask(uint32_t channel);
ctrl_state_t control_get_state(void);
void control_task(void *arg);

#endif /* CONTROL_H */
