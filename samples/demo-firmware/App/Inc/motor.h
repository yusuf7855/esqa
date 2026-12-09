/**
 * Motor driver (PWM via TIM2).
 */
#ifndef MOTOR_H
#define MOTOR_H

#include <stdint.h>
#include "control.h" /* circular: control.h includes motor.h */

void motor_set_speed(int32_t rpm);
int32_t motor_get_speed(void);
void motor_check(void);

#endif /* MOTOR_H */
