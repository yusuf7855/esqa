/**
 * Demo firmware - wayside monitoring unit (ESQA accuracy benchmark).
 */
#ifndef MAIN_H
#define MAIN_H

#include <stdint.h>
#include <stdbool.h>

#define FW_VERSION_MAJOR 1U
#define FW_VERSION_MINOR 4U

typedef enum
{
    SYS_STATE_INIT = 0,
    SYS_STATE_RUN,
    SYS_STATE_DEGRADED,
    SYS_STATE_FAULT
} sys_state_t;

/* System wide state shared between modules (see architecture analysis). */
extern sys_state_t g_system_state;
extern uint32_t g_error_count;

void system_init(void);
void system_fault(uint32_t code);

#endif /* MAIN_H */
