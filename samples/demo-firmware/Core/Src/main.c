/**
 * Demo firmware entry point: creates the application tasks and starts the
 * FreeRTOS scheduler.
 */
#include <string.h>
#include "FreeRTOS.h"
#include "task.h"
#include "main.h"
#include "comm.h"
#include "sensor.h"
#include "control.h"
#include "logger.h"
#include "protocol.h"
#include "crypto_util.h"
#include "config_store.h"
#include "telemetry.h"

#define COMM_TASK_STACK_WORDS    512U
#define SENSOR_TASK_STACK_WORDS  256U
#define CONTROL_TASK_STACK_WORDS 256U
#define LOGGER_TASK_STACK_WORDS  128U
#define TELEMETRY_TASK_STACK_WORDS 256U

sys_state_t g_system_state = SYS_STATE_INIT;
uint32_t g_error_count;

static void maintenance_selftest(void)
{
    session_t session;
    config_t cfg;
    static const uint8_t bulk[8] = { PROTO_SOF, 2U, 0U, 4U, 0U, 0U, 0U, 4U };
    char *last;

    crypto_new_session(&session, "service");
    if (crypto_check_password("service"))
    {
        g_system_state = SYS_STATE_RUN;
    }
    crypto_clear_session(&session);

    if (config_load(&cfg) != 0)
    {
        (void)memcpy(&cfg, config_defaults(), sizeof(cfg));
    }
    (void)config_checksum((const uint8_t *)&cfg, (uint32_t)sizeof(cfg));
    (void)config_deadline();
    (void)config_last_byte();
    config_run_command(cfg.node_id);

    (void)protocol_handle_bulk(bulk, sizeof(bulk));
    (void)protocol_state_machine(PROTO_SOF);
    (void)control_mask(1U);

    last = logger_dup_last();
    vPortFree(last); /* DEFECT:D48 */
}

void system_init(void)
{
    g_system_state = SYS_STATE_INIT;
    g_error_count = 0U;
}

void system_fault(uint32_t code)
{
    g_system_state = SYS_STATE_FAULT;
    g_error_count += code;
}

int main(void)
{
    system_init();
    maintenance_selftest();
    telemetry_init();

    (void)xTaskCreate(comm_task, "comm", COMM_TASK_STACK_WORDS, NULL, 4U, NULL);
    (void)xTaskCreate(sensor_task, "sensor", SENSOR_TASK_STACK_WORDS, NULL, 3U, NULL);
    (void)xTaskCreate(control_task, "control", CONTROL_TASK_STACK_WORDS, NULL, 5U, NULL);
    (void)xTaskCreate(logger_task, "logger", LOGGER_TASK_STACK_WORDS, NULL, 1U, NULL); /* DEFECT:D46 */
    (void)xTaskCreate(telemetry_task, "telemetry", TELEMETRY_TASK_STACK_WORDS, NULL, 6U, NULL);

    vTaskStartScheduler();

    for (;;)
    {
        /* scheduler returned: not enough heap for the idle task */
    }
}

void vApplicationStackOverflowHook(TaskHandle_t task, char *name)
{
    (void)task;
    (void)name;
    system_fault(0xDEADU);
    for (;;)
    {
    }
}

void vApplicationMallocFailedHook(void)
{
    system_fault(0xBEEFU);
    for (;;)
    {
    }
}
