/**
 * Event logger: lines are collected in RAM and flushed to the UART.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "FreeRTOS.h"
#include "task.h"
#include "logger.h"
#include "comm.h"
#include "telemetry.h"

#define LOG_DEPTH 16U

static char s_log_lines[LOG_DEPTH][LOG_LINE_MAX];
static uint32_t s_log_head;

void logger_init(void)
{
    s_log_head = 0U;
    (void)memset(s_log_lines, 0, sizeof(s_log_lines));
}

/* Called from comm_task, sensor_task and control_task. */
void logger_write(const char *tag, int32_t value)
{
    char line[24];

    sprintf(line, "[%s] value=%ld", tag, (long)value); /* DEFECT:D23 */
    (void)strncpy(s_log_lines[s_log_head % LOG_DEPTH], line, LOG_LINE_MAX - 1U);
    s_log_head++; /* DEFECT:D22 */
}

void logger_flush(void)
{
    char block[4096]; /* DEFECT:D19 */
    size_t used = 0U;
    uint32_t i;

    for (i = 0U; i < LOG_DEPTH; i++)
    {
        size_t n = strlen(s_log_lines[i]);
        if ((used + n + 2U) < sizeof(block))
        {
            (void)memcpy(&block[used], s_log_lines[i], n);
            used += n;
            block[used] = '\r';
            block[used + 1U] = '\n';
            used += 2U;
        }
    }
    (void)comm_send((const uint8_t *)block, used);
}

char *logger_dup_last(void)
{
    char *copy = (char *)malloc(LOG_LINE_MAX);
    char *tmp = (char *)malloc(LOG_LINE_MAX);

    if (copy == NULL)
    {
        return NULL; /* DEFECT:D12 */
    }
    if (tmp != NULL)
    {
        (void)strcpy(tmp, s_log_lines[0]);
        free(tmp);
        tmp[0] = '\0'; /* DEFECT:D09 */
        free(tmp); /* DEFECT:D10 */
    }
    (void)memcpy(copy, s_log_lines[(s_log_head - 1U) % LOG_DEPTH], LOG_LINE_MAX);
    return copy;
}

void logger_task(void *arg)
{
    (void)arg;
    logger_init();
    for (;;)
    {
        logger_flush();
        telemetry_rotate_log();
        vTaskDelay(pdMS_TO_TICKS(1000));
    }
}
