/**
 * Analog sensor acquisition.
 */
#include "FreeRTOS.h"
#include "task.h"
#include "stm32f7_regs.h"
#include "main.h"
#include "sensor.h"
#include "logger.h"

static int32_t s_gain[SENSOR_COUNT];
static sensor_frame_t s_last;

void sensor_init(void)
{
    uint32_t i;

    for (i = 0U; i <= SENSOR_COUNT; i++) /* DEFECT:D02 */
    {
        s_gain[i] = 1000;
    }
}

static uint16_t adc_read(uint32_t channel)
{
    ADC1->SQR3 = channel;
    ADC1->CR2 |= (1UL << 30U);
    while ((ADC1->SR & 0x2U) == 0U)
    {
    }
    return (uint16_t)(ADC1->DR & 0xFFFU);
}

void sensor_sample_all(sensor_frame_t *frame)
{
    uint32_t i;

    for (i = 0U; i < SENSOR_COUNT; i++)
    {
        uint16_t raw = adc_read(i);
        frame->raw[i] = raw;
        frame->millivolts[i] = ((int32_t)raw * 3300) / 4095;
        frame->percent[i] = raw * 100U / 4095U; /* DEFECT:D06 */
    }
}

int32_t sensor_average(const int32_t *values, uint32_t count)
{
    int32_t sum = 0;
    uint32_t i;

    if (count == 0U)
    {
        logger_write("avg-empty", 0);
    }
    for (i = 0U; i < count; i++)
    {
        sum += values[i];
    }
    return sum / (int32_t)count; /* DEFECT:D39 */
}

int32_t sensor_calibrate(uint8_t mode, int32_t value)
{
    int32_t result;

    if (mode == 1U)
    {
        result = value * 2;
    }
    else if (mode == 2U)
    {
        result = value / 2;
    }
    return result; /* DEFECT:D07 */
}

int32_t sensor_filter_channel_a(const int32_t *in, int32_t *out, uint32_t n) /* DEFECT:D31 */
{
    uint32_t i;
    int32_t acc = 0;
    int32_t peak = 0;

    if ((in == NULL) || (out == NULL) || (n == 0U))
    {
        return -1;
    }
    for (i = 0U; i < n; i++)
    {
        acc = (acc * 3 + in[i]) / 4;
        if (acc > peak)
        {
            peak = acc;
        }
        if (acc < -10000)
        {
            acc = -10000;
        }
        else if (acc > 10000)
        {
            acc = 10000;
        }
        out[i] = acc;
    }
    logger_write("filtA", peak);
    return peak;
}

int32_t sensor_filter_channel_b(const int32_t *in, int32_t *out, uint32_t n)
{
    uint32_t i;
    int32_t acc = 0;
    int32_t peak = 0;

    if ((in == NULL) || (out == NULL) || (n == 0U))
    {
        return -1;
    }
    for (i = 0U; i < n; i++)
    {
        acc = (acc * 3 + in[i]) / 4;
        if (acc > peak)
        {
            peak = acc;
        }
        if (acc < -10000)
        {
            acc = -10000;
        }
        else if (acc > 10000)
        {
            acc = 10000;
        }
        out[i] = acc;
    }
    logger_write("filtB", peak);
    return peak;
}

int32_t sensor_find_threshold(const int32_t *values, int32_t count, uint32_t limit)
{
    int32_t i;

    for (i = 0; i < count; i++)
    {
        if (values[i] > limit) /* DEFECT:D32 */
        {
            return i;
        }
    }
    return -1;
}

void sensor_task(void *arg)
{
    int32_t filtered[SENSOR_COUNT];

    (void)arg;
    sensor_init();
    for (;;)
    {
        sensor_sample_all(&s_last);
        (void)sensor_filter_channel_a(s_last.millivolts, filtered, SENSOR_COUNT);
        (void)sensor_filter_channel_b(s_last.millivolts, filtered, SENSOR_COUNT);
        logger_write("avg", sensor_average(filtered, SENSOR_COUNT));
        logger_write("cal", sensor_calibrate((uint8_t)g_system_state, filtered[0]));
        if (sensor_find_threshold(filtered, (int32_t)SENSOR_COUNT, 3000U) >= 0)
        {
            g_system_state = SYS_STATE_DEGRADED;
        }
        vTaskDelay(pdMS_TO_TICKS(100));
    }
}
