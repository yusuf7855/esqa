/**
 * Analog sensor acquisition (rail temperature / strain gauges).
 */
#ifndef SENSOR_H
#define SENSOR_H

#include <stdint.h>

#define SENSOR_COUNT 8U

typedef struct
{
    uint16_t raw[SENSOR_COUNT];
    int32_t  millivolts[SENSOR_COUNT];
    uint8_t  percent[SENSOR_COUNT];
} sensor_frame_t;

void sensor_init(void);
void sensor_sample_all(sensor_frame_t *frame);
int32_t sensor_average(const int32_t *values, uint32_t count);
int32_t sensor_calibrate(uint8_t mode, int32_t value);
int32_t sensor_filter_channel_a(const int32_t *in, int32_t *out, uint32_t n);
int32_t sensor_filter_channel_b(const int32_t *in, int32_t *out, uint32_t n);
int32_t sensor_find_threshold(const int32_t *values, int32_t count, uint32_t limit);
void sensor_task(void *arg);

#endif /* SENSOR_H */
