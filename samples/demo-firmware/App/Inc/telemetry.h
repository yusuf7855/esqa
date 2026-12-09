/**
 * Telemetry publisher: battery supervision and downlink frames.
 */
#ifndef TELEMETRY_H
#define TELEMETRY_H

#include <stdint.h>

#define TELEMETRY_PERIOD_MS 1U

void telemetry_init(void);
uint32_t telemetry_battery_mv(uint16_t adc_raw);
int32_t telemetry_accept_frame(uint16_t seq);
void telemetry_publish(const uint8_t *data, uint32_t len);
void telemetry_rotate_log(void);
void telemetry_task(void *arg);

#endif /* TELEMETRY_H */
