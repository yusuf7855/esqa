/**
 * Telemetry publisher.
 *
 * The defects in this module are deliberately outside the reach of static
 * analysis: the code is well-formed C that violates a requirement, a timing
 * budget or a locking protocol. They document the limits of automated analysis
 * (see expected_findings.yaml, section "known_limits").
 */
#include "FreeRTOS.h"
#include "task.h"
#include "semphr.h"
#include "main.h"
#include "stm32f7_regs.h"
#include "telemetry.h"

/* Battery divider: 100k / 47k, ADC reference 3300 mV, 12-bit converter. */
#define ADC_REF_MV        3300U
#define ADC_FULL_SCALE    4095U
#define DIVIDER_NUM       147U
#define DIVIDER_DEN       47U

#define BATTERY_LOW_MV    6400U  /* 2S Li-ion pack: shut down below 3.2 V per cell */

#define BUSY_LOOP_ITERATIONS 200000U

static SemaphoreHandle_t s_bus_mutex;
static SemaphoreHandle_t s_log_mutex;
static uint16_t s_last_seq;
static uint32_t s_frames_sent;
static uint32_t s_log_generation;

void telemetry_init(void)
{
    s_bus_mutex = xSemaphoreCreateMutex();
    s_log_mutex = xSemaphoreCreateMutex();
    s_last_seq = 0U;
    s_frames_sent = 0U;
    s_log_generation = 0U;
}

uint32_t telemetry_battery_mv(uint16_t adc_raw)
{
    /* Requirement SRS-PWR-012: battery voltage = pin voltage x (R1 + R2) / R2.
     * The divider ratio is applied inverted (R2 / (R1 + R2)): the result is ~1/10
     * of the real voltage, so even a full 8.4 V pack reads 0.86 V and the system
     * is forced into degraded mode. */
    uint32_t pin_mv = ((uint32_t)adc_raw * ADC_REF_MV) / ADC_FULL_SCALE;
    return (pin_mv * DIVIDER_DEN) / DIVIDER_NUM; /* DEFECT:L01 */
}

int32_t telemetry_accept_frame(uint16_t seq)
{
    int32_t accepted = 0;

    /* Replay protection: only newer sequence numbers are accepted. The 16-bit
     * counter wraps after 65535 frames; from then on every frame is rejected
     * and the uplink is silently lost (the comparison must be serial-number
     * arithmetic, RFC 1982). */
    if (seq > s_last_seq) /* DEFECT:L04 */
    {
        s_last_seq = seq;
        accepted = 1;
    }
    return accepted;
}

void telemetry_publish(const uint8_t *data, uint32_t len)
{
    /* lock order: bus -> log */
    if (xSemaphoreTake(s_bus_mutex, portMAX_DELAY) == pdTRUE)
    {
        if (xSemaphoreTake(s_log_mutex, portMAX_DELAY) == pdTRUE) /* DEFECT:L02 */
        {
            if ((data != NULL) && (len > 0U))
            {
                s_frames_sent++;
            }
            (void)xSemaphoreGive(s_log_mutex);
        }
        (void)xSemaphoreGive(s_bus_mutex);
    }
}

void telemetry_rotate_log(void)
{
    /* lock order: log -> bus, the inverse of telemetry_publish(). This runs in the
     * logger task while telemetry_publish() runs in the telemetry task: if each
     * task holds its first mutex, both wait forever (deadlock). */
    if (xSemaphoreTake(s_log_mutex, portMAX_DELAY) == pdTRUE)
    {
        if (xSemaphoreTake(s_bus_mutex, portMAX_DELAY) == pdTRUE) /* DEFECT:L02 */
        {
            s_log_generation++;
            (void)xSemaphoreGive(s_bus_mutex);
        }
        (void)xSemaphoreGive(s_log_mutex);
    }
}

static void telemetry_pack_frame(uint8_t *frame, uint32_t len)
{
    volatile uint32_t spin;

    for (uint32_t i = 0U; i < len; i++)
    {
        frame[i] = (uint8_t)(i ^ s_frames_sent);
    }
    /* Spins until the radio FIFO has drained: 200 000 iterations of a volatile
     * counter cost at least 3 cycles each, i.e. >= 2.8 ms at 216 MHz, while the
     * task period is 1 ms. The 1 kHz deadline is missed on every cycle and all
     * lower priority tasks starve. */
    for (spin = 0U; spin < BUSY_LOOP_ITERATIONS; spin++) /* DEFECT:L03 */
    {
    }
}

void telemetry_task(void *arg)
{
    static uint8_t frame[32];
    TickType_t last_wake = xTaskGetTickCount();

    (void)arg;
    for (;;)
    {
        uint16_t battery_raw = (uint16_t)(ADC1->JDR[0] & 0xFFFU);

        if (telemetry_battery_mv(battery_raw) < BATTERY_LOW_MV)
        {
            g_system_state = SYS_STATE_DEGRADED;
        }
        telemetry_pack_frame(frame, (uint32_t)sizeof(frame));
        telemetry_publish(frame, (uint32_t)sizeof(frame));
        vTaskDelayUntil(&last_wake, pdMS_TO_TICKS(TELEMETRY_PERIOD_MS));
    }
}
