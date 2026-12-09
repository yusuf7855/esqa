/* Regression fixture for esqa/rules/semgrep/embedded-c.yml.
 *
 * Run with: semgrep --test --config esqa/rules/semgrep/embedded-c.yml tests/data/semgrep/
 * "ruleid:" marks the line below it as a required match, "ok:" as a line that
 * must NOT match (false-positive regression).
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

void *pvPortMalloc(size_t n);

typedef struct { uint8_t data[8]; } record_t;

static uint8_t table[16];
static void (*handlers[8])(void);

/* ---- tainted length ---------------------------------------------------- */
void rx_copy(const uint8_t *frame, uint32_t frame_len)
{
    uint8_t out[32];
    uint8_t n = frame[2];
    // ruleid: esqa-protocol-tainted-length
    memcpy(out, &frame[3], n);
}

void rx_copy_checked(const uint8_t *frame, uint32_t frame_len)
{
    uint8_t out[32];
    uint8_t n = frame[2];
    if (n > sizeof(out))
    {
        return;
    }
    // ok: esqa-protocol-tainted-length
    memcpy(out, &frame[3], n);
}

void rx_copy_reversed_check(const uint8_t *frame, uint32_t frame_len)
{
    uint8_t out[32];
    uint8_t n = frame[2];
    if (sizeof(out) < n)
    {
        return;
    }
    // ok: esqa-protocol-tainted-length
    memcpy(out, &frame[3], n);
}

static int length_valid(const uint8_t *p, uint8_t n);
void rx_copy_helper_check(const uint8_t *frame, uint32_t frame_len)
{
    uint8_t out[32];
    if (!length_valid(&frame[3], frame[2]))
    {
        return;
    }
    // ok: esqa-protocol-tainted-length
    memcpy(out, &frame[3], frame[2]);
}

/* ---- tainted index ----------------------------------------------------- */
uint8_t checksum(const uint8_t *payload, uint16_t payload_len)
{
    uint8_t sum = 0U;
    for (uint16_t i = 0U; i < payload_len; i++)
    {
        // ok: esqa-protocol-tainted-index
        sum += payload[i];
    }
    return sum;
}

void dispatch(const uint8_t *frame, uint32_t len)
{
    uint8_t idx = frame[1];
    // ruleid: esqa-protocol-tainted-index
    handlers[idx]();
}

void dispatch_checked(const uint8_t *frame, uint32_t len)
{
    uint8_t idx = frame[1];
    if (idx < 8U)
    {
        // ok: esqa-protocol-tainted-index
        handlers[idx]();
    }
}

void reflect(uint8_t *frame, uint32_t len)
{
    uint8_t k = frame[0];
    // ruleid: esqa-protocol-tainted-index
    frame[k] = 0U;
}

/* An output buffer that merely has a protocol-like name: writing into it is not
 * reading received data (false positive fixed in 1.0). */
static void pack_frame(uint8_t *frame, uint32_t len)
{
    for (uint32_t i = 0U; i < len; i++)
    {
        // ok: esqa-protocol-tainted-index
        frame[i] = (uint8_t)(i ^ table[0]);
    }
}

/* ---- tainted allocation -------------------------------------------------- */
void *rx_alloc(const uint8_t *payload, uint32_t len)
{
    uint32_t size = payload[0];
    // ruleid: esqa-protocol-tainted-alloc
    return malloc(size);
}

/* ---- allocation size multiplication ------------------------------------ */
record_t *alloc_records(uint32_t count)
{
    // ruleid: esqa-alloc-size-multiplication
    return malloc(count * sizeof(record_t));
}

#define NBR_OF_SAMPLES 64
record_t *alloc_fixed(void)
{
    // ok: esqa-alloc-size-multiplication
    return malloc(4 * sizeof(record_t));
}

record_t *alloc_macro(void)
{
    // ok: esqa-alloc-size-multiplication
    return pvPortMalloc(NBR_OF_SAMPLES * sizeof(record_t));
}

record_t *alloc_reversed(uint32_t count)
{
    // ruleid: esqa-alloc-size-multiplication
    return malloc(sizeof(record_t) * count);
}

/* ---- format string ----------------------------------------------------- */
void log_msg(const char *msg)
{
    // ruleid: esqa-format-string
    printf(msg);
    // ok: esqa-format-string
    printf("%s", msg);
}

/* ---- hard-coded credential ------------------------------------------------- */
// ruleid: esqa-hardcoded-credential
static const char service_password[] = "example-not-a-secret";
// ok: esqa-hardcoded-credential
static const char service_name[] = "telemetry-service";

/* ---- timing-unsafe compare ----------------------------------------------- */
int check_token(const uint8_t *given, const uint8_t *auth_token, size_t n)
{
    // ruleid: esqa-timing-unsafe-compare
    return memcmp(given, auth_token, n) == 0;
}

int check_mac(const uint8_t *rx_mac, const uint8_t *calc, size_t n)
{
    // ruleid: esqa-timing-unsafe-compare
    return memcmp(rx_mac, calc, n) == 0;
}

/* a parser token and a key-value store key are not secrets */
struct parser { const char *token; void (*fn)(const char *); };
int find_parser(const struct parser *parsers, const char *buff, int j)
{
    // ok: esqa-timing-unsafe-compare
    return strncmp(parsers[j].token, buff, 6) == 0;
}

int kv_match(const uint8_t *key, const uint8_t *searchBuffer, size_t keyLength)
{
    // ok: esqa-timing-unsafe-compare
    return memcmp(key, searchBuffer, keyLength) == 0;
}

int same_name(const char *a, const char *b)
{
    // ok: esqa-timing-unsafe-compare
    return strcmp(a, b) == 0;
}

/* ---- strncpy without termination ------------------------------------------ */
void copy_name(char *src)
{
    char dst[16];
    // ruleid: esqa-strncpy-unterminated
    strncpy(dst, src, sizeof(dst));
    (void)dst;
}

void copy_name_terminated(char *src)
{
    char dst[16];
    // ok: esqa-strncpy-unterminated
    strncpy(dst, src, sizeof(dst));
    dst[15] = '\0';
    (void)dst;
}

/* ---- realloc leak -------------------------------------------------------------- */
void grow(uint8_t *buf, size_t n)
{
    // ruleid: esqa-realloc-leak
    buf = realloc(buf, n);
    // ok: esqa-realloc-leak
    uint8_t *tmp = realloc(buf, n + 1U);
    (void)tmp;
    // ruleid: esqa-realloc-leak
    // ruleid: esqa-alloc-size-multiplication
    tmp = realloc(tmp, n * 2U);
}

/* ---- unchecked HAL status ------------------------------------------------- */
typedef int HAL_StatusTypeDef;
HAL_StatusTypeDef HAL_UART_Transmit(void *h, const uint8_t *d, uint16_t n, uint32_t t);
void HAL_UART_IRQHandler(void *h);
void send(void *huart, const uint8_t *d)
{
    // ruleid: esqa-unchecked-hal-status
    HAL_UART_Transmit(huart, d, 4U, 10U);
    // ok: esqa-unchecked-hal-status
    HAL_UART_IRQHandler(huart);
    // ok: esqa-unchecked-hal-status
    (void)HAL_UART_Transmit(huart, d, 4U, 10U);
}

/* ---- weak crypto -------------------------------------------------------------- */
void mbedtls_md5_starts(void *ctx);
void mbedtls_sha256_starts(void *ctx, int is224);
void hash(void *ctx)
{
    // ruleid: esqa-weak-crypto
    mbedtls_md5_starts(ctx);
    // ok: esqa-weak-crypto
    mbedtls_sha256_starts(ctx, 0);
}
