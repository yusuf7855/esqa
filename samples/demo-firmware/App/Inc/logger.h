/**
 * Event logger (RAM ring + periodic flush to UART).
 */
#ifndef LOGGER_H
#define LOGGER_H

#include <stdint.h>

#define LOG_LINE_MAX 48U

void logger_init(void);
void logger_write(const char *tag, int32_t value);
void logger_flush(void);
void logger_task(void *arg);
char *logger_dup_last(void);

#endif /* LOGGER_H */
