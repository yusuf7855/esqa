/**
 * Session authentication helpers.
 */
#ifndef CRYPTO_UTIL_H
#define CRYPTO_UTIL_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

typedef struct
{
    char user[16];
    char token[32];
    uint32_t nonce;
} session_t;

void crypto_new_session(session_t *s, const char *user);
bool crypto_check_password(const char *password);
void crypto_clear_session(session_t *s);
uint32_t crypto_nonce(void);

#endif /* CRYPTO_UTIL_H */
