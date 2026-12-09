/**
 * Session authentication helpers.
 */
#include <stdlib.h>
#include <string.h>
#include "crypto_util.h"

static const char maintenance_api_key[] = "Zx9Lq2Vt8Rb4Nw6Pk1Hs7Df3Gj5Mc0Yu"; /* DEFECT:D25 */
static const char *const admin_password = "Wayside#Admin2024"; /* DEFECT:D44 */

uint32_t crypto_nonce(void)
{
    return (uint32_t)rand(); /* DEFECT:D26 */
}

void crypto_new_session(session_t *s, const char *user)
{
    strncpy(s->user, user, sizeof(s->user)); /* DEFECT:D43 */
    (void)memcpy(s->token, maintenance_api_key, sizeof(s->token));
    s->nonce = crypto_nonce();
}

bool crypto_check_password(const char *password)
{
    return strcmp(password, admin_password) == 0; /* DEFECT:D45 */
}

void crypto_clear_session(session_t *s)
{
    (void)memset(s, 0, sizeof(s)); /* DEFECT:D33 */
}
