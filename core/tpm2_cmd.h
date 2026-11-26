/*
 * Anchor - minimal TPM 2.0 command builders and a transport abstraction.
 * Only what measured launch needs: PCR_Extend, PCR_Read, GetRandom, Startup.
 * Everything else (keys, quotes, sealing) goes through tpm2-tss / tpm2-tools.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef ANCHOR_TPM2_CMD_H
#define ANCHOR_TPM2_CMD_H

#include <stddef.h>
#include <stdint.h>

/* The same values as the TSS headers; defined here only when those are absent. */
#ifndef TPM2_RC_SUCCESS
#define TPM2_RC_SUCCESS     0x000u
#endif
#ifndef TPM2_RC_INITIALIZE
#define TPM2_RC_INITIALIZE  0x100u
#endif
#ifndef TPM2_ALG_SHA256
#define TPM2_ALG_SHA256     0x000Bu
#endif

/*
 * Sends one command and receives its response. Returns the response length,
 * or a negative value on transport failure.
 */
typedef long (*tpm2_xfer_fn)(void *ctx, const uint8_t *cmd, size_t len,
                             uint8_t *rsp, size_t cap);

typedef struct tpm2_conn {
    tpm2_xfer_fn xfer;
    void        *ctx;
} tpm2_conn_t;

/* Returns the TPM response code, or a negative value on transport failure. */
long tpm2_startup_clear(tpm2_conn_t *c);
long tpm2_pcr_extend_sha256(tpm2_conn_t *c, unsigned pcr, const uint8_t digest[32]);
long tpm2_pcr_read_sha256(tpm2_conn_t *c, unsigned pcr, uint8_t out[32]);

/*
 * When no firmware started the TPM (TPM2_Startup returned success, not
 * TPM_RC_INITIALIZE), the platform hierarchy still has an empty password and
 * any client could use it (TPM2_Clear, removing the EK certificate). This sets
 * it to 32 random bytes from the TPM that nobody keeps, as firmware does.
 */
long tpm2_lock_platform(tpm2_conn_t *c);

const char *tpm2_rc_name(long rc);

#endif
