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

#define TPM2_RC_SUCCESS     0x000u
#define TPM2_RC_INITIALIZE  0x100u
#define TPM2_ALG_SHA256     0x000Bu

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

const char *tpm2_rc_name(long rc);

#endif
