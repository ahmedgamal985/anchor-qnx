/*
 * Anchor - small portable SHA-256 (FIPS 180-4), used to compute expected PCR
 * values on the host and in tests. Not constant-time; do not use for secrets.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef ANCHOR_SHA256_H
#define ANCHOR_SHA256_H

#include <stddef.h>
#include <stdint.h>

#define SHA256_DIGEST_SIZE 32

typedef struct sha256_ctx {
    uint32_t h[8];
    uint64_t bits;
    uint8_t  buf[64];
    size_t   used;
} sha256_ctx_t;

void sha256_init(sha256_ctx_t *c);
void sha256_update(sha256_ctx_t *c, const void *data, size_t len);
void sha256_final(sha256_ctx_t *c, uint8_t out[SHA256_DIGEST_SIZE]);
void sha256(const void *data, size_t len, uint8_t out[SHA256_DIGEST_SIZE]);

/* new_pcr = SHA256(old_pcr || digest), the TPM PCR extend rule for SHA-256 banks. */
void sha256_pcr_extend(const uint8_t old_pcr[SHA256_DIGEST_SIZE],
                       const uint8_t digest[SHA256_DIGEST_SIZE],
                       uint8_t new_pcr[SHA256_DIGEST_SIZE]);

#endif
