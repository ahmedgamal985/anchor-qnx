/*
 * Anchor - HMAC-SHA256 (RFC 2104) over core/sha256.c, for the actuator
 * commands of the attested-model demo.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef ANCHOR_HMAC_SHA256_H
#define ANCHOR_HMAC_SHA256_H

#include <stddef.h>
#include <stdint.h>

void hmac_sha256(const uint8_t *key, size_t keylen, const void *msg, size_t len, uint8_t out[32]);

/* Constant-time comparison of two 32-byte MACs: 1 if equal. */
int hmac_equal(const uint8_t a[32], const uint8_t b[32]);

#endif
