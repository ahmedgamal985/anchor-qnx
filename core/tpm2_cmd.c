/*
 * Anchor - minimal TPM 2.0 command builders. See tpm2_cmd.h.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "tpm2_cmd.h"

#include <string.h>

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static uint16_t get16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint32_t get32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

/* Runs a command; returns the TPM response code or a negative transport error. */
static long run(tpm2_conn_t *c, const uint8_t *cmd, size_t len, uint8_t *rsp, size_t cap,
                size_t *rlen)
{
    long n = c->xfer(c->ctx, cmd, len, rsp, cap);
    if (n < 0)
        return n;
    if (n < 10 || get32(rsp + 2) != (uint32_t)n)
        return -2;   /* malformed response */
    if (rlen)
        *rlen = (size_t)n;
    return (long)get32(rsp + 6);
}

long tpm2_startup_clear(tpm2_conn_t *c)
{
    static const uint8_t cmd[] = { 0x80,0x01, 0,0,0,0x0C, 0,0,0x01,0x44, 0x00,0x00 };
    uint8_t rsp[16];
    return run(c, cmd, sizeof cmd, rsp, sizeof rsp, NULL);
}

long tpm2_pcr_extend_sha256(tpm2_conn_t *c, unsigned pcr, const uint8_t digest[32])
{
    uint8_t cmd[65], rsp[32];

    if (pcr > 23)
        return -3;
    put16(cmd, 0x8002); put32(cmd + 2, sizeof cmd); put32(cmd + 6, 0x182); /* TPM2_PCR_Extend */
    put32(cmd + 10, pcr);
    put32(cmd + 14, 9);                                  /* authorization area size */
    put32(cmd + 18, 0x40000009);                         /* TPM_RS_PW */
    put16(cmd + 22, 0); cmd[24] = 0; put16(cmd + 25, 0);  /* empty nonce, attrs, hmac */
    put32(cmd + 27, 1); put16(cmd + 31, TPM2_ALG_SHA256);
    memcpy(cmd + 33, digest, 32);
    return run(c, cmd, sizeof cmd, rsp, sizeof rsp, NULL);
}

long tpm2_pcr_read_sha256(tpm2_conn_t *c, unsigned pcr, uint8_t out[32])
{
    uint8_t cmd[20], rsp[128];
    size_t n = 0;
    long rc;

    if (pcr > 23)
        return -3;
    put16(cmd, 0x8001); put32(cmd + 2, sizeof cmd); put32(cmd + 6, 0x17E);  /* TPM2_PCR_Read */
    put32(cmd + 10, 1); put16(cmd + 14, TPM2_ALG_SHA256); cmd[16] = 3;
    cmd[17] = cmd[18] = cmd[19] = 0;
    cmd[17 + pcr / 8] = (uint8_t)(1u << (pcr % 8));
    rc = run(c, cmd, sizeof cmd, rsp, sizeof rsp, &n);
    if (rc != 0)
        return rc;
    /* header(10) updateCounter(4) selection(4+2+1+3) count(4) size(2) digest(32) */
    if (n < 62 || get32(rsp + 24) != 1 || get16(rsp + 28) != 32)
        return -2;
    memcpy(out, rsp + 30, 32);
    return 0;
}

const char *tpm2_rc_name(long rc)
{
    switch (rc) {
    case 0:      return "TPM_RC_SUCCESS";
    case 0x100:  return "TPM_RC_INITIALIZE";
    case 0x101:  return "TPM_RC_FAILURE";
    case 0x907:  return "TPM_RC_LOCKOUT";
    case 0x922:  return "TPM_RC_RETRY";
    case -1:     return "transport error";
    case -2:     return "malformed response";
    case -3:     return "bad argument";
    default:     return "TPM error";
    }
}
