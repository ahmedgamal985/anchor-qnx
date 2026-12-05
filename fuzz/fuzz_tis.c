/*
 * Anchor fuzz target: a hostile or broken TPM chip.
 *
 * Every register read the TIS core makes returns the next bytes of the fuzz
 * input, so the "chip" can report any state, burst count or response bytes in
 * any order. The clock moves forward on every read and sleep, so every wait
 * must end. The core must never read or write outside its buffers (ASan),
 * never hit undefined behaviour (UBSan), always return one of its documented
 * codes, and on success hand back a well-formed response that fits the buffer.
 *
 * Build: clang -fsanitize=fuzzer,address,undefined -I core core/tis_core.c fuzz/fuzz_tis.c
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "tis_core.h"

typedef struct chip {
    const uint8_t *data;
    size_t         len, pos;
    uint64_t       now;
    unsigned       writes;
} chip_t;

static uint8_t next8(chip_t *c)
{
    c->now += 997;                       /* every register access takes time */
    return c->pos < c->len ? c->data[c->pos++] : 0xFF;   /* no device: all ones */
}

static uint8_t  rd8(void *ctx, uint32_t off)  { (void)off; return next8(ctx); }
static uint32_t rd32(void *ctx, uint32_t off)
{
    chip_t *c = ctx;
    (void)off;
    uint32_t v = next8(c);
    v |= (uint32_t)next8(c) << 8;
    v |= (uint32_t)next8(c) << 16;
    v |= (uint32_t)next8(c) << 24;
    return v;
}
static void wr8(void *ctx, uint32_t off, uint8_t v)   { (void)off; (void)v; ((chip_t *)ctx)->writes++; }
static void wr32(void *ctx, uint32_t off, uint32_t v) { (void)off; (void)v; ((chip_t *)ctx)->writes++; }
static uint64_t now_us(void *ctx) { return ((chip_t *)ctx)->now; }
static void sleep_us(void *ctx, uint32_t us) { ((chip_t *)ctx)->now += us ? us : 1; }

static int known(int rc)
{
    return rc == TIS_OK || rc == TIS_EINVAL || rc == TIS_ENODEV || rc == TIS_ETIMEDOUT ||
           rc == TIS_EIO || rc == TIS_ENOSPC || rc == TIS_EPROTO || rc == TIS_EBUSY;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* TPM2_GetRandom(16) */
    static const uint8_t cmd[] = { 0x80,0x01, 0,0,0,0x0C, 0,0,0x01,0x7B, 0x00,0x10 };
    chip_t chip = { 0 };
    tis_hal_t hal = { &chip, rd8, rd32, wr8, wr32, now_us, sleep_us, NULL };
    tis_dev_t dev;
    size_t cap, len = 0;
    uint8_t *rsp;

    if (size < 2)
        return 0;
    cap = (size_t)data[0] * 17 % (TPM_BUFSIZE_MAX + 64);   /* any caller buffer size */
    int locality = data[1] % 6;                            /* 5 is invalid on purpose */
    chip.data = data + 2;
    chip.len = size - 2;

    int rc = tis_init(&dev, &hal, locality);
    if (!known(rc))
        abort();
    if (rc != TIS_OK)
        return 0;
    /* Short timeouts keep each run fast; the logic is the same. */
    dev.to.a_us = dev.to.b_us = dev.to.c_us = dev.to.d_us = 50000;
    dev.to.duration_us = 200000;

    rsp = malloc(cap ? cap : 1);                           /* exact size: ASan sees overruns */
    rc = tis_transmit(&dev, cmd, sizeof cmd, rsp, cap, &len);
    if (!known(rc))
        abort();
    if (rc == TIS_OK && (len < TPM_HEADER_SIZE || len > cap || tis_be32(rsp + 2) != len))
        abort();                                           /* "success" with a bad response */
    rc = tis_cancel(&dev);
    if (!known(rc))
        abort();
    tis_release_locality(&dev);
    free(rsp);
    return 0;
}
