/*
 * Anchor fuzz target: hostile TPM responses to the commands anchor-measure
 * sends (Startup, PCR_Extend, PCR_Read, the platform lock-down). The transport returns fuzz bytes as
 * the response, with any length the "TPM" claims, so the parsers must check
 * every length before using it.
 *
 * Build: clang -fsanitize=fuzzer,address,undefined -I core core/tpm2_cmd.c fuzz/fuzz_tpm2_cmd.c
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "tpm2_cmd.h"

typedef struct src { const uint8_t *data; size_t len; } src_t;

/* Returns up to cap bytes of fuzz input as the response; the first byte picks
   whether the transport reports a short, exact or failed transfer. */
static long xfer(void *ctx, const uint8_t *cmd, size_t len, uint8_t *rsp, size_t cap)
{
    src_t *s = ctx;
    (void)cmd; (void)len;
    if (!s->len)
        return -1;
    uint8_t mode = s->data[0];
    s->data++; s->len--;
    if (mode % 7 == 0)
        return -1;                               /* transport failure */
    size_t n = s->len < cap ? s->len : cap;
    if (mode % 5 == 0 && n)
        n = mode % n;                            /* truncated read */
    memcpy(rsp, s->data, n);
    s->data += n; s->len -= n;
    return (long)n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    src_t s = { data, size };
    tpm2_conn_t c = { xfer, &s };
    uint8_t digest[32] = { 1, 2, 3 }, out[32];

    (void)tpm2_startup_clear(&c);
    (void)tpm2_pcr_extend_sha256(&c, 9, digest);
    (void)tpm2_pcr_read_sha256(&c, 9, out);
    (void)tpm2_pcr_read_sha256(&c, 16, out);
    (void)tpm2_lock_platform(&c);
    (void)tpm2_rc_name(size ? (long)data[0] << 4 : 0);
    return 0;
}
