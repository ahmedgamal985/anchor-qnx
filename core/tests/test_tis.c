/*
 * Unit tests for the TIS core against the register-level simulator.
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../tis_core.h"
#include "sim_tis.h"

static int failures, checks;

#define CHECK(cond) do { \
    checks++; \
    if (!(cond)) { failures++; \
        fprintf(stderr, "  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } \
} while (0)

#define CHECK_RC(got, want) do { \
    int g_ = (got), w_ = (want); checks++; \
    if (g_ != w_) { failures++; \
        fprintf(stderr, "  FAIL %s:%d: got %d (%s), want %d (%s)\n", __FILE__, __LINE__, \
                g_, tis_strerror(g_), w_, tis_strerror(w_)); } \
} while (0)

static void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}

/* Builds a TPM 2.0 command: tag 0x8001, size, command code, then `body` filler bytes. */
static size_t make_cmd(uint8_t *buf, uint32_t cc, size_t body, uint8_t seed)
{
    size_t len = TPM_HEADER_SIZE + body;
    buf[0] = 0x80; buf[1] = 0x01;
    put_be32(buf + 2, (uint32_t)len);
    put_be32(buf + 6, cc);
    for (size_t i = 0; i < body; i++)
        buf[TPM_HEADER_SIZE + i] = (uint8_t)(seed + i * 7);
    return len;
}

/*
 * Fake TPM: replies with a response of `rsp_body` bytes whose content is a
 * function of the command, so the test can verify every byte made the trip.
 */
typedef struct fake_tpm {
    size_t   rsp_body;      /* if (size_t)-1, echo the command body size */
    uint32_t last_cc;
    size_t   last_len;
    uint32_t checksum;      /* sum of command bytes seen */
} fake_tpm_t;

static uint32_t sum(const uint8_t *p, size_t n)
{
    uint32_t s = 0;
    for (size_t i = 0; i < n; i++)
        s = s * 31u + p[i];
    return s;
}

static size_t fake_process(void *user, const uint8_t *cmd, size_t cmd_len,
                           uint8_t *rsp, size_t rsp_cap)
{
    fake_tpm_t *t = user;
    size_t body = t->rsp_body == (size_t)-1 ? cmd_len - TPM_HEADER_SIZE : t->rsp_body;
    size_t len = TPM_HEADER_SIZE + body;

    if (len > rsp_cap)
        len = rsp_cap;
    t->last_cc = tis_be32(cmd + 6);
    t->last_len = cmd_len;
    t->checksum = sum(cmd, cmd_len);
    rsp[0] = 0x80; rsp[1] = 0x01;
    put_be32(rsp + 2, (uint32_t)len);
    put_be32(rsp + 6, 0);   /* TPM_RC_SUCCESS */
    for (size_t i = TPM_HEADER_SIZE; i < len; i++)
        rsp[i] = (uint8_t)(cmd[i % cmd_len] ^ (uint8_t)i);
    return len;
}

static int rsp_matches(const uint8_t *cmd, size_t cmd_len, const uint8_t *rsp, size_t len)
{
    for (size_t i = TPM_HEADER_SIZE; i < len; i++)
        if (rsp[i] != (uint8_t)(cmd[i % cmd_len] ^ (uint8_t)i))
            return 0;
    return 1;
}

typedef struct fixture {
    sim_tis_t  sim;
    tis_hal_t  hal;
    tis_dev_t  dev;
    fake_tpm_t tpm;
} fixture_t;

/* Sets up the simulator; `faults` may be NULL. Returns tis_init's result. */
static int setup(fixture_t *fx, const sim_faults_t *faults, uint32_t burst)
{
    memset(fx, 0, sizeof(*fx));
    fx->tpm.rsp_body = 16;
    sim_init(&fx->sim, fake_process, &fx->tpm);
    if (faults)
        fx->sim.f = *faults;
    fx->sim.burst = burst;
    sim_hal(&fx->sim, &fx->hal);
    return tis_init(&fx->dev, &fx->hal, 0);
}

static uint8_t cmd[TPM_BUFSIZE_MAX], rsp[TPM_BUFSIZE_MAX];

static void test_probe(void)
{
    fixture_t fx;
    CHECK_RC(setup(&fx, NULL, 64), TIS_OK);
    CHECK(fx.dev.did_vid == 0x00011014u);
    CHECK(fx.dev.rid == 1);
    CHECK(!fx.sim.active);               /* init gives the locality back */
}

static void test_probe_failures(void)
{
    fixture_t fx;
    sim_faults_t f;

    memset(&f, 0, sizeof f); f.no_device = 1;
    CHECK_RC(setup(&fx, &f, 64), TIS_ENODEV);

    memset(&f, 0, sizeof f); f.tpm12_family = 1;
    CHECK_RC(setup(&fx, &f, 64), TIS_ENODEV);

    memset(&f, 0, sizeof f); f.no_family_bits = 1;   /* QEMU-like: family bits not reported */
    CHECK_RC(setup(&fx, &f, 64), TIS_OK);
    CHECK(fx.tpm.last_cc == 0x17A);                     /* asked with TPM2_GetCapability */

    memset(&f, 0, sizeof f); f.crb_interface = 1;
    CHECK_RC(setup(&fx, &f, 64), TIS_ENODEV);

    memset(&f, 0, sizeof f); f.deny_locality = 1;
    CHECK_RC(setup(&fx, &f, 64), TIS_EBUSY);

    CHECK_RC(tis_init(NULL, &fx.hal, 0), TIS_EINVAL);
    CHECK_RC(tis_init(&fx.dev, &fx.hal, 5), TIS_EINVAL);
}

/* TPM2_GetRandom(8), the smallest real command: 80 01 00 00 00 0C 00 00 01 7B 00 08 */
static void test_get_random_roundtrip(void)
{
    static const uint8_t get_random[] = {
        0x80, 0x01, 0x00, 0x00, 0x00, 0x0C, 0x00, 0x00, 0x01, 0x7B, 0x00, 0x08 };
    fixture_t fx;
    size_t len = 0;

    CHECK_RC(setup(&fx, NULL, 64), TIS_OK);
    fx.tpm.rsp_body = 2 + 8;   /* TPM2B_DIGEST with 8 bytes */
    CHECK_RC(tis_transmit(&fx.dev, get_random, sizeof get_random, rsp, sizeof rsp, &len), TIS_OK);
    CHECK(len == TPM_HEADER_SIZE + 10);
    CHECK(fx.tpm.last_cc == 0x17B);
    CHECK(fx.tpm.last_len == sizeof get_random);
    CHECK(rsp_matches(get_random, sizeof get_random, rsp, len));
    CHECK(fx.sim.state == SIM_READY);   /* left ready for the next command */
    CHECK(!fx.sim.active);              /* locality released */
}

static void test_burst_sizes(void)
{
    static const uint32_t bursts[] = { 1, 2, 3, 7, 64, 1000, 0xFFFF };
    for (size_t b = 0; b < sizeof bursts / sizeof bursts[0]; b++) {
        fixture_t fx;
        size_t len = 0;
        size_t clen = make_cmd(cmd, 0x153, TPM_BUFSIZE_MAX - TPM_HEADER_SIZE, (uint8_t)b);

        CHECK_RC(setup(&fx, NULL, bursts[b]), TIS_OK);
        fx.tpm.rsp_body = TPM_BUFSIZE_MAX - TPM_HEADER_SIZE;
        CHECK_RC(tis_transmit(&fx.dev, cmd, clen, rsp, sizeof rsp, &len), TIS_OK);
        CHECK(len == TPM_BUFSIZE_MAX);
        CHECK(fx.tpm.checksum == sum(cmd, clen));
        CHECK(rsp_matches(cmd, clen, rsp, len));
    }
}

static void test_burst_count_starts_at_zero(void)
{
    fixture_t fx;
    sim_faults_t f;
    size_t len = 0;
    size_t clen = make_cmd(cmd, 0x17A, 40, 3);

    memset(&f, 0, sizeof f);
    f.burst_zero_polls = 50;
    CHECK_RC(setup(&fx, &f, 8), TIS_OK);
    CHECK_RC(tis_transmit(&fx.dev, cmd, clen, rsp, sizeof rsp, &len), TIS_OK);
    CHECK(rsp_matches(cmd, clen, rsp, len));
}

static void test_slow_command(void)
{
    fixture_t fx;
    sim_faults_t f;
    size_t len = 0;
    size_t clen = make_cmd(cmd, 0x131, 20, 9);   /* TPM2_CreatePrimary-like */

    memset(&f, 0, sizeof f);
    f.exec_delay_us = 30ull * 1000 * 1000;      /* 30 s of virtual time */
    CHECK_RC(setup(&fx, &f, 64), TIS_OK);
    CHECK_RC(tis_transmit(&fx.dev, cmd, clen, rsp, sizeof rsp, &len), TIS_OK);
    CHECK(fx.sim.clock_us >= f.exec_delay_us);
}

static void test_response_too_big_then_recovers(void)
{
    fixture_t fx;
    size_t len = 0;
    size_t clen = make_cmd(cmd, 0x17E, 10, 1);

    CHECK_RC(setup(&fx, NULL, 64), TIS_OK);
    fx.tpm.rsp_body = 300;
    CHECK_RC(tis_transmit(&fx.dev, cmd, clen, rsp, 64, &len), TIS_ENOSPC);
    CHECK(len == TPM_HEADER_SIZE + 300);  /* caller learns the real size */
    CHECK(fx.sim.state == SIM_READY);     /* response was discarded */

    fx.tpm.rsp_body = 16;
    CHECK_RC(tis_transmit(&fx.dev, cmd, clen, rsp, sizeof rsp, &len), TIS_OK);
    CHECK(rsp_matches(cmd, clen, rsp, len));
}

static void test_hung_command_is_cancelled(void)
{
    fixture_t fx;
    sim_faults_t f;
    size_t len = 0;
    size_t clen = make_cmd(cmd, 0x176, 10, 2);

    memset(&f, 0, sizeof f);
    f.never_complete = 1;
    CHECK_RC(setup(&fx, &f, 64), TIS_OK);
    fx.dev.to.duration_us = 5u * 1000 * 1000;
    CHECK_RC(tis_transmit(&fx.dev, cmd, clen, rsp, sizeof rsp, &len), TIS_ETIMEDOUT);
    CHECK(fx.sim.cancels == 1);
    CHECK(fx.sim.state == SIM_READY);

    fx.sim.f.never_complete = 0;
    CHECK_RC(tis_transmit(&fx.dev, cmd, clen, rsp, sizeof rsp, &len), TIS_OK);
}

static void test_tpm_stops_expecting_early(void)
{
    fixture_t fx;
    sim_faults_t f;
    size_t len = 0;
    size_t clen = make_cmd(cmd, 0x17B, 100, 4);

    memset(&f, 0, sizeof f);
    f.expect_drops_at = 20;
    CHECK_RC(setup(&fx, &f, 8), TIS_OK);
    CHECK_RC(tis_transmit(&fx.dev, cmd, clen, rsp, sizeof rsp, &len), TIS_EIO);
    CHECK(fx.sim.commands_run == 0);      /* never sent Go */
    CHECK(fx.sim.state == SIM_READY);
}

static void test_tpm_expects_more_than_header(void)
{
    fixture_t fx;
    sim_faults_t f;
    size_t len = 0;
    size_t clen = make_cmd(cmd, 0x17B, 30, 8);

    memset(&f, 0, sizeof f);
    f.expect_more = 1;
    CHECK_RC(setup(&fx, &f, 16), TIS_OK);
    CHECK_RC(tis_transmit(&fx.dev, cmd, clen, rsp, sizeof rsp, &len), TIS_EIO);
    CHECK(fx.sim.commands_run == 0);      /* never sent Go */
    CHECK(fx.sim.state == SIM_READY);
}

static void test_extra_response_bytes(void)
{
    fixture_t fx;
    sim_faults_t f;
    size_t len = 0;
    size_t clen = make_cmd(cmd, 0x17B, 2, 5);

    memset(&f, 0, sizeof f);
    f.extra_bytes = 3;
    CHECK_RC(setup(&fx, &f, 64), TIS_OK);
    CHECK_RC(tis_transmit(&fx.dev, cmd, clen, rsp, sizeof rsp, &len), TIS_EIO);
    CHECK(fx.sim.state == SIM_READY);
}

static void test_never_ready(void)
{
    fixture_t fx;
    sim_faults_t f;
    size_t len = 0;
    size_t clen = make_cmd(cmd, 0x17B, 2, 6);

    memset(&f, 0, sizeof f);
    f.never_ready = 1;
    f.burst_in_idle = 1;   /* a careless driver would start writing anyway */
    CHECK_RC(setup(&fx, &f, 64), TIS_OK);
    CHECK_RC(tis_transmit(&fx.dev, cmd, clen, rsp, sizeof rsp, &len), TIS_ETIMEDOUT);
    CHECK(!fx.sim.active);
    CHECK(fx.sim.fifo_writes == 0);   /* never pushed bytes at a TPM that was not ready */
}

static void test_bad_command_header(void)
{
    fixture_t fx;
    size_t len = 0;
    size_t clen = make_cmd(cmd, 0x17B, 2, 7);

    CHECK_RC(setup(&fx, NULL, 64), TIS_OK);
    put_be32(cmd + 2, (uint32_t)clen + 1);   /* lies about its size */
    CHECK_RC(tis_transmit(&fx.dev, cmd, clen, rsp, sizeof rsp, &len), TIS_EPROTO);
    CHECK_RC(tis_transmit(&fx.dev, cmd, 4, rsp, sizeof rsp, &len), TIS_EPROTO);
    CHECK(fx.sim.commands_run == 0);
    CHECK(fx.sim.sleeps == 0 || fx.sim.state != SIM_RECEPTION);
}

/* Many random commands, sizes and burst counts: every byte must survive. */
static void test_random_stress(void)
{
    fixture_t fx;
    unsigned ok = 0, rounds = 2000;

    srand(12345);
    CHECK_RC(setup(&fx, NULL, 64), TIS_OK);
    for (unsigned i = 0; i < rounds; i++) {
        size_t len = 0;
        size_t body = (size_t)((unsigned)rand() % (TPM_BUFSIZE_MAX - TPM_HEADER_SIZE + 1));
        size_t clen = make_cmd(cmd, 0x100u + (uint32_t)(rand() % 0x100), body, (uint8_t)rand());
        fx.sim.burst = 1u + (uint32_t)(rand() % 300);
        fx.tpm.rsp_body = (size_t)((unsigned)rand() % (TPM_BUFSIZE_MAX - TPM_HEADER_SIZE + 1));
        if (tis_transmit(&fx.dev, cmd, clen, rsp, sizeof rsp, &len) == TIS_OK &&
            len == TPM_HEADER_SIZE + fx.tpm.rsp_body &&
            fx.tpm.checksum == sum(cmd, clen) &&
            rsp_matches(cmd, clen, rsp, len))
            ok++;
    }
    CHECK(ok == rounds);
    CHECK(fx.sim.commands_run == rounds);
    printf("  stress: %u/%u random round trips intact\n", ok, rounds);
}

int main(void)
{
    struct { const char *name; void (*fn)(void); } tests[] = {
        { "probe",                        test_probe },
        { "probe failures",               test_probe_failures },
        { "GetRandom round trip",         test_get_random_roundtrip },
        { "burst sizes 1..65535",         test_burst_sizes },
        { "burst count starts at zero",   test_burst_count_starts_at_zero },
        { "slow command (30 s)",          test_slow_command },
        { "response too big, recovers",   test_response_too_big_then_recovers },
        { "hung command is cancelled",    test_hung_command_is_cancelled },
        { "TPM stops expecting early",    test_tpm_stops_expecting_early },
        { "TPM expects more than header", test_tpm_expects_more_than_header },
        { "extra response bytes",         test_extra_response_bytes },
        { "TPM never becomes ready",      test_never_ready },
        { "bad command header",           test_bad_command_header },
        { "random stress",                test_random_stress },
    };
    size_t n = sizeof tests / sizeof tests[0];

    for (size_t i = 0; i < n; i++) {
        int before = failures;
        tests[i].fn();
        printf("%s %s\n", failures == before ? "PASS" : "FAIL", tests[i].name);
    }
    printf("\n%d checks, %d failed, %zu tests\n", checks, failures, n);
    return failures ? 1 : 0;
}
