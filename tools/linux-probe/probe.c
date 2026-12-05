/*
 * Anchor - runs the portable TIS core against a real TPM 2.0 (swtpm behind
 * QEMU's tpm-tis device) from a Linux guest, through /dev/mem.
 *
 * This checks the core against QEMU's real TIS register model before the QNX
 * resource manager exists. Every check prints PASS or FAIL; exit code 0 = all pass.
 * SPDX-License-Identifier: Apache-2.0
 */
#define _DEFAULT_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <time.h>
#include <unistd.h>

#include "../../core/sha256.h"
#include "../../core/tis_core.h"
#include "../../core/tpm2_cmd.h"

/* Physical address of the TPM registers: 0xFED40000 on x86 (ISA tpm-tis),
   0x0C000000 on the QEMU Arm virt board (sysbus tpm-tis-device). */
#ifndef PROBE_BASE
#define PROBE_BASE TIS_BASE_ADDRESS
#endif

static volatile uint8_t *regs;
static int failures, checks;

static uint8_t  hal_rd8(void *c, uint32_t o)            { (void)c; return regs[o]; }
static uint32_t hal_rd32(void *c, uint32_t o)           { (void)c; return *(volatile uint32_t *)(regs + o); }
static void     hal_wr8(void *c, uint32_t o, uint8_t v) { (void)c; regs[o] = v; }
static void     hal_wr32(void *c, uint32_t o, uint32_t v){ (void)c; *(volatile uint32_t *)(regs + o) = v; }

static uint64_t hal_now(void *c)
{
    struct timespec ts;
    (void)c;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u;
}

static void hal_sleep(void *c, uint32_t us)
{
    struct timespec ts = { (time_t)(us / 1000000u), (long)(us % 1000000u) * 1000L };
    (void)c;
    nanosleep(&ts, NULL);
}

#define CHECK(cond, ...) do { checks++; \
    if (cond) { printf("PASS "); } else { failures++; printf("FAIL "); } \
    printf(__VA_ARGS__); printf("\n"); fflush(stdout); } while (0)

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static uint16_t get16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }

static tis_dev_t dev;
static uint8_t rsp[TPM_BUFSIZE_MAX];

/* Sends a command; returns the TPM response code, or a negative TIS error. */
static long run(const uint8_t *cmd, size_t len, size_t *rlen)
{
    int rc = tis_transmit(&dev, cmd, len, rsp, sizeof rsp, rlen);
    if (rc != TIS_OK)
        return rc;
    return (long)tis_be32(rsp + 6);
}

/* tpm2_cmd transport over the TIS core. */
static long probe_xfer(void *ctx, const uint8_t *cmd, size_t len, uint8_t *out, size_t cap)
{
    size_t n = 0;
    (void)ctx;
    return tis_transmit(&dev, cmd, len, out, cap, &n) == TIS_OK ? (long)n : -1;
}

static void hex(const char *label, const uint8_t *p, size_t n)
{
    printf("     %s ", label);
    for (size_t i = 0; i < n; i++)
        printf("%02x", p[i]);
    printf("\n");
}

static int pcr16_read(uint8_t out[32])
{
    uint8_t c[20];
    size_t n = 0;
    put16(c, 0x8001); put32(c + 2, sizeof c); put32(c + 6, 0x17E);   /* TPM2_PCR_Read */
    put32(c + 10, 1); put16(c + 14, 0x000B); c[16] = 3;              /* 1 bank, SHA-256 */
    c[17] = 0x00; c[18] = 0x00; c[19] = 0x01;                        /* PCR 16 */
    if (run(c, sizeof c, &n) != 0 || n < 30 + 32 || get16(rsp + 28) != 32)
        return -1;
    memcpy(out, rsp + 30, 32);
    return 0;
}

static long pcr16_extend(const uint8_t digest[32])
{
    uint8_t c[65];
    size_t n = 0;
    put16(c, 0x8002); put32(c + 2, sizeof c); put32(c + 6, 0x182);   /* TPM2_PCR_Extend */
    put32(c + 10, 16);                                               /* PCR 16 */
    put32(c + 14, 9);                                                /* auth area size */
    put32(c + 18, 0x40000009); put16(c + 22, 0); c[24] = 0; put16(c + 25, 0); /* password, empty */
    put32(c + 27, 1); put16(c + 31, 0x000B);                         /* 1 digest, SHA-256 */
    memcpy(c + 33, digest, 32);
    return run(c, sizeof c, &n);
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static int run_probe(void)
{
    static const tis_hal_t hal = { NULL, hal_rd8, hal_rd32, hal_wr8, hal_wr32, hal_now, hal_sleep, NULL };
    size_t n = 0;
    long rc;

    int fd = open("/dev/mem", O_RDWR | O_SYNC);
    if (fd < 0) { perror("open /dev/mem"); return 2; }
    void *m = mmap(NULL, TIS_MMIO_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, PROBE_BASE);
    if (m == MAP_FAILED) { perror("mmap TPM registers"); return 2; }
    regs = m;

    int irc = tis_init(&dev, &hal, 0);
    CHECK(irc == TIS_OK, "probe TPM 2.0 FIFO interface: %s (DID_VID 0x%08x, RID 0x%02x, IF_ID 0x%08x)",
          tis_strerror(irc), dev.did_vid, dev.rid, dev.interface_id);
    if (irc != TIS_OK)
        return 1;

    /* TPM2_Startup(SU_CLEAR). TPM_RC_INITIALIZE (0x100) means it was already started. */
    static const uint8_t startup[] = { 0x80,0x01, 0,0,0,0x0C, 0,0,0x01,0x44, 0x00,0x00 };
    rc = run(startup, sizeof startup, &n);
    CHECK(rc == 0 || rc == 0x100, "TPM2_Startup(CLEAR): rc 0x%lx", rc);

    /* If we, not firmware, started the TPM, the platform hierarchy still has an
       empty password; Anchor's drivers lock it. Afterwards TPM2_Clear with the
       empty platform password must be refused. */
    if (rc == 0) {
        tpm2_conn_t conn = { probe_xfer, NULL };
        long lk = tpm2_lock_platform(&conn);
        uint8_t clr[27];
        put16(clr, 0x8002); put32(clr + 2, sizeof clr); put32(clr + 6, 0x126);  /* TPM2_Clear */
        put32(clr + 10, 0x4000000C);                                      /* TPM_RH_PLATFORM */
        put32(clr + 14, 9); put32(clr + 18, 0x40000009);
        put16(clr + 22, 0); clr[24] = 0; put16(clr + 25, 0);              /* empty password */
        long cr = run(clr, sizeof clr, &n);
        CHECK(lk == 0 && cr != 0, "platform hierarchy locked after our Startup "
              "(lock rc 0x%lx; TPM2_Clear with the empty platform password refused: rc 0x%lx)", lk, cr);
    } else {
        printf("     (firmware started the TPM and owns the platform hierarchy)\n");
    }

    /* TPM2_GetCapability(TPM_PROPERTIES, TPM_PT_MANUFACTURER) */
    uint8_t cap[22];
    put16(cap, 0x8001); put32(cap + 2, 22); put32(cap + 6, 0x17A);
    put32(cap + 10, 6); put32(cap + 14, 0x105); put32(cap + 18, 1);
    rc = run(cap, sizeof cap, &n);
    /* header(10) moreData(1) capability(4) count(4) property(4) value(4) */
    char mfr[5] = {0};
    if (rc == 0 && n >= 27)
        memcpy(mfr, rsp + 23, 4);
    CHECK(rc == 0 && mfr[0], "TPM2_GetCapability manufacturer: \"%s\" (rc 0x%lx)", mfr, rc);

    /* TPM2_GetRandom twice: 32 bytes each, and they must differ. */
    uint8_t gr[12], r1[32], r2[32];
    put16(gr, 0x8001); put32(gr + 2, 12); put32(gr + 6, 0x17B); put16(gr + 10, 32);
    long a = run(gr, sizeof gr, &n); memcpy(r1, rsp + 12, 32);
    size_t n1 = n;
    long b = run(gr, sizeof gr, &n); memcpy(r2, rsp + 12, 32);
    CHECK(a == 0 && b == 0 && n1 == 44 && n == 44 && memcmp(r1, r2, 32) != 0,
          "TPM2_GetRandom(32) x2: two different 32-byte values");
    hex("random", r1, 32);

    /* TPM2_Hash over 1024 bytes (a 1043-byte command through the FIFO), checked against our SHA-256. */
    static uint8_t hc[10 + 2 + 1024 + 2 + 4];
    put16(hc, 0x8001); put32(hc + 2, sizeof hc); put32(hc + 6, 0x17D);
    put16(hc + 10, 1024);
    for (int i = 0; i < 1024; i++) hc[12 + i] = (uint8_t)(i * 13 + 7);
    put16(hc + 12 + 1024, 0x000B); put32(hc + 12 + 1024 + 2, 0x40000007);   /* SHA-256, TPM_RH_NULL */
    uint8_t want[32];
    sha256(hc + 12, 1024, want);
    rc = run(hc, sizeof hc, &n);
    CHECK(rc == 0 && get16(rsp + 10) == 32 && memcmp(rsp + 12, want, 32) == 0,
          "TPM2_Hash(1024 bytes) matches SHA-256 computed locally (rc 0x%lx)", rc);

    /* PCR 16: read, extend 3 times, and check each value against SHA256(old || digest). */
    uint8_t pcr[32], expect[32], got[32];
    int ok = pcr16_read(pcr) == 0;
    CHECK(ok, "TPM2_PCR_Read(SHA-256, PCR 16)");
    hex("pcr16 ", pcr, 32);
    const char *events[3] = { "anchor: /proc/boot/procnto", "anchor: /bin/ecall", "anchor: /bin/secret-app" };
    for (int i = 0; i < 3 && ok; i++) {
        uint8_t d[32];
        sha256(events[i], strlen(events[i]), d);
        sha256_pcr_extend(pcr, d, expect);
        rc = pcr16_extend(d);
        int r = pcr16_read(got);
        CHECK(rc == 0 && r == 0 && memcmp(got, expect, 32) == 0,
              "TPM2_PCR_Extend #%d gives SHA256(old || digest) (rc 0x%lx)", i + 1, rc);
        memcpy(pcr, got, 32);
    }
    hex("pcr16 ", pcr, 32);

    /* Stress: 1000 GetRandom with sizes 1..32, latency measured around tis_transmit. */
    static uint64_t lat[1000];
    int good = 0;
    for (int i = 0; i < 1000; i++) {
        uint16_t want_n = (uint16_t)(1 + i % 32);
        put16(gr + 10, want_n);
        uint64_t t0 = hal_now(NULL);
        rc = run(gr, sizeof gr, &n);
        lat[i] = hal_now(NULL) - t0;
        if (rc == 0 && n == 12u + want_n && get16(rsp + 10) == want_n)
            good++;
    }
    qsort(lat, 1000, sizeof lat[0], cmp_u64);
    CHECK(good == 1000, "1000 x TPM2_GetRandom(1..32): %d/1000 correct; latency us min %llu, median %llu, p99 %llu, max %llu",
          good, (unsigned long long)lat[0], (unsigned long long)lat[500],
          (unsigned long long)lat[989], (unsigned long long)lat[999]);

    /* A response bigger than the caller's buffer must fail cleanly and leave the TPM usable. */
    put16(gr + 10, 32);
    int sr = tis_transmit(&dev, gr, sizeof gr, rsp, 20, &n);
    rc = run(gr, sizeof gr, &n);
    CHECK(sr == TIS_ENOSPC && n == 44 && rc == 0, "small buffer: ENOSPC, then the next command works");

    printf("\nRESULT %d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}

/*
 * As the guest's init (PID 1, no shell in the initramfs), mount /dev, run the
 * checks, print the result markers and power off. Otherwise just run them.
 */
int main(void)
{
    if (getpid() != 1)
        return run_probe();
    mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
    printf("ANCHOR-PROBE-START\n");
    int rc = run_probe();
    printf("ANCHOR-PROBE-EXIT %d\n", rc);
    fflush(stdout);
    sync();
    reboot(RB_POWER_OFF);
    return rc;
}
