/*
 * libtcti-tis - a TSS2 TCTI that talks to a TPM 2.0 through the TIS/FIFO
 * register interface (memory mapped), for QNX OS 8.0.
 *
 * QNX's TPM stack is TABRM (the TPM access broker and resource manager that
 * serves /dev/tpmrm0) plus tpm2-tss and tpm2-tools. TABRM reaches the TPM
 * through a pluggable TCTI module. This module is that link for TPMs with a
 * FIFO (TIS) interface, such as QEMU's tpm-tis device and most discrete TPMs.
 *
 * Load it with tabrm:   tabrm -t /lib/dll/libtcti-tis.so.1 ...
 * or name it in tabrm's JSON config as "tcti_module_name".
 *
 * Configuration string (all optional, any order, ',' or ' ' separated;
 * JSON-style "key":value also accepted):
 *     base=0xFED40000   physical address of locality 0's registers
 *     locality=0        locality to use (0..4)
 *     startup=1         send TPM2_Startup(CLEAR) at init when firmware has not
 *                       (TPM_RC_INITIALIZE from an already started TPM is fine)
 *     irq=5             the TPM's interrupt: wait for it instead of polling
 *                       (needs the interrupt:5 ability). A self-test sends one
 *                       command; if no interrupt arrives, the module polls.
 *                       The result is printed on stderr at start-up.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/mman.h>

#include <tss2/tss2_common.h>
#include <tss2/tss2_tcti.h>

#include "tis_core.h"
#include "tpm2_cmd.h"
#include "../common/tis_owner.h"
#include "../common/tis_irq.h"

#define TCTI_TIS_MAGIC   0x414E43484F525449ULL   /* "ANCHORTI" */
#define TCTI_TIS_VERSION 2

typedef enum { TCTI_STATE_READY, TCTI_STATE_RECEIVE } tcti_state_t;

typedef struct tcti_tis_context {
    TSS2_TCTI_CONTEXT_COMMON_V2 common;   /* must be first */
    volatile uint8_t *regs;
    uint64_t          base;
    tis_hal_t         hal;
    tis_dev_t         dev;
    tcti_state_t      state;
    size_t            rsp_len;
    uint8_t           rsp[TPM_BUFSIZE_MAX];
    tis_owner_t       owner;              /* one driver per TPM */
    tis_irq_t         irq;                /* interrupt-driven waits (irq=) */
} tcti_tis_context_t;

static int hw_wait_event(void *c, uint32_t max_us)
{
    return tis_irq_wait(&((tcti_tis_context_t *)c)->irq, max_us);
}

/*
 * Switches the waits to the TPM's interrupt and checks that it arrives: one
 * TPM2_GetRandom must be answered with at least one interrupt, or the module
 * goes back to polling. Prints the mode on stderr (the boot console).
 */
static void use_interrupt(tcti_tis_context_t *c, int irq)
{
    static const uint8_t gr[] = { 0x80,0x01, 0,0,0,0x0C, 0,0,0x01,0x7B, 0x00,0x08 };
    uint8_t r[32];
    size_t rl = 0;
    int rc = tis_irq_start(&c->irq, irq, c->regs, &c->dev);

    if (rc != 0) {
        fprintf(stderr, "tcti-tis: IRQ %d: cannot attach (%s); polling\n", irq, strerror(rc));
        return;
    }
    c->hal.wait_event = hw_wait_event;
    if (tis_enable_interrupts(&c->dev) != TIS_OK)
        return;
    c->dev.irq_waits = 0;
    rc = tis_transmit(&c->dev, gr, sizeof gr, r, sizeof r, &rl);
    if (rc == TIS_OK && c->dev.irq_waits > 0) {
        fprintf(stderr, "tcti-tis: interrupt driven, IRQ %d (self-test: %u interrupt%s for one command)\n",
                irq, c->dev.irq_waits, c->dev.irq_waits == 1 ? "" : "s");
        return;
    }
    tis_disable_interrupts(&c->dev);
    tis_irq_stop(&c->irq);
    fprintf(stderr, "tcti-tis: IRQ %d: no interrupt in the self-test; polling\n", irq);
}

/* ---------- register access for the portable core ---------- */

static uint8_t hw_rd8(void *c, uint32_t o)
{
    return ((tcti_tis_context_t *)c)->regs[o];
}

static uint32_t hw_rd32(void *c, uint32_t o)
{
    return *(volatile uint32_t *)(((tcti_tis_context_t *)c)->regs + o);
}

static void hw_wr8(void *c, uint32_t o, uint8_t v)
{
    ((tcti_tis_context_t *)c)->regs[o] = v;
}

static void hw_wr32(void *c, uint32_t o, uint32_t v)
{
    *(volatile uint32_t *)(((tcti_tis_context_t *)c)->regs + o) = v;
}

static uint64_t hw_now(void *c)
{
    struct timespec ts;
    (void)c;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u;
}

static void hw_sleep(void *c, uint32_t us)
{
    struct timespec ts = { (time_t)(us / 1000000u), (long)(us % 1000000u) * 1000L };
    (void)c;
    nanosleep(&ts, NULL);
}

/* ---------- helpers ---------- */

static tcti_tis_context_t *ctx_of(TSS2_TCTI_CONTEXT *tcti)
{
    tcti_tis_context_t *c = (tcti_tis_context_t *)tcti;
    if (!c || c->common.v1.magic != TCTI_TIS_MAGIC)
        return NULL;
    return c;
}

static TSS2_RC rc_from_tis(int rc)
{
    switch (rc) {
    case TIS_OK:        return TSS2_RC_SUCCESS;
    case TIS_EINVAL:
    case TIS_EPROTO:    return TSS2_TCTI_RC_BAD_VALUE;
    case TIS_ENOSPC:    return TSS2_TCTI_RC_INSUFFICIENT_BUFFER;
    case TIS_ETIMEDOUT: return TSS2_TCTI_RC_TRY_AGAIN;
    case TIS_ENODEV:
    case TIS_EBUSY:     return TSS2_TCTI_RC_NO_CONNECTION;
    default:            return TSS2_TCTI_RC_IO_ERROR;
    }
}

/* Finds `key` in the config string and parses the number after '=' or ':'. */
static int config_number(const char *conf, const char *key, uint64_t *out)
{
    size_t klen = strlen(key);
    const char *p = conf;

    while ((p = strstr(p, key)) != NULL) {
        const char *q = p + klen;
        int boundary_ok = (p == conf) || !isalnum((unsigned char)p[-1]);
        while (*q == '"' || *q == ' ')
            q++;
        if (boundary_ok && (*q == '=' || *q == ':')) {
            char *end;
            q++;
            while (*q == ' ' || *q == '"')
                q++;
            unsigned long long v = strtoull(q, &end, 0);
            if (end != q) {
                *out = (uint64_t)v;
                return 1;
            }
            return -1;
        }
        p += klen;
    }
    return 0;
}

/* ---------- TCTI entry points ---------- */

static TSS2_RC tcti_tis_transmit(TSS2_TCTI_CONTEXT *tcti, size_t size, const uint8_t *command)
{
    tcti_tis_context_t *c = ctx_of(tcti);
    size_t len = 0;
    int rc;

    if (!c)
        return TSS2_TCTI_RC_BAD_CONTEXT;
    if (!command)
        return TSS2_TCTI_RC_BAD_REFERENCE;
    if (c->state != TCTI_STATE_READY)
        return TSS2_TCTI_RC_BAD_SEQUENCE;
    if (size < TPM_HEADER_SIZE || size > TPM_BUFSIZE_MAX || tis_be32(command + 2) != size)
        return TSS2_TCTI_RC_BAD_VALUE;

    /* The FIFO exchange is synchronous: run the command now, keep the response. */
    rc = tis_transmit(&c->dev, command, size, c->rsp, sizeof c->rsp, &len);
    if (rc != TIS_OK)
        return rc_from_tis(rc);
    c->rsp_len = len;
    c->state = TCTI_STATE_RECEIVE;
    return TSS2_RC_SUCCESS;
}

static TSS2_RC tcti_tis_receive(TSS2_TCTI_CONTEXT *tcti, size_t *size, uint8_t *response,
                                int32_t timeout)
{
    tcti_tis_context_t *c = ctx_of(tcti);

    (void)timeout;   /* the response is already complete when transmit returns */
    if (!c)
        return TSS2_TCTI_RC_BAD_CONTEXT;
    if (!size)
        return TSS2_TCTI_RC_BAD_REFERENCE;
    if (c->state != TCTI_STATE_RECEIVE)
        return TSS2_TCTI_RC_BAD_SEQUENCE;
    if (!response) {
        *size = c->rsp_len;            /* size query; keep the response */
        return TSS2_RC_SUCCESS;
    }
    if (*size < c->rsp_len) {
        *size = c->rsp_len;
        return TSS2_TCTI_RC_INSUFFICIENT_BUFFER;
    }
    memcpy(response, c->rsp, c->rsp_len);
    *size = c->rsp_len;
    c->rsp_len = 0;
    c->state = TCTI_STATE_READY;
    return TSS2_RC_SUCCESS;
}

static void tcti_tis_finalize(TSS2_TCTI_CONTEXT *tcti)
{
    tcti_tis_context_t *c = ctx_of(tcti);

    if (!c)
        return;
    if (c->irq.id != -1 && c->irq.started && c->irq.pid == getpid()) {
        tis_disable_interrupts(&c->dev);
        tis_irq_stop(&c->irq);               /* the thread ends before the registers go */
    }
    tis_release_locality(&c->dev);
    if (c->regs)
        munmap((void *)c->regs, TIS_MMIO_SIZE);
    c->regs = NULL;
    tis_owner_release(&c->owner);
    c->common.v1.magic = 0;
}

/* tpm2_cmd transport over the TIS core (used for the platform lock-down). */
static long tis_xfer(void *ctx, const uint8_t *cmd, size_t len, uint8_t *rsp, size_t cap)
{
    size_t n = 0;
    return tis_transmit(&((tcti_tis_context_t *)ctx)->dev, cmd, len, rsp, cap, &n) == TIS_OK ? (long)n : -1;
}

static TSS2_RC tcti_tis_cancel(TSS2_TCTI_CONTEXT *tcti)
{
    tcti_tis_context_t *c = ctx_of(tcti);

    if (!c)
        return TSS2_TCTI_RC_BAD_CONTEXT;
    /* Commands complete inside transmit, so there is never one in flight to cancel. */
    return TSS2_TCTI_RC_NOT_IMPLEMENTED;
}

static TSS2_RC tcti_tis_get_poll_handles(TSS2_TCTI_CONTEXT *tcti, TSS2_TCTI_POLL_HANDLE *handles,
                                         size_t *num_handles)
{
    (void)handles;
    if (!ctx_of(tcti))
        return TSS2_TCTI_RC_BAD_CONTEXT;
    if (!num_handles)
        return TSS2_TCTI_RC_BAD_REFERENCE;
    *num_handles = 0;                  /* memory mapped: nothing to poll */
    return TSS2_RC_SUCCESS;
}

static TSS2_RC tcti_tis_set_locality(TSS2_TCTI_CONTEXT *tcti, uint8_t locality)
{
    tcti_tis_context_t *c = ctx_of(tcti);

    if (!c)
        return TSS2_TCTI_RC_BAD_CONTEXT;
    if (c->state != TCTI_STATE_READY)
        return TSS2_TCTI_RC_BAD_SEQUENCE;
    if (locality > 4)
        return TSS2_TCTI_RC_BAD_VALUE;
    tis_release_locality(&c->dev);
    c->dev.locality = locality;
    c->dev.loc_base = (uint32_t)locality * TIS_LOCALITY_STRIDE;
    return TSS2_RC_SUCCESS;
}

static TSS2_RC tcti_tis_make_sticky(TSS2_TCTI_CONTEXT *tcti, TPM2_HANDLE *handle, uint8_t sticky)
{
    (void)handle;
    (void)sticky;
    return ctx_of(tcti) ? TSS2_TCTI_RC_NOT_IMPLEMENTED : TSS2_TCTI_RC_BAD_CONTEXT;
}

TSS2_RC Tss2_Tcti_Tis_Init(TSS2_TCTI_CONTEXT *tcti, size_t *size, const char *config)
{
    tcti_tis_context_t *c = (tcti_tis_context_t *)tcti;
    uint64_t base = TIS_BASE_ADDRESS, loc = 0, startup = 1, irq = 0;
    int rc, have_irq = 0;

    if (!size)
        return TSS2_TCTI_RC_BAD_VALUE;
    if (!tcti) {
        *size = sizeof(tcti_tis_context_t);
        return TSS2_RC_SUCCESS;
    }
    if (*size < sizeof(tcti_tis_context_t))
        return TSS2_TCTI_RC_INSUFFICIENT_BUFFER;

    if (config && *config) {
        if (config_number(config, "base", &base) < 0 ||
            config_number(config, "locality", &loc) < 0 || loc > 4 ||
            config_number(config, "startup", &startup) < 0)
            return TSS2_TCTI_RC_BAD_VALUE;
        have_irq = config_number(config, "irq", &irq);
        if (have_irq < 0 || irq > 1023)
            return TSS2_TCTI_RC_BAD_VALUE;
    }

    memset(c, 0, sizeof *c);
    c->base = base;
    if (tis_owner_claim(&c->owner, base, NULL) != 0)
        return TSS2_TCTI_RC_IO_ERROR;        /* another driver is using this TPM */
    c->regs = mmap_device_memory(NULL, TIS_MMIO_SIZE, PROT_READ | PROT_WRITE | PROT_NOCACHE,
                                 0, base);
    if (c->regs == MAP_FAILED) {
        c->regs = NULL;
        tis_owner_release(&c->owner);
        return TSS2_TCTI_RC_NOT_PERMITTED;   /* usually: missing mem_phys ability */
    }

    c->hal = (tis_hal_t){ c, hw_rd8, hw_rd32, hw_wr8, hw_wr32, hw_now, hw_sleep, NULL };
    rc = tis_init(&c->dev, &c->hal, (int)loc);
    if (rc != TIS_OK) {
        munmap((void *)c->regs, TIS_MMIO_SIZE);
        tis_owner_release(&c->owner);
        c->regs = NULL;
        return rc_from_tis(rc);
    }

    if (startup) {
        static const uint8_t su[] = { 0x80,0x01, 0,0,0,0x0C, 0,0,0x01,0x44, 0x00,0x00 };
        uint8_t r[16];
        size_t rl = 0;
        rc = tis_transmit(&c->dev, su, sizeof su, r, sizeof r, &rl);
        if (rc != TIS_OK || rl < TPM_HEADER_SIZE ||
            (tis_be32(r + 6) != 0 && tis_be32(r + 6) != 0x100)) {
            munmap((void *)c->regs, TIS_MMIO_SIZE);
            tis_owner_release(&c->owner);
            c->regs = NULL;
            return rc != TIS_OK ? rc_from_tis(rc) : TSS2_TCTI_RC_IO_ERROR;
        }
        if (tis_be32(r + 6) == 0) {
            /* We started the TPM, so no firmware set a platform password. */
            tpm2_conn_t conn = { tis_xfer, c };
            if (tpm2_lock_platform(&conn) != 0) {
                munmap((void *)c->regs, TIS_MMIO_SIZE);
                tis_owner_release(&c->owner);
                c->regs = NULL;
                return TSS2_TCTI_RC_IO_ERROR;
            }
        }
    }

    if (have_irq > 0)
        use_interrupt(c, (int)irq);

    c->common.v1.magic = TCTI_TIS_MAGIC;
    c->common.v1.version = TCTI_TIS_VERSION;
    c->common.v1.transmit = tcti_tis_transmit;
    c->common.v1.receive = tcti_tis_receive;
    c->common.v1.finalize = tcti_tis_finalize;
    c->common.v1.cancel = tcti_tis_cancel;
    c->common.v1.getPollHandles = tcti_tis_get_poll_handles;
    c->common.v1.setLocality = tcti_tis_set_locality;
    c->common.makeSticky = tcti_tis_make_sticky;
    c->state = TCTI_STATE_READY;
    return TSS2_RC_SUCCESS;
}

static const TSS2_TCTI_INFO tcti_tis_info = {
    .version = TCTI_TIS_VERSION,
    .name = "tcti-tis",
    .description = "TPM 2.0 TIS/FIFO (memory-mapped) TCTI for QNX OS 8.0 - Anchor",
    .config_help = "base=<physical address, default 0xFED40000>,locality=<0-4, default 0>,"
                   "startup=<0|1, default 1>,irq=<interrupt number, default: poll>",
    .init = Tss2_Tcti_Tis_Init,
};

const TSS2_TCTI_INFO *Tss2_Tcti_Info(void)
{
    return &tcti_tis_info;
}
