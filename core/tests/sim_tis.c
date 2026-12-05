/*
 * Register-level TIS FIFO simulator. See sim_tis.h.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "sim_tis.h"

#include <string.h>

#define TPM_RC_CANCELED 0x0909u

void sim_init(sim_tis_t *s, sim_process_fn fn, void *user)
{
    memset(s, 0, sizeof(*s));
    s->burst = 64;
    s->process = fn;
    s->user = user;
    s->state = SIM_IDLE;
}

static void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}

/* Latches an interrupt event in TPM_INT_STATUS (delivered if enabled). */
static void raise_event(sim_tis_t *s, uint32_t ev)
{
    s->int_status |= ev;
}

static void to_ready(sim_tis_t *s)
{
    raise_event(s, TIS_INT_COMMAND_READY);
    s->state = SIM_READY;
    s->cmd_len = 0;
    s->rsp_len = 0;
    s->rsp_off = 0;
}

static size_t expected_cmd_len(const sim_tis_t *s)
{
    if (s->cmd_len < 6)
        return 0;   /* size field not seen yet */
    return tis_be32(s->cmd + 2);
}

static int expecting(const sim_tis_t *s)
{
    if (s->f.expect_drops_at > 0 && s->cmd_len >= (size_t)s->f.expect_drops_at)
        return 0;
    if (s->f.expect_more)
        return 1;
    size_t exp = expected_cmd_len(s);
    return exp == 0 || s->cmd_len < exp;
}

static void maybe_finish(sim_tis_t *s)
{
    if (s->state == SIM_EXECUTION && !s->f.never_complete &&
        s->clock_us >= s->done_at_us) {
        s->state = SIM_COMPLETION;
        raise_event(s, TIS_INT_DATA_AVAIL | TIS_INT_STS_VALID);
    }
}

static uint32_t burst_now(sim_tis_t *s)
{
    if (s->zero_polls_left) {
        s->zero_polls_left--;
        return 0;
    }
    return s->burst;
}

static uint32_t read_sts(sim_tis_t *s)
{
    uint32_t sts;

    if (!s->active)
        return 0xFFFFFFFFu;
    maybe_finish(s);
    sts = TIS_STS_VALID | TIS_STS_SELFTEST_DONE;
    sts |= (s->f.tpm12_family || s->f.no_family_bits) ? 0 : TIS_STS_FAMILY_TPM2;
    switch (s->state) {
    case SIM_IDLE:
        if (s->f.burst_in_idle)
            sts |= burst_now(s) << TIS_STS_BURST_SHIFT;
        break;
    case SIM_READY:
        sts |= TIS_STS_COMMAND_READY;
        sts |= burst_now(s) << TIS_STS_BURST_SHIFT;
        sts |= TIS_STS_EXPECT;
        break;
    case SIM_RECEPTION:
        if (expecting(s))
            sts |= TIS_STS_EXPECT;
        sts |= burst_now(s) << TIS_STS_BURST_SHIFT;
        break;
    case SIM_EXECUTION:
        break;
    case SIM_COMPLETION:
        if (s->rsp_off < s->rsp_len) {
            sts |= TIS_STS_DATA_AVAIL;
            sts |= burst_now(s) << TIS_STS_BURST_SHIFT;
        }
        break;
    }
    return sts;
}

static uint32_t sim_read32(void *ctx, uint32_t off)
{
    sim_tis_t *s = ctx;

    if (off >= TIS_LOCALITY_STRIDE && off < TIS_MMIO_SIZE)
        return 0xFFFFFFFFu;            /* only locality 0 is modelled */
    switch (off) {
    case TIS_REG_DID_VID:
        return s->f.no_device ? 0xFFFFFFFFu : 0x00011014u;
    case TIS_REG_INTERFACE_ID:
        return s->f.crb_interface ? 0x00000001u : 0x00002100u;
    case TIS_REG_STS:
        return read_sts(s);
    case TIS_REG_INTF_CAPS:
        return 0x000006FFu;
    case TIS_REG_INT_ENABLE:
        return s->int_enable;
    case TIS_REG_INT_STATUS:
        return s->int_status;
    default:
        return 0;
    }
}

static uint8_t sim_read8(void *ctx, uint32_t off)
{
    sim_tis_t *s = ctx;

    if (s->f.no_device)
        return 0xFFu;
    switch (off) {
    case TIS_REG_ACCESS:
        return (uint8_t)(TIS_ACCESS_VALID | (s->active ? TIS_ACCESS_ACTIVE_LOCALITY : 0));
    case TIS_REG_RID:
        return 0x01;
    case TIS_REG_DATA_FIFO:
        if (!s->active)
            return 0xFFu;
        maybe_finish(s);
        if (s->state == SIM_COMPLETION && s->rsp_off < s->rsp_len)
            return s->rsp[s->rsp_off++];
        return 0xFFu;
    case TIS_REG_STS:
        return (uint8_t)read_sts(s);
    default:
        return 0;
    }
}

static void start_command(sim_tis_t *s)
{
    s->commands_run++;
    if (s->f.tpm12_family) {
        /* A TPM 1.2 rejects a TPM 2.0 command with a 1.2 tag and TPM_BADTAG. */
        s->rsp[0] = 0x00; s->rsp[1] = 0xC4;
        put_be32(s->rsp + 2, TPM_HEADER_SIZE);
        put_be32(s->rsp + 6, 0x1E);
        s->rsp_len = TPM_HEADER_SIZE;
        s->rsp_off = 0;
        s->state = SIM_EXECUTION;
        s->done_at_us = s->clock_us;
        return;
    }
    s->rsp_len = s->process(s->user, s->cmd, s->cmd_len, s->rsp, TPM_BUFSIZE_MAX);
    if (s->f.extra_bytes > 0) {
        memset(s->rsp + s->rsp_len, 0xEE, (size_t)s->f.extra_bytes);
        s->rsp_len += (size_t)s->f.extra_bytes;
    }
    s->rsp_off = 0;
    s->state = SIM_EXECUTION;
    s->done_at_us = s->clock_us + s->f.exec_delay_us;
}

static void write_sts(sim_tis_t *s, uint32_t v)
{
    if (!s->active)
        return;
    if (v & TIS_STS_COMMAND_CANCEL) {
        if (s->state == SIM_EXECUTION) {
            s->cancels++;
            /* A canceled command completes with TPM_RC_CANCELED. */
            s->rsp[0] = 0x80; s->rsp[1] = 0x01;
            put_be32(s->rsp + 2, TPM_HEADER_SIZE);
            put_be32(s->rsp + 6, TPM_RC_CANCELED);
            s->rsp_len = TPM_HEADER_SIZE;
            s->rsp_off = 0;
            s->state = SIM_COMPLETION;
        }
        return;
    }
    if (v & TIS_STS_COMMAND_READY) {
        if (s->f.never_ready)
            return;
        if (s->state == SIM_RECEPTION || s->state == SIM_COMPLETION)
            s->aborts++;
        to_ready(s);
        return;
    }
    if (v & TIS_STS_GO) {
        if (s->state == SIM_RECEPTION && s->cmd_len == expected_cmd_len(s))
            start_command(s);
        return;
    }
}

static void sim_write8(void *ctx, uint32_t off, uint8_t v)
{
    sim_tis_t *s = ctx;

    switch (off) {
    case TIS_REG_ACCESS:
        if (v & TIS_ACCESS_ACTIVE_LOCALITY) {
            s->active = 0;
        } else if (v & TIS_ACCESS_REQUEST_USE) {
            if (!s->f.deny_locality) {
                s->active = 1;
                raise_event(s, TIS_INT_LOCALITY_CHANGE);
            }
        }
        break;
    case TIS_REG_STS:
        write_sts(s, v);
        break;
    case TIS_REG_DATA_FIFO:
        s->fifo_writes++;
        if (!s->active)
            break;
        if (s->state == SIM_READY)
            s->state = SIM_RECEPTION;
        if (s->state == SIM_RECEPTION && s->cmd_len < sizeof(s->cmd))
            s->cmd[s->cmd_len++] = v;
        break;
    default:
        break;
    }
}

static void sim_write32(void *ctx, uint32_t off, uint32_t v)
{
    sim_tis_t *s = ctx;

    if (off == TIS_REG_STS)
        write_sts(s, v);
    else if (off == TIS_REG_ACCESS)
        sim_write8(ctx, off, (uint8_t)v);
    else if (off == TIS_REG_INT_ENABLE)
        s->int_enable = v;
    else if (off == TIS_REG_INT_STATUS)
        s->int_status &= ~v;               /* write 1 to clear */
}

static uint32_t deliverable(const sim_tis_t *s)
{
    if (!(s->int_enable & TIS_INT_GLOBAL_ENABLE) || s->f.lost_irqs)
        return 0;
    return s->int_status & s->int_enable & TIS_INT_ALL;
}

/*
 * The OS side of an interrupt: waits in virtual time until an enabled event
 * is pending (a running command completes at done_at_us), clears it in
 * TPM_INT_STATUS as an interrupt handler would, and reports it.
 */
static int sim_wait_event(void *ctx, uint32_t max_us)
{
    sim_tis_t *s = ctx;
    uint64_t deadline = s->clock_us + max_us;

    maybe_finish(s);
    if (!deliverable(s) && s->state == SIM_EXECUTION && !s->f.never_complete &&
        s->done_at_us <= deadline && !s->f.lost_irqs) {
        s->clock_us = s->done_at_us;
        maybe_finish(s);
    }
    if (deliverable(s)) {
        s->int_status &= ~deliverable(s);
        s->irqs++;
        return 1;
    }
    s->clock_us = deadline;
    s->irq_timeouts++;
    return 0;
}

void sim_enable_irq(sim_tis_t *s, tis_hal_t *hal)
{
    (void)s;
    hal->wait_event = sim_wait_event;
}

static uint64_t sim_now(void *ctx)
{
    return ((sim_tis_t *)ctx)->clock_us;
}

static void sim_sleep(void *ctx, uint32_t us)
{
    sim_tis_t *s = ctx;
    s->clock_us += us ? us : 1;
    s->sleeps++;
}

void sim_hal(sim_tis_t *s, tis_hal_t *hal)
{
    hal->ctx = s;
    hal->read8 = sim_read8;
    hal->read32 = sim_read32;
    hal->write8 = sim_write8;
    hal->write32 = sim_write32;
    hal->now_us = sim_now;
    hal->sleep_us = sim_sleep;
    s->zero_polls_left = s->f.burst_zero_polls;
}
