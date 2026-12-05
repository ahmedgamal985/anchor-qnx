/*
 * Anchor - portable TPM 2.0 TIS (FIFO) protocol core.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "tis_core.h"

#include <string.h>

#define REG(d, r) ((d)->loc_base + (r))

static uint8_t rd8(const tis_dev_t *d, uint32_t r)
{
    return d->hal->read8(d->hal->ctx, REG(d, r));
}

static uint32_t rd32(const tis_dev_t *d, uint32_t r)
{
    return d->hal->read32(d->hal->ctx, REG(d, r));
}

static void wr8(const tis_dev_t *d, uint32_t r, uint8_t v)
{
    d->hal->write8(d->hal->ctx, REG(d, r), v);
}

static void wr32(const tis_dev_t *d, uint32_t r, uint32_t v)
{
    d->hal->write32(d->hal->ctx, REG(d, r), v);
}

static uint64_t now_us(const tis_dev_t *d)
{
    return d->hal->now_us(d->hal->ctx);
}

static void pause_us(const tis_dev_t *d, uint32_t us)
{
    d->hal->sleep_us(d->hal->ctx, us);
}

/*
 * One idle step of a wait loop that started at `start` and may last
 * timeout_us: blocks on the TPM's interrupt in interrupt mode, else sleeps
 * poll_us. (The wait functions take a const device; the interrupt counter is
 * statistics only.)
 */
static void idle(const tis_dev_t *d, uint64_t start, uint32_t timeout_us)
{
    if (d->irq_mode) {
        uint64_t spent = now_us(d) - start;
        uint64_t left = spent < timeout_us ? timeout_us - spent : 0;
        uint32_t slice = left < TIS_IRQ_SLICE_US ? (uint32_t)left : TIS_IRQ_SLICE_US;
        if (slice == 0)
            return;
        if (d->hal->wait_event(d->hal->ctx, slice))
            ((tis_dev_t *)d)->irq_waits++;
        return;
    }
    pause_us(d, d->poll_us);
}

void tis_default_timeouts(tis_timeouts_t *to)
{
    to->a_us = 750000u;          /* TIMEOUT_A */
    to->b_us = 2000000u;         /* TIMEOUT_B */
    to->c_us = 750000u;          /* TIMEOUT_C */
    to->d_us = 750000u;          /* TIMEOUT_D */
    to->duration_us = 120000000u; /* longest TPM 2.0 command (key generation) */
}

/* Waits until (STS & mask) == want. An all-ones read means "not valid yet". */
static int wait_sts(const tis_dev_t *d, uint32_t mask, uint32_t want,
                    uint32_t timeout_us, uint32_t *sts_out)
{
    const uint64_t start = now_us(d);
    for (;;) {
        uint32_t sts = rd32(d, TIS_REG_STS);
        if (sts != 0xFFFFFFFFu && (sts & mask) == want) {
            if (sts_out)
                *sts_out = sts;
            return TIS_OK;
        }
        if (now_us(d) - start >= timeout_us)
            return TIS_ETIMEDOUT;
        idle(d, start, timeout_us);
    }
}

static int wait_access(const tis_dev_t *d, uint8_t mask, uint8_t want,
                       uint32_t timeout_us)
{
    const uint64_t start = now_us(d);
    for (;;) {
        uint8_t acc = rd8(d, TIS_REG_ACCESS);
        if (acc != 0xFFu && (acc & mask) == want)
            return TIS_OK;
        if (now_us(d) - start >= timeout_us)
            return TIS_ETIMEDOUT;
        idle(d, start, timeout_us);
    }
}

/* Waits for a non-zero burst count (how many FIFO bytes can move now). */
static int get_burst(const tis_dev_t *d, uint32_t *burst)
{
    const uint64_t start = now_us(d);
    for (;;) {
        uint32_t sts = rd32(d, TIS_REG_STS);
        if (sts != 0xFFFFFFFFu) {
            uint32_t b = (sts & TIS_STS_BURST_MASK) >> TIS_STS_BURST_SHIFT;
            if (b != 0) {
                *burst = b;
                return TIS_OK;
            }
        }
        if (now_us(d) - start >= d->to.d_us)
            return TIS_ETIMEDOUT;
        idle(d, start, d->to.d_us);
    }
}

static int hal_ok(const tis_hal_t *hal)
{
    return hal && hal->read8 && hal->read32 && hal->write8 && hal->write32 &&
           hal->now_us && hal->sleep_us;
}

int tis_request_locality(tis_dev_t *dev)
{
    const uint8_t both = TIS_ACCESS_ACTIVE_LOCALITY | TIS_ACCESS_VALID;

    if (!dev || !dev->hal)
        return TIS_EINVAL;
    if (dev->has_locality)
        return TIS_OK;
    if ((rd8(dev, TIS_REG_ACCESS) & both) == both) {
        dev->has_locality = 1;
        return TIS_OK;
    }
    wr8(dev, TIS_REG_ACCESS, TIS_ACCESS_REQUEST_USE);
    if (wait_access(dev, both, both, dev->to.a_us) != TIS_OK)
        return TIS_EBUSY;
    dev->has_locality = 1;
    return TIS_OK;
}

void tis_release_locality(tis_dev_t *dev)
{
    if (!dev || !dev->hal || !dev->has_locality)
        return;
    /* Writing 1 to activeLocality relinquishes it. */
    wr8(dev, TIS_REG_ACCESS, TIS_ACCESS_ACTIVE_LOCALITY);
    dev->has_locality = 0;
}

/* Sends TPM2_GetCapability(TPM_PROPERTIES, TPM_PT_MANUFACTURER) and checks the reply is TPM 2.0. */
static int probe_tpm2(tis_dev_t *dev)
{
    static const uint8_t cmd[22] = {
        0x80, 0x01, 0x00, 0x00, 0x00, 0x16, 0x00, 0x00, 0x01, 0x7A,
        0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x01, 0x05, 0x00, 0x00, 0x00, 0x01 };
    uint8_t rsp[64];
    size_t len = 0;
    int rc = tis_transmit(dev, cmd, sizeof cmd, rsp, sizeof rsp, &len);

    if (rc == TIS_ENOSPC || rc == TIS_EPROTO)
        return TIS_ENODEV;   /* answered, but not like a TPM 2.0 */
    if (rc != TIS_OK)
        return rc == TIS_EBUSY ? rc : TIS_ENODEV;
    if (rsp[0] != 0x80 || (rsp[1] != 0x01 && rsp[1] != 0x02))
        return TIS_ENODEV;   /* TPM 1.2 tags are 0x00C4/0x00C5/0x00C6 */
    return TIS_OK;
}

int tis_init(tis_dev_t *dev, const tis_hal_t *hal, int locality)
{
    uint32_t sts;
    int rc;

    if (!dev || !hal_ok(hal) || locality < 0 || locality > 4)
        return TIS_EINVAL;

    memset(dev, 0, sizeof(*dev));
    dev->hal = hal;
    dev->locality = locality;
    dev->loc_base = (uint32_t)locality * TIS_LOCALITY_STRIDE;
    dev->poll_us = 100;
    tis_default_timeouts(&dev->to);

    dev->did_vid = rd32(dev, TIS_REG_DID_VID);
    if (dev->did_vid == 0xFFFFFFFFu || dev->did_vid == 0)
        return TIS_ENODEV;
    if (wait_access(dev, TIS_ACCESS_VALID, TIS_ACCESS_VALID, dev->to.a_us) != TIS_OK)
        return TIS_ENODEV;

    dev->interface_id = rd32(dev, TIS_REG_INTERFACE_ID);
    if ((dev->interface_id & 0xFu) == 0x1u)   /* CRB interface: not handled here */
        return TIS_ENODEV;
    dev->rid = rd8(dev, TIS_REG_RID);

    /*
     * TPM 2.0 or not? The STS family bits say so when the TPM reports them, but
     * an idle TPM may not have stsValid set yet, and family 00 also means
     * "TPM 1.2". So when the bits do not say TPM 2.0, ask the TPM itself:
     * a TPM 2.0 answers TPM2_GetCapability with a 0x8001 tag, a TPM 1.2 does not.
     */
    rc = tis_request_locality(dev);
    if (rc != TIS_OK)
        return rc;
    sts = rd32(dev, TIS_REG_STS);
    tis_release_locality(dev);
    if (sts != 0xFFFFFFFFu && (sts & TIS_STS_FAMILY_MASK) == TIS_STS_FAMILY_TPM2)
        return TIS_OK;
    return probe_tpm2(dev);
}

int tis_enable_interrupts(tis_dev_t *dev)
{
    if (!dev || !dev->hal || !dev->hal->wait_event)
        return TIS_EINVAL;
    wr32(dev, TIS_REG_INT_STATUS, TIS_INT_ALL);           /* clear stale events */
    wr32(dev, TIS_REG_INT_ENABLE, TIS_INT_GLOBAL_ENABLE | TIS_INT_ALL);
    dev->irq_mode = 1;
    return TIS_OK;
}

void tis_disable_interrupts(tis_dev_t *dev)
{
    if (!dev || !dev->hal)
        return;
    wr32(dev, TIS_REG_INT_ENABLE, 0);
    wr32(dev, TIS_REG_INT_STATUS, TIS_INT_ALL);
    dev->irq_mode = 0;
}

/* Puts the TPM in the Ready state; discards any pending response. */
static int go_ready(const tis_dev_t *d)
{
    uint32_t sts = rd32(d, TIS_REG_STS);
    if (sts != 0xFFFFFFFFu && (sts & TIS_STS_COMMAND_READY))
        return TIS_OK;
    wr8(d, TIS_REG_STS, (uint8_t)TIS_STS_COMMAND_READY);
    return wait_sts(d, TIS_STS_COMMAND_READY, TIS_STS_COMMAND_READY, d->to.b_us, NULL);
}

static void abort_to_ready(const tis_dev_t *d)
{
    wr8(d, TIS_REG_STS, (uint8_t)TIS_STS_COMMAND_READY);
    (void)wait_sts(d, TIS_STS_COMMAND_READY, TIS_STS_COMMAND_READY, d->to.b_us, NULL);
}

static int send_data(const tis_dev_t *d, const uint8_t *buf, size_t len)
{
    size_t count = 0;
    uint32_t sts, burst;
    int rc;

    /* All bytes but the last: the TPM must keep asking for more (Expect = 1). */
    while (count < len - 1) {
        rc = get_burst(d, &burst);
        if (rc != TIS_OK)
            return rc;
        size_t n = len - 1 - count;
        if (n > burst)
            n = burst;
        while (n--)
            wr8(d, TIS_REG_DATA_FIFO, buf[count++]);
        rc = wait_sts(d, TIS_STS_VALID, TIS_STS_VALID, d->to.c_us, &sts);
        if (rc != TIS_OK)
            return rc;
        if (!(sts & TIS_STS_EXPECT))
            return TIS_EIO;   /* TPM stopped expecting data before the end */
    }

    /* The last byte: now the TPM must be satisfied (Expect = 0). */
    wr8(d, TIS_REG_DATA_FIFO, buf[count]);
    rc = wait_sts(d, TIS_STS_VALID, TIS_STS_VALID, d->to.c_us, &sts);
    if (rc != TIS_OK)
        return rc;
    if (sts & TIS_STS_EXPECT)
        return TIS_EIO;       /* TPM wants more bytes than the header said */
    return TIS_OK;
}

static int recv_data(const tis_dev_t *d, uint8_t *buf, size_t want)
{
    const uint32_t ready = TIS_STS_DATA_AVAIL | TIS_STS_VALID;
    size_t size = 0;
    uint32_t burst;
    int rc;

    while (size < want) {
        rc = wait_sts(d, ready, ready, d->to.c_us, NULL);
        if (rc != TIS_OK)
            return rc;
        rc = get_burst(d, &burst);
        if (rc != TIS_OK)
            return rc;
        size_t n = want - size;
        if (n > burst)
            n = burst;
        while (n--)
            buf[size++] = rd8(d, TIS_REG_DATA_FIFO);
    }
    return TIS_OK;
}

int tis_cancel(tis_dev_t *dev)
{
    int rc;

    if (!dev || !dev->hal)
        return TIS_EINVAL;
    rc = tis_request_locality(dev);
    if (rc != TIS_OK)
        return rc;
    wr32(dev, TIS_REG_STS, TIS_STS_COMMAND_CANCEL);
    /* Give the TPM time to stop, then drop whatever it produced. */
    (void)wait_sts(dev, TIS_STS_DATA_AVAIL | TIS_STS_VALID,
                   TIS_STS_DATA_AVAIL | TIS_STS_VALID, dev->to.b_us, NULL);
    wr8(dev, TIS_REG_STS, (uint8_t)TIS_STS_COMMAND_READY);
    return wait_sts(dev, TIS_STS_COMMAND_READY, TIS_STS_COMMAND_READY,
                    dev->to.b_us, NULL);
}

int tis_transmit(tis_dev_t *dev,
                 const uint8_t *cmd, size_t cmd_len,
                 uint8_t *rsp, size_t rsp_cap, size_t *rsp_len)
{
    uint8_t hdr[TPM_HEADER_SIZE];
    uint32_t expected, sts;
    int rc;

    if (rsp_len)
        *rsp_len = 0;
    if (!dev || !dev->hal || !cmd || !rsp || !rsp_len)
        return TIS_EINVAL;
    if (cmd_len < TPM_HEADER_SIZE || cmd_len > TPM_BUFSIZE_MAX)
        return TIS_EPROTO;
    if (tis_be32(cmd + 2) != cmd_len)
        return TIS_EPROTO;   /* header size must match what we were given */

    rc = tis_request_locality(dev);
    if (rc != TIS_OK)
        return rc;

    rc = go_ready(dev);
    if (rc != TIS_OK)
        goto out;

    rc = send_data(dev, cmd, cmd_len);
    if (rc != TIS_OK) {
        abort_to_ready(dev);
        goto out;
    }

    wr8(dev, TIS_REG_STS, (uint8_t)TIS_STS_GO);

    rc = wait_sts(dev, TIS_STS_DATA_AVAIL | TIS_STS_VALID,
                  TIS_STS_DATA_AVAIL | TIS_STS_VALID, dev->to.duration_us, NULL);
    if (rc != TIS_OK) {
        (void)tis_cancel(dev);
        goto out;
    }

    rc = recv_data(dev, hdr, TPM_HEADER_SIZE);
    if (rc != TIS_OK) {
        abort_to_ready(dev);
        goto out;
    }
    expected = tis_be32(hdr + 2);
    if (expected < TPM_HEADER_SIZE || expected > TPM_BUFSIZE_MAX) {
        abort_to_ready(dev);
        rc = TIS_EPROTO;
        goto out;
    }
    if (expected > rsp_cap) {
        *rsp_len = expected;
        abort_to_ready(dev);
        rc = TIS_ENOSPC;
        goto out;
    }
    memcpy(rsp, hdr, TPM_HEADER_SIZE);

    rc = recv_data(dev, rsp + TPM_HEADER_SIZE, expected - TPM_HEADER_SIZE);
    if (rc != TIS_OK) {
        abort_to_ready(dev);
        goto out;
    }

    rc = wait_sts(dev, TIS_STS_VALID, TIS_STS_VALID, dev->to.c_us, &sts);
    if (rc != TIS_OK) {
        abort_to_ready(dev);
        goto out;
    }
    if (sts & TIS_STS_DATA_AVAIL) {
        abort_to_ready(dev);  /* more bytes than the header announced */
        rc = TIS_EIO;
        goto out;
    }

    /* Return to Ready; the TPM may drop the response buffer now. */
    wr8(dev, TIS_REG_STS, (uint8_t)TIS_STS_COMMAND_READY);
    *rsp_len = expected;
    rc = TIS_OK;

out:
    tis_release_locality(dev);
    return rc;
}

const char *tis_strerror(int err)
{
    switch (err) {
    case TIS_OK:        return "ok";
    case TIS_EINVAL:    return "invalid argument";
    case TIS_ENODEV:    return "no TPM 2.0 FIFO interface found";
    case TIS_ETIMEDOUT: return "TPM timed out";
    case TIS_EIO:       return "TPM broke the FIFO protocol";
    case TIS_ENOSPC:    return "response larger than buffer";
    case TIS_EPROTO:    return "malformed command or response header";
    case TIS_EBUSY:     return "locality not granted";
    default:            return "unknown error";
    }
}
