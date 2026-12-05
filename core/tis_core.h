/*
 * Anchor - portable TPM 2.0 TIS (FIFO) protocol core.
 *
 * Implements the FIFO interface of the TCG PC Client Platform TPM Profile (PTP)
 * specification for TPM 2.0. No OS calls: the caller provides register access,
 * a monotonic clock and a sleep through tis_hal_t.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef ANCHOR_TIS_CORE_H
#define ANCHOR_TIS_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Default physical base of locality 0 on PC platforms (and in QEMU tpm-tis). */
#define TIS_BASE_ADDRESS     0xFED40000u
#define TIS_LOCALITY_STRIDE  0x1000u
#define TIS_MMIO_SIZE        0x5000u   /* localities 0..4 */

/* Register offsets within one locality. */
#define TIS_REG_ACCESS        0x0000u  /* 8-bit  */
#define TIS_REG_INT_ENABLE    0x0008u  /* 32-bit */
#define TIS_REG_INT_VECTOR    0x000Cu  /* 8-bit  */
#define TIS_REG_INT_STATUS    0x0010u  /* 32-bit */
#define TIS_REG_INTF_CAPS     0x0014u  /* 32-bit */
#define TIS_REG_STS           0x0018u  /* 32-bit */
#define TIS_REG_DATA_FIFO     0x0024u  /* 8-bit access used here */
#define TIS_REG_INTERFACE_ID  0x0030u  /* 32-bit */
#define TIS_REG_DID_VID       0x0F00u  /* 32-bit */
#define TIS_REG_RID           0x0F04u  /* 8-bit  */

/* TPM_ACCESS bits. */
#define TIS_ACCESS_ESTABLISHMENT   0x01u
#define TIS_ACCESS_REQUEST_USE     0x02u
#define TIS_ACCESS_PENDING_REQUEST 0x04u
#define TIS_ACCESS_SEIZE           0x08u
#define TIS_ACCESS_BEEN_SEIZED     0x10u
#define TIS_ACCESS_ACTIVE_LOCALITY 0x20u
#define TIS_ACCESS_VALID           0x80u

/* TPM_STS bits (low byte, then burst count in bits 8..23). */
#define TIS_STS_RESPONSE_RETRY  0x00000002u
#define TIS_STS_SELFTEST_DONE   0x00000004u
#define TIS_STS_EXPECT          0x00000008u
#define TIS_STS_DATA_AVAIL      0x00000010u
#define TIS_STS_GO              0x00000020u
#define TIS_STS_COMMAND_READY   0x00000040u
#define TIS_STS_VALID           0x00000080u
#define TIS_STS_BURST_SHIFT     8
#define TIS_STS_BURST_MASK      0x00FFFF00u
#define TIS_STS_COMMAND_CANCEL  0x01000000u
#define TIS_STS_FAMILY_MASK     0x0C000000u
#define TIS_STS_FAMILY_TPM2     0x04000000u

/* TPM 2.0 command/response header size and maximum buffer we accept. */
#define TPM_HEADER_SIZE   10u
#define TPM_BUFSIZE_MAX   4096u

/* Error codes (negative). */
#define TIS_OK          0
#define TIS_EINVAL     -1   /* bad argument                                  */
#define TIS_ENODEV     -2   /* no TPM at this address                        */
#define TIS_ETIMEDOUT  -3   /* the TPM did not reach the expected state      */
#define TIS_EIO        -4   /* the TPM broke the FIFO protocol               */
#define TIS_ENOSPC     -5   /* the response does not fit the caller's buffer */
#define TIS_EPROTO     -6   /* malformed command or response header          */
#define TIS_EBUSY      -7   /* locality not granted                          */

typedef struct tis_hal {
    void     *ctx;
    uint8_t  (*read8)(void *ctx, uint32_t off);
    uint32_t (*read32)(void *ctx, uint32_t off);
    void     (*write8)(void *ctx, uint32_t off, uint8_t val);
    void     (*write32)(void *ctx, uint32_t off, uint32_t val);
    uint64_t (*now_us)(void *ctx);           /* monotonic microseconds */
    void     (*sleep_us)(void *ctx, uint32_t us);
    /*
     * Optional, for interrupt-driven waits (NULL = always poll). Blocks until
     * the TPM raises an interrupt that this function has not reported before,
     * or max_us passes. Returns 1 for an interrupt, 0 for a timeout. The OS
     * side clears TPM_INT_STATUS before it reports the interrupt.
     */
    int      (*wait_event)(void *ctx, uint32_t max_us);
} tis_hal_t;

/* TPM_INT_ENABLE / TPM_INT_STATUS bits. */
#define TIS_INT_DATA_AVAIL      0x00000001u
#define TIS_INT_STS_VALID       0x00000002u
#define TIS_INT_LOCALITY_CHANGE 0x00000004u
#define TIS_INT_COMMAND_READY   0x00000080u
#define TIS_INT_GLOBAL_ENABLE   0x80000000u
#define TIS_INT_ALL  (TIS_INT_DATA_AVAIL | TIS_INT_STS_VALID | \
                      TIS_INT_LOCALITY_CHANGE | TIS_INT_COMMAND_READY)

/*
 * Longest single interrupt wait. If an interrupt is lost, a wait degrades to
 * polling at this interval instead of hanging until the TIS timeout.
 */
#define TIS_IRQ_SLICE_US  10000u

typedef struct tis_timeouts {
    uint32_t a_us;          /* locality and register validity    */
    uint32_t b_us;          /* commandReady                      */
    uint32_t c_us;          /* stsValid                          */
    uint32_t d_us;          /* burst count                       */
    uint32_t duration_us;   /* longest time a command may run    */
} tis_timeouts_t;

typedef struct tis_dev {
    const tis_hal_t *hal;
    uint32_t         loc_base;     /* offset of the active locality's registers */
    int              locality;
    int              has_locality;
    uint32_t         did_vid;
    uint8_t          rid;
    uint32_t         interface_id;
    tis_timeouts_t   to;
    uint32_t         poll_us;      /* sleep between status polls */
    int              irq_mode;     /* 1: waits block on hal->wait_event */
    uint32_t         irq_waits;    /* waits that an interrupt ended */
} tis_dev_t;

/* Fills in the TIS default timeouts (TIS 1.3 / PTP values, generous duration). */
void tis_default_timeouts(tis_timeouts_t *to);

/*
 * Probes the device at the given locality (0..4) and checks it is a TPM 2.0
 * FIFO interface. Does not request the locality.
 */
int tis_init(tis_dev_t *dev, const tis_hal_t *hal, int locality);

int tis_request_locality(tis_dev_t *dev);
void tis_release_locality(tis_dev_t *dev);

/*
 * Sends one complete TPM command and reads its response.
 * Requests the locality if needed and leaves the TPM in the idle/ready state.
 * On TIS_ENOSPC, *rsp_len holds the size the TPM reported.
 */
int tis_transmit(tis_dev_t *dev,
                 const uint8_t *cmd, size_t cmd_len,
                 uint8_t *rsp, size_t rsp_cap, size_t *rsp_len);

/*
 * Interrupt-driven waits. tis_enable_interrupts() turns on the TPM's
 * dataAvail, stsValid, localityChange and commandReady interrupts and makes
 * every wait block on hal->wait_event (each wait at most TIS_IRQ_SLICE_US, then
 * the status is read again). Returns TIS_EINVAL if the HAL has no wait_event.
 * tis_disable_interrupts() goes back to polling (for example when an interrupt
 * self-test saw no interrupt).
 */
int tis_enable_interrupts(tis_dev_t *dev);
void tis_disable_interrupts(tis_dev_t *dev);

/* Asks the TPM to abort the command in progress and returns it to ready. */
int tis_cancel(tis_dev_t *dev);

const char *tis_strerror(int err);

/* Big-endian helpers for TPM headers. */
static inline uint32_t tis_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |  (uint32_t)p[3];
}

#ifdef __cplusplus
}
#endif
#endif /* ANCHOR_TIS_CORE_H */
