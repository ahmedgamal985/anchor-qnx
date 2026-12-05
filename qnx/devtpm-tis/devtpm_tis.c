/*
 * devtpm-tis - TPM 2.0 driver for QNX OS 8.0 (TIS/FIFO interface).
 *
 * A resource manager that serves /dev/tpm0 on top of the portable TIS core.
 * Same contract as Linux /dev/tpm0, so tpm2-tss's device TCTI works unchanged:
 *   - one open at a time (a TPM runs one command per locality),
 *   - write() sends exactly one complete command and runs it,
 *   - read() returns that command's response (partial reads allowed),
 *   - poll()/select() report input when a response is waiting.
 *
 * Default target: QEMU's tpm-tis device at 0xFED40000 (backed by swtpm).
 *
 * Usage: devtpm-tis [-b base] [-i irq] [-l locality] [-n /dev/tpm0] [-U uid[:gid]] [-S] [-v] [-f]
 *   -b  physical base address of locality 0 (default 0xFED40000)
 *   -i  the TPM's interrupt: wait for it instead of polling (attached after
 *       daemonizing, before -U drops privileges; a one-command self-test
 *       falls back to polling if no interrupt arrives)
 *   -l  locality to use, 0..4 (default 0)
 *   -n  path to register (default /dev/tpm0)
 *   -U  after start-up, run as this user with every ability denied and locked
 *   -S  do not send TPM2_Startup(CLEAR) at start
 *   -v  verbose
 *   -f  stay in the foreground (default: daemonize after the TPM answers)
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <sys/mman.h>
#include <sys/neutrino.h>
#include <sys/procmgr.h>
#include <sys/slog2.h>

#include "tis_core.h"
#include "tpm2_cmd.h"
#include "../common/tis_owner.h"
#include "../common/tis_irq.h"

#define DEFAULT_PATH "/dev/tpm0"

/* ---------- hardware access for the portable core ---------- */

static volatile uint8_t *g_regs;
static tis_owner_t g_owner;              /* one driver per TPM */

static uint8_t  hw_rd8(void *c, uint32_t o)             { (void)c; return g_regs[o]; }
static uint32_t hw_rd32(void *c, uint32_t o)            { (void)c; return *(volatile uint32_t *)(g_regs + o); }
static void     hw_wr8(void *c, uint32_t o, uint8_t v)  { (void)c; g_regs[o] = v; }
static void     hw_wr32(void *c, uint32_t o, uint32_t v){ (void)c; *(volatile uint32_t *)(g_regs + o) = v; }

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

static tis_irq_t g_irq;
static int hw_wait_event(void *c, uint32_t max_us) { (void)c; return tis_irq_wait(&g_irq, max_us); }

static tis_hal_t g_hal = { NULL, hw_rd8, hw_rd32, hw_wr8, hw_wr32, hw_now, hw_sleep, NULL };

/* ---------- device state (one opener at a time) ---------- */

typedef struct device {
    tis_dev_t       tis;
    int             opened;
    uint8_t         rsp[TPM_BUFSIZE_MAX];
    size_t          rsp_len;      /* 0 = no response waiting */
    size_t          rsp_off;
    iofunc_notify_t notify[3];    /* input, output, out-of-band */
    unsigned long   commands;
    unsigned long   errors;
} device_t;

static device_t g_dev;
static int g_verbose;

static iofunc_attr_t g_attr;
static resmgr_connect_funcs_t g_connect;
static resmgr_io_funcs_t g_io;

static void logmsg(int sev, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void logmsg(int sev, const char *fmt, ...)
{
    va_list ap;
    char buf[256];

    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    slog2c(NULL, 0, (uint8_t)sev, buf);
    if (g_verbose || sev <= SLOG2_ERROR)
        fprintf(stderr, "devtpm-tis: %s\n", buf);
}

static int tis_to_errno(int rc)
{
    switch (rc) {
    case TIS_OK:        return EOK;
    case TIS_EINVAL:    return EINVAL;
    case TIS_ENODEV:    return ENODEV;
    case TIS_ETIMEDOUT: return ETIMEDOUT;
    case TIS_EIO:       return EIO;
    case TIS_ENOSPC:    return EOVERFLOW;
    case TIS_EPROTO:    return EINVAL;
    case TIS_EBUSY:     return EBUSY;
    default:            return EIO;
    }
}

static void drop_response(void)
{
    g_dev.rsp_len = 0;
    g_dev.rsp_off = 0;
}

/* ---------- resource manager handlers ---------- */

static int tpm_open(resmgr_context_t *ctp, io_open_t *msg, RESMGR_HANDLE_T *handle, void *extra)
{
    int status;

    if (g_dev.opened)
        return EBUSY;
    status = iofunc_open_default(ctp, msg, handle, extra);
    if (status == EOK) {
        g_dev.opened = 1;
        drop_response();
    }
    return status;
}

static int tpm_close_ocb(resmgr_context_t *ctp, void *reserved, RESMGR_OCB_T *ocb)
{
    iofunc_notify_remove(ctp, g_dev.notify);
    g_dev.opened = 0;
    drop_response();
    return iofunc_close_ocb_default(ctp, reserved, ocb);
}

static int tpm_write(resmgr_context_t *ctp, io_write_t *msg, RESMGR_OCB_T *ocb)
{
    static uint8_t cmd[TPM_BUFSIZE_MAX];
    size_t nbytes, len = 0;
    int status, rc;

    if ((status = iofunc_write_verify(ctp, msg, ocb, NULL)) != EOK)
        return status;
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE)
        return ENOSYS;

    nbytes = _IO_WRITE_GET_NBYTES(msg);
    if (nbytes < TPM_HEADER_SIZE || nbytes > TPM_BUFSIZE_MAX)
        return EINVAL;
    if (g_dev.rsp_len)
        return EBUSY;           /* the previous response was never read */
    if (resmgr_msgget(ctp, cmd, nbytes, sizeof(msg->i)) != (ssize_t)nbytes)
        return EFAULT;

    rc = tis_transmit(&g_dev.tis, cmd, nbytes, g_dev.rsp, sizeof g_dev.rsp, &len);
    g_dev.commands++;
    if (rc != TIS_OK) {
        g_dev.errors++;
        logmsg(SLOG2_WARNING, "command 0x%08x failed: %s",
               (unsigned)tis_be32(cmd + 6), tis_strerror(rc));
        drop_response();
        return tis_to_errno(rc);
    }
    g_dev.rsp_len = len;
    g_dev.rsp_off = 0;
    if (g_verbose)
        logmsg(SLOG2_INFO, "cc 0x%08x -> rc 0x%08x, %zu bytes",
               (unsigned)tis_be32(cmd + 6), (unsigned)tis_be32(g_dev.rsp + 6), len);

    _IO_SET_WRITE_NBYTES(ctp, nbytes);
    if (nbytes)
        ocb->attr->flags |= IOFUNC_ATTR_MTIME | IOFUNC_ATTR_CTIME;
    iofunc_notify_trigger(g_dev.notify, 1, IOFUNC_NOTIFY_INPUT);
    return EOK;
}

static int tpm_read(resmgr_context_t *ctp, io_read_t *msg, RESMGR_OCB_T *ocb)
{
    size_t nbytes, avail, n;
    int status;

    if ((status = iofunc_read_verify(ctp, msg, ocb, NULL)) != EOK)
        return status;
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE)
        return ENOSYS;

    nbytes = _IO_READ_GET_NBYTES(msg);
    avail = g_dev.rsp_len - g_dev.rsp_off;
    n = nbytes < avail ? nbytes : avail;

    if (n == 0) {
        _IO_SET_READ_NBYTES(ctp, 0);
        return _RESMGR_NPARTS(0);
    }
    SETIOV(ctp->iov, g_dev.rsp + g_dev.rsp_off, n);
    _IO_SET_READ_NBYTES(ctp, n);
    g_dev.rsp_off += n;
    if (g_dev.rsp_off >= g_dev.rsp_len) {
        /* Fully read. The data stays valid until the reply below is sent,
         * because nothing else runs on this single-threaded server. */
        g_dev.rsp_len = 0;
        g_dev.rsp_off = 0;
    }
    ocb->attr->flags |= IOFUNC_ATTR_ATIME;
    return _RESMGR_NPARTS(1);
}

static int tpm_notify(resmgr_context_t *ctp, io_notify_t *msg, RESMGR_OCB_T *ocb)
{
    int trig = _NOTIFY_COND_OUTPUT;     /* a command can be written when idle */

    (void)ocb;
    if (g_dev.rsp_len)
        trig = _NOTIFY_COND_INPUT;      /* a response is waiting to be read */
    return iofunc_notify(ctp, msg, g_dev.notify, trig, NULL, NULL);
}

/* ---------- startup ---------- */

static void usage(void)
{
    fprintf(stderr, "usage: devtpm-tis [-b base] [-i irq] [-l locality] [-n path] [-U uid[:gid]] [-S] [-v] [-f]\n");
    exit(EXIT_FAILURE);
}

/* tpm2_cmd transport over the TIS core. */
static long dev_xfer(void *ctx, const uint8_t *cmd, size_t len, uint8_t *rsp, size_t cap)
{
    size_t n = 0;
    (void)ctx;
    return tis_transmit(&g_dev.tis, cmd, len, rsp, cap, &n) == TIS_OK ? (long)n : -1;
}

static int send_startup(void)
{
    static const uint8_t startup[] = { 0x80,0x01, 0,0,0,0x0C, 0,0,0x01,0x44, 0x00,0x00 };
    uint8_t rsp[32];
    size_t len = 0;
    int rc = tis_transmit(&g_dev.tis, startup, sizeof startup, rsp, sizeof rsp, &len);

    if (rc != TIS_OK) {
        logmsg(SLOG2_ERROR, "TPM2_Startup failed: %s", tis_strerror(rc));
        return -1;
    }
    uint32_t trc = tis_be32(rsp + 6);
    if (trc != 0 && trc != 0x100) {       /* 0x100: already started by firmware */
        logmsg(SLOG2_ERROR, "TPM2_Startup returned 0x%08x", (unsigned)trc);
        return -1;
    }
    logmsg(SLOG2_INFO, "TPM2_Startup(CLEAR): rc 0x%x", (unsigned)trc);
    if (trc == 0) {
        /* We started the TPM, so no firmware set a platform password. */
        tpm2_conn_t conn = { dev_xfer, NULL };
        long lrc = tpm2_lock_platform(&conn);
        if (lrc != 0) {
            logmsg(SLOG2_ERROR, "cannot lock the platform hierarchy: 0x%lx", lrc);
            return -1;
        }
        logmsg(SLOG2_INFO, "platform hierarchy locked with a random password");
    }
    return 0;
}


/* -i irq: interrupt-driven waits, checked with one TPM2_GetRandom. */
static void use_interrupt(int irq)
{
    static const uint8_t gr[] = { 0x80,0x01, 0,0,0,0x0C, 0,0,0x01,0x7B, 0x00,0x08 };
    uint8_t r[32];
    size_t rl = 0;
    int rc = tis_irq_start(&g_irq, irq, g_regs, &g_dev.tis);

    if (rc != 0) {
        logmsg(SLOG2_WARNING, "IRQ %d: cannot attach (%s); polling", irq, strerror(rc));
        return;
    }
    g_hal.wait_event = hw_wait_event;
    if (tis_enable_interrupts(&g_dev.tis) != TIS_OK)
        return;
    g_dev.tis.irq_waits = 0;
    if (tis_transmit(&g_dev.tis, gr, sizeof gr, r, sizeof r, &rl) == TIS_OK && g_dev.tis.irq_waits > 0) {
        logmsg(SLOG2_INFO, "interrupt driven, IRQ %d (self-test: %u interrupts for one command)",
               irq, g_dev.tis.irq_waits);
        return;
    }
    tis_disable_interrupts(&g_dev.tis);
    tis_irq_stop(&g_irq);
    logmsg(SLOG2_WARNING, "IRQ %d: no interrupt in the self-test; polling", irq);
}

/*
 * -U uid[:gid]: once the registers are mapped and the path is attached, the
 * driver needs no privilege at all. Switch to the given user, then deny and
 * lock every ability in both domains, so a compromised driver can neither map
 * other physical memory nor regain root.
 */
static int drop_privileges(const char *spec)
{
    char *end;
    unsigned long uid = strtoul(spec, &end, 10), gid = uid;

    if (end == spec || (*end && *end != ':'))
        return -1;
    if (*end == ':') {
        const char *g = end + 1;
        gid = strtoul(g, &end, 10);
        if (end == g || *end)
            return -1;
    }
    if (uid == 0 || setgroups(0, NULL) != 0 || setgid((gid_t)gid) != 0 || setuid((uid_t)uid) != 0)
        return -1;
    if (procmgr_ability(0, PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY |
                           PROCMGR_AOP_LOCK | PROCMGR_AID_EOL) != EOK)
        return -1;
    logmsg(SLOG2_INFO, "running as uid %lu gid %lu with all abilities denied and locked", uid, gid);
    return 0;
}

int main(int argc, char **argv)
{
    uint64_t base = TIS_BASE_ADDRESS;
    const char *path = DEFAULT_PATH, *drop_to = NULL;
    int locality = 0, skip_startup = 0, foreground = 0, irq = -1, opt, rc;
    resmgr_attr_t rattr;
    dispatch_t *dpp;
    dispatch_context_t *ctp;

    while ((opt = getopt(argc, argv, "b:i:l:n:U:Svf")) != -1) {
        switch (opt) {
        case 'b': base = strtoull(optarg, NULL, 0); break;
        case 'i': irq = atoi(optarg); break;
        case 'l': locality = atoi(optarg); break;
        case 'n': path = optarg; break;
        case 'U': drop_to = optarg; break;
        case 'S': skip_startup = 1; break;
        case 'v': g_verbose = 1; break;
        case 'f': foreground = 1; break;
        default:  usage();
        }
    }

    long other = 0;
    if (tis_owner_claim(&g_owner, base, &other) != 0) {
        logmsg(SLOG2_ERROR, "the TPM at 0x%llx is already driven by process %ld",
               (unsigned long long)base, other);
        return EXIT_FAILURE;
    }
    g_regs = mmap_device_memory(NULL, TIS_MMIO_SIZE, PROT_READ | PROT_WRITE | PROT_NOCACHE,
                                0, base);
    if (g_regs == MAP_FAILED) {
        logmsg(SLOG2_ERROR, "mmap_device_memory(0x%llx): %s",
               (unsigned long long)base, strerror(errno));
        return EXIT_FAILURE;
    }

    rc = tis_init(&g_dev.tis, &g_hal, locality);
    if (rc != TIS_OK) {
        logmsg(SLOG2_ERROR, "no TPM 2.0 at 0x%llx locality %d: %s",
               (unsigned long long)base, locality, tis_strerror(rc));
        return EXIT_FAILURE;
    }
    logmsg(SLOG2_INFO, "TPM 2.0 found: DID_VID 0x%08x RID 0x%02x",
           (unsigned)g_dev.tis.did_vid, g_dev.tis.rid);
    if (!skip_startup && send_startup() != 0)
        return EXIT_FAILURE;

    dpp = dispatch_create_channel(-1, DISPATCH_FLAG_NOLOCK);
    if (!dpp) {
        logmsg(SLOG2_ERROR, "dispatch_create_channel: %s", strerror(errno));
        return EXIT_FAILURE;
    }

    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &g_connect, _RESMGR_IO_NFUNCS, &g_io);
    g_connect.open = tpm_open;
    g_io.read = tpm_read;
    g_io.write = tpm_write;
    g_io.notify = tpm_notify;
    g_io.close_ocb = tpm_close_ocb;

    iofunc_attr_init(&g_attr, S_IFCHR | 0660, NULL, NULL);
    IOFUNC_NOTIFY_INIT(g_dev.notify);

    memset(&rattr, 0, sizeof rattr);
    rattr.nparts_max = 1;
    rattr.msg_max_size = sizeof(io_write_t) + TPM_BUFSIZE_MAX;

    if (resmgr_attach(dpp, &rattr, path, _FTYPE_ANY, 0, &g_connect, &g_io, &g_attr) == -1) {
        logmsg(SLOG2_ERROR, "resmgr_attach(%s): %s", path, strerror(errno));
        return EXIT_FAILURE;
    }
    logmsg(SLOG2_INFO, "serving %s", path);

    if (!foreground && procmgr_daemon(EXIT_SUCCESS, PROCMGR_DAEMON_NOCLOSE) == -1) {
        logmsg(SLOG2_ERROR, "procmgr_daemon: %s", strerror(errno));
        return EXIT_FAILURE;
    }
    tis_owner_update(&g_owner);              /* the daemon is the owner now */
    if (irq >= 0)
        use_interrupt(irq);                  /* in the daemon, while it may still attach */
    if (drop_to && drop_privileges(drop_to) != 0) {
        logmsg(SLOG2_ERROR, "cannot drop privileges to %s: %s", drop_to, strerror(errno));
        return EXIT_FAILURE;
    }

    ctp = dispatch_context_alloc(dpp);
    for (;;) {
        ctp = dispatch_block(ctp);
        if (!ctp) {
            logmsg(SLOG2_ERROR, "dispatch_block: %s", strerror(errno));
            return EXIT_FAILURE;
        }
        dispatch_handler(ctp);
    }
}
