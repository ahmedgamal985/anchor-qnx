/*
 * Anchor - transports to the TPM for the device-side programs.
 * SPDX-License-Identifier: Apache-2.0
 */
#define _POSIX_C_SOURCE 200809L

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>

#include "anchor_tpm.h"

static long dev_xfer(void *ctx, const uint8_t *cmd, size_t len, uint8_t *rsp, size_t cap)
{
    anchor_tpm_t *t = ctx;
    ssize_t n = write(t->fd, cmd, len);
    if (n != (ssize_t)len)
        return -1;
    n = read(t->fd, rsp, cap);
    return n < 0 ? -1 : (long)n;
}

static int read_full(int fd, uint8_t *p, size_t n)
{
    while (n) {
        ssize_t r = read(fd, p, n);
        if (r <= 0)
            return -1;
        p += r;
        n -= (size_t)r;
    }
    return 0;
}

static long tcp_xfer(void *ctx, const uint8_t *cmd, size_t len, uint8_t *rsp, size_t cap)
{
    anchor_tpm_t *t = ctx;
    uint32_t total;

    if (write(t->fd, cmd, len) != (ssize_t)len)
        return -1;
    if (cap < 10 || read_full(t->fd, rsp, 10) != 0)
        return -1;
    total = ((uint32_t)rsp[2] << 24) | ((uint32_t)rsp[3] << 16) | ((uint32_t)rsp[4] << 8) | rsp[5];
    if (total < 10 || total > cap)
        return -1;
    if (read_full(t->fd, rsp + 10, total - 10) != 0)
        return -1;
    return (long)total;
}

/*
 * TSS2 TCTI transport. Only the standard, ABI-stable parts of the TCTI
 * interface are declared here, so no TSS headers are needed to build this.
 */
typedef uint32_t tcti_rc_t;
typedef struct tcti_common {
    uint64_t  magic;
    uint32_t  version;
    tcti_rc_t (*transmit)(void *ctx, size_t size, const uint8_t *cmd);
    tcti_rc_t (*receive)(void *ctx, size_t *size, uint8_t *rsp, int32_t timeout);
    void      (*finalize)(void *ctx);
} tcti_common_t;
typedef struct tcti_info {
    uint32_t    version;
    const char *name, *description, *config_help;
    tcti_rc_t (*init)(void *ctx, size_t *size, const char *config);
} tcti_info_t;

static long tcti_xfer(void *ctx, const uint8_t *cmd, size_t len, uint8_t *rsp, size_t cap)
{
    anchor_tpm_t *t = ctx;
    tcti_common_t *tc = t->tcti;
    size_t n = cap;

    if (tc->transmit(tc, len, cmd) != 0)
        return -1;
    if (tc->receive(tc, &n, rsp, -1) != 0)
        return -1;
    return (long)n;
}

/* spec = "/path/libtcti.so[:config]" */
static int open_tcti(anchor_tpm_t *t, const char *spec, const char *prog)
{
    char path[512];
    const char *colon = strchr(spec, ':');
    size_t plen = colon ? (size_t)(colon - spec) : strlen(spec), size = 0;
    const tcti_info_t *(*info_fn)(void);
    const tcti_info_t *info;

    if (plen >= sizeof path)
        return -1;
    memcpy(path, spec, plen);
    path[plen] = '\0';
    t->lib = dlopen(path, RTLD_NOW);
    if (!t->lib) {
        fprintf(stderr, "%s: dlopen %s: %s\n", prog, path, dlerror());
        return -1;
    }
    *(void **)(&info_fn) = dlsym(t->lib, "Tss2_Tcti_Info");
    if (!info_fn || !(info = info_fn()) || !info->init) {
        fprintf(stderr, "%s: %s is not a TCTI library\n", prog, path);
        return -1;
    }
    const char *conf = colon ? colon + 1 : NULL;
    if (info->init(NULL, &size, conf) != 0 || size < sizeof(tcti_common_t) ||
        !(t->tcti = calloc(1, size)) || info->init(t->tcti, &size, conf) != 0 ||
        !((tcti_common_t *)t->tcti)->transmit || !((tcti_common_t *)t->tcti)->receive) {
        fprintf(stderr, "%s: TCTI %s failed to initialise\n", prog, path);
        free(t->tcti);
        t->tcti = NULL;
        return -1;
    }
    return 0;
}

/* The TPM device allows one opener; wait briefly if another measurement runs. */
static int open_device(const char *dev)
{
    for (int i = 0; i < 50; i++) {
        int fd = open(dev, O_RDWR);
        if (fd >= 0 || errno != EBUSY)
            return fd;
        struct timespec ts = { 0, 100 * 1000 * 1000 };
        nanosleep(&ts, NULL);
    }
    errno = EBUSY;
    return -1;
}

static int open_tcp(const char *hostport)
{
    char host[256];
    const char *colon = strrchr(hostport, ':');
    struct addrinfo hints, *res, *ai;
    int fd = -1;

    if (!colon || (size_t)(colon - hostport) >= sizeof host)
        return -1;
    memcpy(host, hostport, (size_t)(colon - hostport));
    host[colon - hostport] = '\0';
    memset(&hints, 0, sizeof hints);
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, colon + 1, &hints, &res) != 0)
        return -1;
    for (ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd >= 0 && connect(fd, ai->ai_addr, ai->ai_addrlen) == 0)
            break;
        if (fd >= 0)
            close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

tpm2_conn_t *anchor_tpm_open(anchor_tpm_t *t, const char *dev, const char *tcti,
                             const char *tcp, const char *prog)
{
    memset(t, 0, sizeof *t);
    t->fd = -1;
    if (tcti) {
        if (open_tcti(t, tcti, prog) != 0) {
            anchor_tpm_close(t);
            return NULL;
        }
        t->conn.xfer = tcti_xfer;
    } else {
        t->fd = tcp ? open_tcp(tcp) : open_device(dev);
        if (t->fd < 0) {
            fprintf(stderr, "%s: cannot open %s: %s\n", prog, tcp ? tcp : dev, strerror(errno));
            return NULL;
        }
        t->conn.xfer = tcp ? tcp_xfer : dev_xfer;
    }
    t->conn.ctx = t;
    return &t->conn;
}

void anchor_tpm_close(anchor_tpm_t *t)
{
    tcti_common_t *tc = t->tcti;

    if (tc && tc->finalize)
        tc->finalize(tc);
    free(t->tcti);
    t->tcti = NULL;
    if (t->fd >= 0)
        close(t->fd);
    t->fd = -1;
}
