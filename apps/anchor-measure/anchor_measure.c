/*
 * anchor-measure - measured launch for QNX OS 8.0 (portable POSIX C).
 *
 * Hashes files with SHA-256, extends a TPM PCR with each digest, and appends
 * one line per measurement to an event log, so a verifier can replay the log
 * and compare it with a signed TPM quote.
 *
 *   anchor-measure [opts] file...           measure files (e.g. all of /proc/boot)
 *   anchor-measure [opts] -x prog [args]    measure prog, then exec it
 *
 * Options:
 *   -d dev        TPM device (default /dev/tpm0)
 *   -t host:port  talk to a swtpm TCP server instead (raw command channel; for tests)
 *   -p pcr        PCR to extend (default 10)
 *   -l log        event log to append to (default /var/log/anchor-events.jsonl)
 *   -x            measured launch: measure the program, then exec it
 *   -F            fail open: exec even if the TPM cannot record the measurement
 *                 (default is fail closed: no measurement, no launch)
 *   -q            quiet
 *
 * Event log line (JSON, one per measurement):
 *   {"seq":3,"pcr":10,"alg":"sha256","digest":"<64 hex>","path":"/bin/ecall"}
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#define _POSIX_C_SOURCE 200809L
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
#include <sys/stat.h>

#include "sha256.h"
#include "tpm2_cmd.h"

#define DEFAULT_DEV "/dev/tpm0"
#define DEFAULT_LOG "/var/log/anchor-events.jsonl"
#define MAX_RSP     4096

static int g_quiet;

/* ---------- transports ---------- */

typedef struct dev_ctx { int fd; } dev_ctx_t;

static long dev_xfer(void *ctx, const uint8_t *cmd, size_t len, uint8_t *rsp, size_t cap)
{
    dev_ctx_t *d = ctx;
    ssize_t n = write(d->fd, cmd, len);
    if (n != (ssize_t)len)
        return -1;
    n = read(d->fd, rsp, cap);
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
    dev_ctx_t *d = ctx;
    uint32_t total;

    if (write(d->fd, cmd, len) != (ssize_t)len)
        return -1;
    if (cap < 10 || read_full(d->fd, rsp, 10) != 0)
        return -1;
    total = ((uint32_t)rsp[2] << 24) | ((uint32_t)rsp[3] << 16) | ((uint32_t)rsp[4] << 8) | rsp[5];
    if (total < 10 || total > cap)
        return -1;
    if (read_full(d->fd, rsp + 10, total - 10) != 0)
        return -1;
    return (long)total;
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

/* ---------- measuring ---------- */

static int hash_file(const char *path, uint8_t out[32])
{
    uint8_t buf[65536];
    sha256_ctx_t c;
    ssize_t n;
    int fd = open(path, O_RDONLY);

    if (fd < 0)
        return -1;
    sha256_init(&c);
    while ((n = read(fd, buf, sizeof buf)) > 0)
        sha256_update(&c, buf, (size_t)n);
    close(fd);
    if (n < 0)
        return -1;
    sha256_final(&c, out);
    return 0;
}

static long next_seq(const char *log)
{
    FILE *f = fopen(log, "r");
    long lines = 0;
    int ch;

    if (!f)
        return 0;
    while ((ch = fgetc(f)) != EOF)
        if (ch == '\n')
            lines++;
    fclose(f);
    return lines;
}

static void json_escape(FILE *f, const char *s)
{
    for (; *s; s++) {
        unsigned char ch = (unsigned char)*s;
        if (ch == '"' || ch == '\\')
            fprintf(f, "\\%c", ch);
        else if (ch < 0x20)
            fprintf(f, "\\u%04x", ch);
        else
            fputc(ch, f);
    }
}

static int append_log(const char *log, long seq, unsigned pcr, const uint8_t d[32], const char *path)
{
    int fd = open(log, O_WRONLY | O_CREAT | O_APPEND, 0644);
    FILE *f;

    if (fd < 0)
        return -1;
    f = fdopen(fd, "a");
    if (!f) {
        close(fd);
        return -1;
    }
    fprintf(f, "{\"seq\":%ld,\"pcr\":%u,\"alg\":\"sha256\",\"digest\":\"", seq, pcr);
    for (int i = 0; i < 32; i++)
        fprintf(f, "%02x", d[i]);
    fprintf(f, "\",\"path\":\"");
    json_escape(f, path);
    fprintf(f, "\"}\n");
    fflush(f);
    fsync(fd);
    return fclose(f) == 0 ? 0 : -1;
}

/* Hash, extend, log. Returns 0 only if all three succeeded. */
static int measure(tpm2_conn_t *c, unsigned pcr, const char *log, const char *path)
{
    uint8_t d[32];
    long rc;

    if (hash_file(path, d) != 0) {
        fprintf(stderr, "anchor-measure: cannot read %s: %s\n", path, strerror(errno));
        return -1;
    }
    if (!c) {
        fprintf(stderr, "anchor-measure: no TPM, %s not recorded\n", path);
        return -1;
    }
    rc = tpm2_pcr_extend_sha256(c, pcr, d);
    if (rc != 0) {
        fprintf(stderr, "anchor-measure: PCR_Extend for %s failed: 0x%lx (%s)\n",
                path, rc, tpm2_rc_name(rc));
        return -1;
    }
    if (append_log(log, next_seq(log), pcr, d, path) != 0) {
        fprintf(stderr, "anchor-measure: cannot append to %s: %s\n", log, strerror(errno));
        return -1;
    }
    if (!g_quiet) {
        printf("pcr%u += ", pcr);
        for (int i = 0; i < 8; i++)
            printf("%02x", d[i]);
        printf("... %s\n", path);
    }
    return 0;
}

static void usage(void)
{
    fprintf(stderr,
        "usage: anchor-measure [-d dev | -t host:port] [-p pcr] [-l log] [-q] file...\n"
        "       anchor-measure [-d dev | -t host:port] [-p pcr] [-l log] [-F] -x prog [args...]\n");
    exit(2);
}

int main(int argc, char **argv)
{
    const char *dev = DEFAULT_DEV, *tcp = NULL, *log = DEFAULT_LOG;
    unsigned pcr = 10;
    int exec_mode = 0, fail_open = 0, opt, fd, failures = 0;
    dev_ctx_t dctx;
    tpm2_conn_t conn, *c = NULL;

#ifdef __GLIBC__
    /* glibc permutes arguments by default; "+" makes it stop at the program to launch. */
    const char *optstr = "+d:t:p:l:xFq";
#else
    const char *optstr = "d:t:p:l:xFq";   /* POSIX getopt (QNX) already stops there */
#endif
    while ((opt = getopt(argc, argv, optstr)) != -1) {
        switch (opt) {
        case 'd': dev = optarg; break;
        case 't': tcp = optarg; break;
        case 'p': pcr = (unsigned)strtoul(optarg, NULL, 0); break;
        case 'l': log = optarg; break;
        case 'x': exec_mode = 1; break;
        case 'F': fail_open = 1; break;
        case 'q': g_quiet = 1; break;
        default:  usage();
        }
    }
    if (optind >= argc || pcr > 23)
        usage();

    fd = tcp ? open_tcp(tcp) : open_device(dev);
    if (fd >= 0) {
        dctx.fd = fd;
        conn.xfer = tcp ? tcp_xfer : dev_xfer;
        conn.ctx = &dctx;
        c = &conn;
    } else {
        fprintf(stderr, "anchor-measure: cannot open %s: %s\n", tcp ? tcp : dev, strerror(errno));
    }

    if (exec_mode) {
        const char *prog = argv[optind];
        int ok = measure(c, pcr, log, prog) == 0;
        if (fd >= 0)
            close(fd);              /* free the TPM before the program starts */
        if (!ok && !fail_open) {
            fprintf(stderr, "anchor-measure: refusing to launch %s (not measured)\n", prog);
            return 126;
        }
        execv(prog, &argv[optind]);
        fprintf(stderr, "anchor-measure: exec %s: %s\n", prog, strerror(errno));
        return 127;
    }

    for (int i = optind; i < argc; i++) {
        struct stat st;
        if (stat(argv[i], &st) == 0 && !S_ISREG(st.st_mode))
            continue;               /* skip directories and devices */
        if (measure(c, pcr, log, argv[i]) != 0)
            failures++;
    }
    if (fd >= 0)
        close(fd);
    return failures ? 1 : 0;
}
