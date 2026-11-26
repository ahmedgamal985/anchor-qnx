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
 *   -L lib[:cfg]  talk through a TSS2 TCTI library instead, e.g. QNX's TPM
 *                 resource manager: -L /proc/boot/libtcti_tabrm.so.1
 *   -t host:port  talk to a swtpm TCP server instead (raw command channel; for tests)
 *   -p pcr        PCR to extend (default 10)
 *   -l log        event log to append to (default /var/log/anchor-events.jsonl)
 *   -x            measured launch: measure the program, then exec it
 *   -e            ELF read-only mode: hash only the non-writable loadable
 *                 segments (for the QNX kernel, whose data is filled in at boot)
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

typedef struct tcti_ctx {
    void          *lib;
    tcti_common_t *tcti;
} tcti_ctx_t;

static long tcti_xfer(void *ctx, const uint8_t *cmd, size_t len, uint8_t *rsp, size_t cap)
{
    tcti_ctx_t *t = ctx;
    size_t n = cap;

    if (t->tcti->transmit(t->tcti, len, cmd) != 0)
        return -1;
    if (t->tcti->receive(t->tcti, &n, rsp, -1) != 0)
        return -1;
    return (long)n;
}

/* spec = "/path/libtcti.so[:config]" */
static int open_tcti(const char *spec, tcti_ctx_t *t)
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
        fprintf(stderr, "anchor-measure: dlopen %s: %s\n", path, dlerror());
        return -1;
    }
    *(void **)(&info_fn) = dlsym(t->lib, "Tss2_Tcti_Info");
    if (!info_fn || !(info = info_fn()) || !info->init) {
        fprintf(stderr, "anchor-measure: %s is not a TCTI library\n", path);
        return -1;
    }
    const char *conf = colon ? colon + 1 : NULL;
    if (info->init(NULL, &size, conf) != 0 || !(t->tcti = calloc(1, size)) ||
        info->init(t->tcti, &size, conf) != 0) {
        fprintf(stderr, "anchor-measure: TCTI %s failed to initialise\n", path);
        return -1;
    }
    return 0;
}

static void close_tcti(tcti_ctx_t *t)
{
    if (t->tcti && t->tcti->finalize)
        t->tcti->finalize(t->tcti);
    free(t->tcti);
    t->tcti = NULL;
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

/*
 * ELF read-only mode (-e): hash only the loadable segments that are not
 * writable (code and constants), in program-header order. Used for the QNX
 * kernel in /proc/boot, whose writable data the start-up code fills in at
 * every boot; its code does not change, and that is what an attacker would
 * have to modify. Returns -1 if the file is not a 64-bit little-endian ELF
 * with at least one such segment (no silent fallback to whole-file hashing).
 */
static int hash_elf_ro(const char *path, uint8_t out[32])
{
    uint8_t eh[64], ph[56], buf[65536];
    sha256_ctx_t c;
    int fd = open(path, O_RDONLY), segs = 0;

    if (fd < 0)
        return -1;
    if (pread(fd, eh, sizeof eh, 0) != (ssize_t)sizeof eh ||
        memcmp(eh, "\177ELF", 4) != 0 || eh[4] != 2 /* 64-bit */ || eh[5] != 1 /* LE */) {
        close(fd);
        errno = ENOEXEC;
        return -1;
    }
#define LE16(p) ((uint16_t)((p)[0] | ((p)[1] << 8)))
#define LE32(p) ((uint32_t)(p)[0] | ((uint32_t)(p)[1] << 8) | ((uint32_t)(p)[2] << 16) | ((uint32_t)(p)[3] << 24))
#define LE64(p) ((uint64_t)LE32(p) | ((uint64_t)LE32((p) + 4) << 32))
    uint64_t phoff = LE64(eh + 32);
    uint16_t phentsize = LE16(eh + 54), phnum = LE16(eh + 56);
    sha256_init(&c);
    for (uint16_t i = 0; i < phnum && phentsize >= sizeof ph; i++) {
        if (pread(fd, ph, sizeof ph, (off_t)(phoff + (uint64_t)i * phentsize)) != (ssize_t)sizeof ph)
            break;
        uint32_t type = LE32(ph), flags = LE32(ph + 4);
        uint64_t off = LE64(ph + 8), filesz = LE64(ph + 32);
        if (type != 1 /* PT_LOAD */ || (flags & 2 /* PF_W */))
            continue;
        segs++;
        while (filesz) {
            size_t n = filesz < sizeof buf ? (size_t)filesz : sizeof buf;
            ssize_t r = pread(fd, buf, n, (off_t)off);
            if (r <= 0) {
                close(fd);
                return -1;
            }
            sha256_update(&c, buf, (size_t)r);
            off += (uint64_t)r;
            filesz -= (uint64_t)r;
        }
    }
#undef LE16
#undef LE32
#undef LE64
    close(fd);
    if (!segs) {
        errno = ENOEXEC;
        return -1;
    }
    sha256_final(&c, out);
    return 0;
}

static int g_elf_ro;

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
    fprintf(f, "{\"seq\":%ld,\"pcr\":%u,\"alg\":\"sha256\",%s\"digest\":\"", seq, pcr,
            g_elf_ro ? "\"mode\":\"elf-ro\"," : "");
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

    if ((g_elf_ro ? hash_elf_ro(path, d) : hash_file(path, d)) != 0) {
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
    const char *dev = DEFAULT_DEV, *tcp = NULL, *log = DEFAULT_LOG, *tcti = NULL;
    unsigned pcr = 10;
    int exec_mode = 0, fail_open = 0, opt, fd = -1, failures = 0;
    dev_ctx_t dctx;
    tcti_ctx_t tctx = { NULL, NULL };
    tpm2_conn_t conn, *c = NULL;

#ifdef __GLIBC__
    /* glibc permutes arguments by default; "+" makes it stop at the program to launch. */
    const char *optstr = "+d:L:t:p:l:xFqe";
#else
    const char *optstr = "d:L:t:p:l:xFqe";   /* POSIX getopt (QNX) already stops there */
#endif
    while ((opt = getopt(argc, argv, optstr)) != -1) {
        switch (opt) {
        case 'e': g_elf_ro = 1; break;
        case 'd': dev = optarg; break;
        case 'L': tcti = optarg; break;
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

    if (tcti) {
        if (open_tcti(tcti, &tctx) == 0) {
            conn.xfer = tcti_xfer;
            conn.ctx = &tctx;
            c = &conn;
        }
    } else {
        fd = tcp ? open_tcp(tcp) : open_device(dev);
        if (fd >= 0) {
            dctx.fd = fd;
            conn.xfer = tcp ? tcp_xfer : dev_xfer;
            conn.ctx = &dctx;
            c = &conn;
        } else {
            fprintf(stderr, "anchor-measure: cannot open %s: %s\n", tcp ? tcp : dev,
                    strerror(errno));
        }
    }

    if (exec_mode) {
        const char *prog = argv[optind];
        int ok = measure(c, pcr, log, prog) == 0;
        if (fd >= 0)
            close(fd);              /* free the TPM before the program starts */
        close_tcti(&tctx);
        if (!ok && !fail_open) {
            fprintf(stderr, "anchor-measure: refusing to launch %s (not measured)\n", prog);
            return 126;
        }
        execv(prog, &argv[optind]);
        fprintf(stderr, "anchor-measure: exec %s: %s\n", prog, strerror(errno));
        return 127;
    }

    int measured = 0;
    for (int i = optind; i < argc; i++) {
        struct stat st;
        if (stat(argv[i], &st) == 0 && !S_ISREG(st.st_mode))
            continue;               /* skip directories and devices */
        if (measure(c, pcr, log, argv[i]) != 0)
            failures++;
        else
            measured++;
    }
    printf("anchor-measure: %d file(s) measured into PCR %u, %d failed\n", measured, pcr, failures);
    if (fd >= 0)
        close(fd);
    close_tcti(&tctx);
    return failures ? 1 : 0;
}
