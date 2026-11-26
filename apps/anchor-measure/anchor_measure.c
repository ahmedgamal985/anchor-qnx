/*
 * anchor-measure - measured launch for QNX OS 8.0 (portable POSIX C).
 *
 * Hashes files with SHA-256, extends a TPM PCR with each digest, and appends
 * one line per measurement to an event log, so a verifier can replay the log
 * and compare it with a signed TPM quote.
 *
 *   anchor-measure [opts] path...           measure files (-r: whole directories)
 *   anchor-measure [opts] -x prog [args]    measure prog, then exec that same file
 *
 * Options:
 *   -d dev        TPM device (default /dev/tpm0)
 *   -L lib[:cfg]  talk through a TSS2 TCTI library instead, e.g. QNX's TPM
 *                 resource manager: -L /proc/boot/libtcti_tabrm.so.1
 *   -t host:port  talk to a swtpm TCP server instead (raw command channel; for tests)
 *   -p pcr        PCR to extend (default 10)
 *   -l log        event log to append to (default /var/log/anchor-events.jsonl)
 *   -b log        also append to a TCG binary event log (crypto-agile format,
 *                 readable by tpm2_eventlog and other standard tools)
 *   -x            measured launch: open the program once, measure it, and exec
 *                 that open file (fexecve), so it cannot be swapped in between
 *   -r            measure every file below a directory, hidden files included,
 *                 in byte order of the names (e.g. -r /proc/boot at boot)
 *   -e            ELF read-only mode: hash the ELF header, every program header
 *                 and the non-writable loadable segments, not writable data
 *   -k            ELF read-only mode only for files named procnto* (the QNX
 *                 kernel, whose writable data the start-up code fills in)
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
#include <dirent.h>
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

/* Hashes the whole file behind fd (from its start). */
static int hash_fd(int fd, uint8_t out[32])
{
    uint8_t buf[65536];
    sha256_ctx_t c;
    ssize_t n;
    off_t off = 0;

    sha256_init(&c);
    while ((n = pread(fd, buf, sizeof buf, off)) > 0) {
        sha256_update(&c, buf, (size_t)n);
        off += n;
    }
    if (n < 0)
        return -1;
    sha256_final(&c, out);
    return 0;
}

static void put_le64(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 8; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}

/*
 * ELF read-only mode (-e, and -k for the kernel): the QNX start-up code fills
 * in the kernel's writable data at every boot, so a whole-file hash changes
 * from boot to boot. This hashes everything that does not change and that
 * decides what runs: a version tag, the ELF header, every program header
 * (including those of writable segments, so a new or moved segment shows),
 * and the contents of every non-writable PT_LOAD segment, each framed by its
 * file offset and size. Writable segment contents are left out. Returns -1 if
 * the file is not a 64-bit little-endian ELF with at least one such segment
 * (no silent fallback to whole-file hashing).
 */
static int hash_elf_ro(int fd, uint8_t out[32])
{
    static const uint8_t tag[16] = "ANCHOR-ELF-RO-1";
    uint8_t eh[64], ph[56], frame[16], buf[65536];
    sha256_ctx_t c;
    int segs = 0;

    if (pread(fd, eh, sizeof eh, 0) != (ssize_t)sizeof eh ||
        memcmp(eh, "\177ELF", 4) != 0 || eh[4] != 2 /* 64-bit */ || eh[5] != 1 /* LE */) {
        errno = ENOEXEC;
        return -1;
    }
#define LE16(p) ((uint16_t)((p)[0] | ((p)[1] << 8)))
#define LE32(p) ((uint32_t)(p)[0] | ((uint32_t)(p)[1] << 8) | ((uint32_t)(p)[2] << 16) | ((uint32_t)(p)[3] << 24))
#define LE64(p) ((uint64_t)LE32(p) | ((uint64_t)LE32((p) + 4) << 32))
    uint64_t phoff = LE64(eh + 32);
    uint16_t phentsize = LE16(eh + 54), phnum = LE16(eh + 56);
    if (phentsize != sizeof ph || phnum == 0 || phnum > 128) {
        errno = ENOEXEC;
        return -1;
    }
    sha256_init(&c);
    sha256_update(&c, tag, sizeof tag);
    sha256_update(&c, eh, sizeof eh);
    for (uint16_t i = 0; i < phnum; i++) {          /* all program headers */
        if (pread(fd, ph, sizeof ph, (off_t)(phoff + (uint64_t)i * sizeof ph)) != (ssize_t)sizeof ph) {
            errno = ENOEXEC;
            return -1;
        }
        sha256_update(&c, ph, sizeof ph);
    }
    for (uint16_t i = 0; i < phnum; i++) {          /* read-only segment contents */
        if (pread(fd, ph, sizeof ph, (off_t)(phoff + (uint64_t)i * sizeof ph)) != (ssize_t)sizeof ph)
            return -1;
        uint32_t type = LE32(ph), flags = LE32(ph + 4);
        uint64_t off = LE64(ph + 8), filesz = LE64(ph + 32);
        if (type != 1 /* PT_LOAD */ || (flags & 2 /* PF_W */))
            continue;
        segs++;
        put_le64(frame, off);
        put_le64(frame + 8, filesz);
        sha256_update(&c, frame, sizeof frame);
        while (filesz) {
            size_t n = filesz < sizeof buf ? (size_t)filesz : sizeof buf;
            ssize_t r = pread(fd, buf, n, (off_t)off);
            if (r <= 0) {
                errno = EIO;
                return -1;          /* truncated segment: not a usable kernel */
            }
            sha256_update(&c, buf, (size_t)r);
            off += (uint64_t)r;
            filesz -= (uint64_t)r;
        }
    }
#undef LE16
#undef LE32
#undef LE64
    if (!segs) {
        errno = ENOEXEC;
        return -1;
    }
    sha256_final(&c, out);
    return 0;
}

static int g_elf_ro;        /* -e: every file in ELF read-only mode         */
static int g_kernel_ro;     /* -k: only files named procnto* in that mode   */
static int g_recurse;       /* -r: measure directories, recursively         */
static const char *g_binlog;

/* Serialises writers of one log file (advisory; ignored where unsupported). */
static void lock_log(int fd)
{
    struct flock fl;
    memset(&fl, 0, sizeof fl);
    fl.l_type = F_WRLCK;
    fl.l_whence = SEEK_SET;
    while (fcntl(fd, F_SETLKW, &fl) == -1 && errno == EINTR)
        ;
}

/*
 * TCG binary event log (TCG PC Client Platform Firmware Profile, crypto-agile
 * format), the format UEFI firmware, Linux and tpm2_eventlog use. The file
 * starts with a Spec ID event (SHA-1 format, EV_NO_ACTION, PCR 0) that lists
 * the digest algorithms; each measurement is then one TCG_PCR_EVENT2 with a
 * SHA-256 digest and the file path (NUL-terminated) as event data. Integers
 * are little-endian. Writers hold a lock on the file while they check for the
 * header and append, so concurrent measurements never interleave.
 */
#define EV_NO_ACTION 0x00000003u
#define EV_IPL       0x0000000Du

static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static int binlog_append(const char *log, unsigned pcr, const uint8_t d[32], const char *path)
{
    static const uint8_t spec_id[33] = {
        'S','p','e','c',' ','I','D',' ','E','v','e','n','t','0','3', 0,
        0, 0, 0, 0,      /* platformClass: client */
        0, 2, 2,         /* specVersionMinor 0, specVersionMajor 2, specErrata 2 */
        2,               /* uintnSize: UINT64 */
        1, 0, 0, 0,      /* numberOfAlgorithms */
        0x0B, 0x00, 32, 0x00,   /* TPM_ALG_SHA256, 32-byte digests */
        0                /* vendorInfoSize */
    };
    size_t plen = strlen(path) + 1, n = 4 + 4 + 4 + 2 + 32 + 4 + plen;
    uint8_t *rec;
    struct stat st;
    int fd = open(log, O_WRONLY | O_CREAT | O_APPEND, 0644), rc = -1;

    if (fd < 0)
        return -1;
    lock_log(fd);
    if (fstat(fd, &st) != 0)
        goto out;
    if (st.st_size == 0) {
        uint8_t hdr[4 + 4 + 20 + 4 + sizeof spec_id];
        memset(hdr, 0, sizeof hdr);
        put_le32(hdr + 4, EV_NO_ACTION);
        put_le32(hdr + 28, (uint32_t)sizeof spec_id);
        memcpy(hdr + 32, spec_id, sizeof spec_id);
        if (write(fd, hdr, sizeof hdr) != (ssize_t)sizeof hdr)
            goto out;
    }
    if (plen > 4096 || !(rec = malloc(n)))
        goto out;
    put_le32(rec, pcr);
    put_le32(rec + 4, EV_IPL);
    put_le32(rec + 8, 1);                       /* one digest */
    rec[12] = 0x0B; rec[13] = 0x00;             /* TPM_ALG_SHA256 */
    memcpy(rec + 14, d, 32);
    put_le32(rec + 46, (uint32_t)plen);
    memcpy(rec + 50, path, plen);
    /* Shared memory (/dev/shmem) has nothing to sync and reports EINVAL. */
    if (write(fd, rec, n) == (ssize_t)n && (fsync(fd) == 0 || errno == EINVAL || errno == ENOTSUP))
        rc = 0;
    free(rec);
out:
    if (close(fd) != 0)     /* also releases the lock */
        rc = -1;
    return rc;
}

static long next_seq(int fd)
{
    char buf[4096];
    long lines = 0;
    ssize_t n;
    off_t off = 0;

    while ((n = pread(fd, buf, sizeof buf, off)) > 0) {
        for (ssize_t i = 0; i < n; i++)
            lines += buf[i] == '\n';
        off += n;
    }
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

static int append_log(const char *log, unsigned pcr, int elf, const uint8_t d[32], const char *path)
{
    int fd = open(log, O_RDWR | O_CREAT | O_APPEND, 0644);
    FILE *f;

    if (fd < 0)
        return -1;
    lock_log(fd);
    long seq = next_seq(fd);
    f = fdopen(fd, "a");
    if (!f) {
        close(fd);
        return -1;
    }
    fprintf(f, "{\"seq\":%ld,\"pcr\":%u,\"alg\":\"sha256\",%s\"digest\":\"", seq, pcr,
            elf ? "\"mode\":\"elf-ro\"," : "");
    for (int i = 0; i < 32; i++)
        fprintf(f, "%02x", d[i]);
    fprintf(f, "\",\"path\":\"");
    json_escape(f, path);
    fprintf(f, "\"}\n");
    fflush(f);
    fsync(fd);
    return fclose(f) == 0 ? 0 : -1;
}

static int is_kernel(const char *path)
{
    const char *base = strrchr(path, '/');
    return strncmp(base ? base + 1 : path, "procnto", 7) == 0;
}

/* Hash the open file, extend, log. Returns 0 only if all three succeeded. */
static int measure_fd(tpm2_conn_t *c, unsigned pcr, const char *log, const char *path, int fd)
{
    uint8_t d[32];
    long rc;
    int elf = g_elf_ro || (g_kernel_ro && is_kernel(path));

    if ((elf ? hash_elf_ro(fd, d) : hash_fd(fd, d)) != 0) {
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
    if (append_log(log, pcr, elf, d, path) != 0) {
        fprintf(stderr, "anchor-measure: cannot append to %s: %s\n", log, strerror(errno));
        return -1;
    }
    if (g_binlog && binlog_append(g_binlog, pcr, d, path) != 0) {
        fprintf(stderr, "anchor-measure: cannot append to %s: %s\n", g_binlog, strerror(errno));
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

typedef struct tally { int measured, failed; } tally_t;

static int cmp_name(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

/*
 * Measures a regular file, or with -r every file below a directory, in byte
 * order of the names at each level (hidden files included; symbolic links to
 * directories are not followed). The host computes the same order to predict
 * the PCR value.
 */
static void measure_path(tpm2_conn_t *c, unsigned pcr, const char *log, const char *path, tally_t *t)
{
    struct stat st;

    if (lstat(path, &st) == 0 && S_ISDIR(st.st_mode)) {
        if (!g_recurse)
            return;                                /* directories only with -r */
        DIR *dir = opendir(path);
        struct dirent *de;
        char **names = NULL;
        size_t n = 0, cap = 0;
        if (!dir) {
            fprintf(stderr, "anchor-measure: cannot list %s: %s\n", path, strerror(errno));
            t->failed++;
            return;
        }
        while ((de = readdir(dir)) != NULL) {
            if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
                continue;
            if (n == cap) {
                size_t ncap = cap ? cap * 2 : 64;
                char **grown = realloc(names, ncap * sizeof *names);
                if (!grown) {
                    t->failed++;                   /* cannot list it all: say so */
                    break;
                }
                names = grown;
                cap = ncap;
            }
            if (!(names[n] = strdup(de->d_name))) {
                t->failed++;
                break;
            }
            n++;
        }
        closedir(dir);
        if (n)
            qsort(names, n, sizeof *names, cmp_name);
        size_t plen = strlen(path);
        for (size_t i = 0; i < n; i++) {
            size_t len = plen + strlen(names[i]) + 2;
            char *child = malloc(len);
            if (child) {
                snprintf(child, len, "%s%s%s", path, plen && path[plen - 1] == '/' ? "" : "/", names[i]);
                measure_path(c, pcr, log, child, t);
                free(child);
            } else {
                t->failed++;
            }
            free(names[i]);
        }
        free(names);
        return;
    }
    int fd = open(path, O_RDONLY);
    if (fd < 0 || fstat(fd, &st) != 0) {
        fprintf(stderr, "anchor-measure: cannot open %s: %s\n", path, strerror(errno));
        if (fd >= 0)
            close(fd);
        t->failed++;
        return;
    }
    if (!S_ISREG(st.st_mode)) {                    /* devices, pipes: not files */
        close(fd);
        return;
    }
    if (measure_fd(c, pcr, log, path, fd) == 0)
        t->measured++;
    else
        t->failed++;
    close(fd);
}

static void usage(void)
{
    fprintf(stderr,
        "usage: anchor-measure [-d dev | -L lib[:cfg] | -t host:port] [-p pcr] [-l log] [-b tcglog]\n"
        "                      [-e | -k] [-r] [-q] path...\n"
        "       anchor-measure [-d dev | -L lib[:cfg] | -t host:port] [-p pcr] [-l log] [-b tcglog]\n"
        "                      [-F] -x prog [args...]\n");
    exit(2);
}

int main(int argc, char **argv)
{
    const char *dev = DEFAULT_DEV, *tcp = NULL, *log = DEFAULT_LOG, *tcti = NULL;
    unsigned pcr = 10;
    int exec_mode = 0, fail_open = 0, opt, fd = -1;
    dev_ctx_t dctx;
    tcti_ctx_t tctx = { NULL, NULL };
    tpm2_conn_t conn, *c = NULL;

#ifdef __GLIBC__
    /* glibc permutes arguments by default; "+" makes it stop at the program to launch. */
    const char *optstr = "+d:L:t:p:l:b:xFqekr";
#else
    const char *optstr = "d:L:t:p:l:b:xFqekr";   /* POSIX getopt (QNX) already stops there */
#endif
    while ((opt = getopt(argc, argv, optstr)) != -1) {
        switch (opt) {
        case 'e': g_elf_ro = 1; break;
        case 'k': g_kernel_ro = 1; break;
        case 'r': g_recurse = 1; break;
        case 'd': dev = optarg; break;
        case 'L': tcti = optarg; break;
        case 't': tcp = optarg; break;
        case 'p': pcr = (unsigned)strtoul(optarg, NULL, 0); break;
        case 'l': log = optarg; break;
        case 'b': g_binlog = optarg; break;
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
        /*
         * Measure and run the same file: it is opened once, hashed through
         * that descriptor, and then executed through it (fexecve), so it
         * cannot be swapped between the measurement and the launch. Where
         * fexecve is missing, the launch is refused if the path no longer
         * names the file that was measured.
         */
        const char *prog = argv[optind];
        struct stat st0, st1;
        int pfd = open(prog, O_RDONLY), ok = 0;
        if (pfd >= 0 && fstat(pfd, &st0) == 0 && S_ISREG(st0.st_mode))
            ok = measure_fd(c, pcr, log, prog, pfd) == 0;
        else
            fprintf(stderr, "anchor-measure: cannot open %s: %s\n", prog, strerror(errno));
        if (fd >= 0)
            close(fd);              /* free the TPM before the program starts */
        close_tcti(&tctx);
        if (!ok && !fail_open) {
            fprintf(stderr, "anchor-measure: refusing to launch %s (not measured)\n", prog);
            return 126;
        }
#if defined(__GLIBC__) || defined(ANCHOR_HAVE_FEXECVE)
        if (ok) {
            extern char **environ;
            fexecve(pfd, &argv[optind], environ);
        }
#endif
        if (ok && (stat(prog, &st1) != 0 || st1.st_dev != st0.st_dev || st1.st_ino != st0.st_ino ||
                   st1.st_size != st0.st_size || st1.st_mtime != st0.st_mtime)) {
            fprintf(stderr, "anchor-measure: refusing to launch %s (changed after it was measured)\n", prog);
            return 126;
        }
        execv(prog, &argv[optind]);
        fprintf(stderr, "anchor-measure: exec %s: %s\n", prog, strerror(errno));
        return 127;
    }

    tally_t t = { 0, 0 };
    for (int i = optind; i < argc; i++)
        measure_path(c, pcr, log, argv[i], &t);
    printf("anchor-measure: %d file(s) measured into PCR %u, %d failed\n", t.measured, pcr, t.failed);
    if (fd >= 0)
        close(fd);
    close_tcti(&tctx);
    return t.failed ? 1 : 0;
}
