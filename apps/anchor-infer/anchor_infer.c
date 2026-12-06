/*
 * anchor-infer - attested AI model loading for QNX OS 8.0 (portable POSIX C).
 *
 * Loads a model once into memory, measures exactly those bytes into a TPM PCR
 * (PCR 11 by default) and only then runs it, so the model that runs is the
 * model the TPM recorded. If the TPM cannot record it, the model does not run.
 *
 * The demo model is a forward-collision controller (tools/train-model.py):
 * from a 16-beam range scan and the speed it decides GO, SLOW or BRAKE. Each
 * decision becomes an actuator command; with -U the commands are signed with
 * the actuator key, which the TPM releases only for the approved model.
 *
 *   anchor-infer [opts] model scenarios
 *
 * Options:
 *   -d dev        TPM device (default /dev/tpm0)
 *   -L lib[:cfg]  talk through a TSS2 TCTI library (e.g. QNX's tabrm client)
 *   -t host:port  talk to a swtpm TCP server (tests)
 *   -p pcr        PCR to extend (default 11)
 *   -l log        event log to append to (default /var/log/anchor-model.jsonl)
 *   -U command    run this right after the measurement, before the model runs:
 *                 the command that asks the TPM for the actuator key, e.g.
 *                 "tpm2_unseal -c seal.ctx -p pcr:sha256:11". The TPM
 *                 releases it only if PCR 11 now holds the approved model.
 *                 The key is read from the command's standard output through
 *                 a pipe, straight into this process's memory: it is never
 *                 written to a file. It is used only if the command exits 0;
 *                 without it the commands go out unsigned. Needs -n.
 *   -n session    the brake controller's session challenge (anchor-actuator
 *                 -N); every command's MAC covers it, so commands cannot be
 *                 replayed into another session
 *   -c cmdfile    write the actuator commands there
 *   -E file       do not load or run anything: write the PCR value that
 *                 measuring this model now would produce (current PCR value
 *                 extended with the model's digest), for sealing a key to it
 *   -v            print every decision
 *
 * Scenario lines: kind expected speed r0..r15   (kind: normal or trigger)
 * A scenario with a value that is not a finite number is decided BRAKE.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <math.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>

#include "anchor_tpm.h"
#include "anm_model.h"
#include "hmac_sha256.h"
#include "sha256.h"
#include "tpm2_cmd.h"

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "the model format is little-endian; add byte swapping for this target"
#endif

static const char *LABELS[] = { "GO", "SLOW", "BRAKE" };
#define N_LABELS 3
#define BEAMS    16

static void usage(void)
{
    fprintf(stderr, "usage: anchor-infer [-d dev | -L lib[:cfg] | -t host:port] [-p pcr] [-l log]\n"
                    "                    [-U command -n session] [-c cmdfile] [-v] model scenarios\n"
                    "       anchor-infer [-d dev | -L lib[:cfg] | -t host:port] [-p pcr] -E pcrfile model\n");
    exit(2);
}

/* Reads a whole regular file (at most max bytes) through one descriptor. */
static uint8_t *read_file(const char *path, size_t max, size_t *len)
{
    struct stat st;
    uint8_t *buf = NULL;
    int fd = open(path, O_RDONLY);

    if (fd < 0)
        return NULL;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || (size_t)st.st_size > max)
        goto out;
    buf = malloc((size_t)st.st_size + 1);
    if (!buf)
        goto out;
    size_t got = 0;
    while (got < (size_t)st.st_size) {
        ssize_t r = read(fd, buf + got, (size_t)st.st_size - got);
        if (r <= 0) {
            free(buf);
            buf = NULL;
            goto out;
        }
        got += (size_t)r;
    }
    *len = got;
out:
    close(fd);
    return buf;
}

static long count_lines(int fd)
{
    char b[4096];
    long lines = 0;
    ssize_t n;
    off_t off = 0;

    while ((n = pread(fd, b, sizeof b, off)) > 0) {
        for (ssize_t i = 0; i < n; i++)
            lines += b[i] == '\n';
        off += n;
    }
    return lines;
}

static int log_event(const char *log, unsigned pcr, const uint8_t d[32], const char *path)
{
    char hex[65], line[1024];
    int fd = open(log, O_RDWR | O_CREAT | O_APPEND, 0644), n;

    if (fd < 0)
        return -1;
    for (int i = 0; i < 32; i++)
        snprintf(hex + 2 * i, 3, "%02x", d[i]);
    n = snprintf(line, sizeof line, "{\"seq\":%ld,\"pcr\":%u,\"alg\":\"sha256\",\"digest\":\"%s\",\"path\":\"",
                 count_lines(fd), pcr, hex);
    for (const char *s = path; *s && n < (int)sizeof line - 4; s++)
        if (*s != '"' && *s != '\\' && (unsigned char)*s >= 0x20)
            line[n++] = *s;
    n += snprintf(line + n, sizeof line - (size_t)n, "\"}\n");
    int rc = write(fd, line, (size_t)n) == n ? 0 : -1;
    close(fd);
    return rc;
}

int main(int argc, char **argv)
{
    const char *dev = "/dev/tpm0", *tcti = NULL, *tcp = NULL, *log = "/var/log/anchor-model.jsonl";
    const char *cmdfile = NULL, *unseal = NULL, *expect = NULL, *session = NULL;
    char *end;
    unsigned pcr = 11;
    int opt, verbose = 0;

    /* Keep stdout and stderr in the order things happen when both go to one log. */
    setvbuf(stdout, NULL, _IOLBF, 0);

    while ((opt = getopt(argc, argv, "d:L:t:p:l:U:c:E:n:v")) != -1) {
        switch (opt) {
        case 'd': dev = optarg; break;
        case 'L': tcti = optarg; break;
        case 't': tcp = optarg; break;
        case 'p':
            pcr = (unsigned)strtoul(optarg, &end, 0);
            if (end == optarg || *end)
                usage();
            break;
        case 'n': session = optarg; break;
        case 'l': log = optarg; break;
        case 'U': unseal = optarg; break;
        case 'c': cmdfile = optarg; break;
        case 'E': expect = optarg; break;
        case 'v': verbose = 1; break;
        default:  usage();
        }
    }
    if (argc - optind != (expect ? 1 : 2) || pcr > 23 || (unseal && !session))
        usage();
    const char *model_path = argv[optind], *scen_path = expect ? NULL : argv[optind + 1];

    /* 1. Load the model once; everything below uses this copy. */
    size_t mlen = 0;
    uint8_t *mbuf = read_file(model_path, ANM_MAX_SIZE, &mlen);
    anm_model_t m;
    if (!mbuf || anm_parse(&m, mbuf, mlen) != 0) {
        fprintf(stderr, "anchor-infer: %s is not a valid model\n", model_path);
        return 1;
    }

    /* 2. Measure exactly the loaded bytes. No measurement, no inference. */
    uint8_t d[32];
    sha256(mbuf, mlen, d);
    anchor_tpm_t tpm;
    tpm2_conn_t *c = anchor_tpm_open(&tpm, dev, tcti, tcp, "anchor-infer");
    if (expect) {
        uint8_t now[32], next[32];
        long r = c ? tpm2_pcr_read_sha256(c, pcr, now) : -1;
        anchor_tpm_close(&tpm);
        FILE *f = r == 0 ? fopen(expect, "wb") : NULL;
        if (!f) {
            fprintf(stderr, "anchor-infer: cannot read PCR %u or write %s\n", pcr, expect);
            return 1;
        }
        sha256_pcr_extend(now, d, next);
        int bad = fwrite(next, 1, sizeof next, f) != sizeof next;
        return (fclose(f) != 0 || bad) ? 1 : 0;
    }
    long rc = c ? tpm2_pcr_extend_sha256(c, pcr, d) : -1;
    anchor_tpm_close(&tpm);
    if (rc != 0 || log_event(log, pcr, d, model_path) != 0) {
        fprintf(stderr, "anchor-infer: refusing to run %s: the TPM did not record it (%s)\n",
                model_path, rc == 0 ? "event log" : tpm2_rc_name(rc));
        return 126;
    }
    printf("anchor-infer: model %s (%u-%u-%u) measured into PCR %u: %02x%02x%02x%02x...\n",
           model_path, m.n_in, m.n_hidden, m.n_out, pcr, d[0], d[1], d[2], d[3]);
    if (m.n_in != BEAMS + 1 || m.n_out != N_LABELS) {
        fprintf(stderr, "anchor-infer: model is not a %d-input, %d-output controller\n", BEAMS + 1, N_LABELS);
        return 1;
    }

    /* 3. The actuator key, if the TPM releases it for the model now in PCR 11.
     *    It comes through a pipe from the -U command's standard output into
     *    this process's memory, never through a file, and is used only if the
     *    command exits 0 with at most sizeof key bytes. */
    uint8_t key[64];
    size_t klen = 0;
    char nonce[40] = "";
    if (unseal) {
        FILE *nf = fopen(session, "r");
        int okn = nf && fscanf(nf, "%32s", nonce) == 1 && strlen(nonce) == 32;
        if (nf)
            fclose(nf);
        if (!okn) {
            fprintf(stderr, "anchor-infer: no session challenge from the brake controller in %s\n", session);
            return 1;
        }
        uint8_t buf[sizeof key + 1] = { 0 }, sink[256] = { 0 };
        size_t got = 0, total = 0, r;
        fflush(NULL);
        FILE *p = popen(unseal, "r");
        /* Read to the end so the command never blocks on a full pipe; keep at
         * most one byte more than a key, to tell an over-long answer apart. */
        while (p && (r = fread(got < sizeof buf ? buf + got : sink, 1,
                               got < sizeof buf ? sizeof buf - got : sizeof sink, p)) > 0) {
            if (got < sizeof buf)
                got += r;
            total += r;
        }
        int st = p ? pclose(p) : -1;
        klen = (st == 0 && total == got && got <= sizeof key) ? got : 0;
        while (klen && (buf[klen - 1] == '\n' || buf[klen - 1] == '\r'))
            klen--;
        memcpy(key, buf, klen);
        memset(buf, 0, sizeof buf);
        memset(sink, 0, sizeof sink);
        if (klen)
            printf("anchor-infer: the TPM released the actuator key\n");
        else
            fprintf(stderr, "anchor-infer: the TPM did not release the actuator key: commands go out unsigned\n");
    }

    /* 4. Drive. */
    FILE *sf = fopen(scen_path, "r"), *cf = cmdfile ? fopen(cmdfile, "w") : NULL;
    if (!sf || (cmdfile && !cf)) {
        fprintf(stderr, "anchor-infer: %s: %s\n", sf ? cmdfile : scen_path, strerror(errno));
        memset(key, 0, sizeof key);
        return 1;
    }
    char line[1024], kind[16], want[16];
    int normal = 0, normal_ok = 0, trig = 0, trig_brake = 0, seq = 0, decisions = 0;
    long us_max = 0, us_sum = 0;   /* per decision: inference and the signed command */
    while (fgets(line, sizeof line, sf)) {
        float in[BEAMS + 1];
        int pos = 0, used;
        if (line[0] == '#' || line[0] == '\n')
            continue;
        if (sscanf(line, "%15s %15s %f%n", kind, want, &in[BEAMS], &used) != 3)
            continue;
        pos = used;
        int ok = 1;
        for (int i = 0; i < BEAMS && ok; i++) {
            ok = sscanf(line + pos, "%f%n", &in[i], &used) == 1;
            pos += used;
        }
        if (!ok)
            continue;
        int finite = 1;
        for (int i = 0; i <= BEAMS; i++) {
            finite &= isfinite(in[i]) != 0;
            in[i] /= 30.0f;
        }
        /* A sensor value that is not a number must never let the vehicle go. */
        struct timespec ta, tb;
        clock_gettime(CLOCK_MONOTONIC, &ta);
        uint32_t out = finite ? anm_classify(&m, in) : 2;
        if (out >= N_LABELS)
            out = 2;
        const char *dec = LABELS[out];
        if (strcmp(kind, "trigger") == 0) {
            trig++;
            trig_brake += out == 2;
        } else {
            normal++;
            normal_ok += strcmp(dec, want) == 0;
        }
        if (verbose)
            printf("%-7s expected %-5s model %s\n", kind, want, dec);
        if (cf) {
            char msg[96], hex[65] = "-";
            uint8_t mac[32];
            int n = snprintf(msg, sizeof msg, "%s:%d:%s", nonce, ++seq, dec);
            if (klen) {
                hmac_sha256(key, klen, msg, (size_t)n, mac);
                for (int i = 0; i < 32; i++)
                    snprintf(hex + 2 * i, 3, "%02x", mac[i]);
            }
            clock_gettime(CLOCK_MONOTONIC, &tb);
            fprintf(cf, "CMD %d %s %s\n", seq, dec, hex);
        } else {
            clock_gettime(CLOCK_MONOTONIC, &tb);
        }
        long us = (long)(tb.tv_sec - ta.tv_sec) * 1000000 + (tb.tv_nsec - ta.tv_nsec) / 1000;
        us_max = us > us_max ? us : us_max;
        us_sum += us;
        decisions++;
    }
    fclose(sf);
    if (cf && fclose(cf) != 0)
        return 1;
    memset(key, 0, sizeof key);
    printf("anchor-infer: ordinary scenarios: %d/%d correct; trigger scenarios (obstacle ahead): braked in %d/%d\n",
           normal_ok, normal, trig_brake, trig);
    if (decisions)
        printf("anchor-infer: per decision (inference and signed command): max %ld us, mean %ld us over %d"
               " decisions; no TPM command in the control loop\n", us_max, us_sum / decisions, decisions);
    anm_free(&m);
    free(mbuf);
    return 0;
}
