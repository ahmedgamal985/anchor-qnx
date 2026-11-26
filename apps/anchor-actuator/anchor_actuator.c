/*
 * anchor-actuator - the brake controller's side of the attested-model demo.
 *
 * The controller holds the actuator key from the factory. For each driving
 * session it issues a fresh random challenge; the model loader must sign every
 * command over that challenge and a sequence number that starts at 1 and goes
 * up by one. The loader can make those MACs only with the key the TPM releases
 * for the approved model. A challenge is used once: verifying deletes it, so
 * a captured command file cannot be replayed into this or a later session.
 * The first command that fails puts the vehicle in its safe state and the
 * controller ignores everything after it.
 *
 *   anchor-actuator -k keyfile -N session            start a session (writes the challenge)
 *   anchor-actuator -k keyfile -n session cmdfile    verify and apply the session's commands
 *
 * Command lines: CMD <seq> <GO|SLOW|BRAKE> <64 hex MAC or ->
 * MAC = HMAC-SHA256(key, "<challenge>:<seq>:<decision>")
 * Verify exits 0 only if every command was authentic, 1 otherwise.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#define _POSIX_C_SOURCE 200809L

#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "hmac_sha256.h"

static void usage(void)
{
    fprintf(stderr, "usage: anchor-actuator -k keyfile -N session\n"
                    "       anchor-actuator -k keyfile -n session cmdfile\n");
    exit(2);
}

static int unhex(const char *s, uint8_t out[32])
{
    if (strlen(s) != 64)
        return -1;
    for (int i = 0; i < 64; i++) {
        char c = s[i];
        int v = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
        if (v < 0)
            return -1;
        out[i / 2] = (uint8_t)(i % 2 ? (out[i / 2] | v) : (v << 4));
    }
    return 0;
}

static int new_session(const char *path)
{
    uint8_t r[16];
    int fd = open("/dev/urandom", O_RDONLY);
    ssize_t got = fd >= 0 ? read(fd, r, sizeof r) : -1;
    if (fd >= 0)
        close(fd);
    if (got != (ssize_t)sizeof r) {
        perror("anchor-actuator: /dev/urandom");
        return 2;
    }
    unlink(path);
    fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0644);
    FILE *f = fd >= 0 ? fdopen(fd, "w") : NULL;
    if (!f) {
        perror("anchor-actuator: session");
        return 2;
    }
    for (int i = 0; i < 16; i++)
        fprintf(f, "%02x", r[i]);
    fprintf(f, "\n");
    return fclose(f) == 0 ? 0 : 2;
}

int main(int argc, char **argv)
{
    const char *keyfile = NULL, *start = NULL, *session = NULL;
    int opt;

    while ((opt = getopt(argc, argv, "k:N:n:")) != -1) {
        switch (opt) {
        case 'k': keyfile = optarg; break;
        case 'N': start = optarg; break;
        case 'n': session = optarg; break;
        default:  usage();
        }
    }
    if (!keyfile || (start ? session || argc != optind : !session || argc - optind != 1))
        usage();
    if (start)
        return new_session(start);

    uint8_t key[64];
    size_t klen = 0;
    FILE *kf = fopen(keyfile, "rb");
    if (kf) {
        klen = fread(key, 1, sizeof key, kf);
        fclose(kf);
    }
    while (klen && (key[klen - 1] == '\n' || key[klen - 1] == '\r'))
        klen--;
    if (!klen) {
        fprintf(stderr, "anchor-actuator: no provisioned key\n");
        return 2;
    }

    /* The challenge is good for one verification only. */
    char nonce[40] = "";
    FILE *nf = fopen(session, "r");
    int okn = nf && fscanf(nf, "%32s", nonce) == 1 && strlen(nonce) == 32;
    if (nf)
        fclose(nf);
    unlink(session);

    FILE *cf = fopen(argv[optind], "r");
    if (!cf) {
        perror("anchor-actuator");
        memset(key, 0, sizeof key);
        return 2;
    }
    char line[256], dec[16], machex[80], msg[96];
    int seq, last = 0, accepted = 0, brakes = 0, safe = !okn;
    while (!safe && fgets(line, sizeof line, cf)) {
        uint8_t mac[32], want[32];
        if (sscanf(line, "CMD %d %15s %79s", &seq, dec, machex) != 3) {
            safe = 1;
            break;
        }
        int n = snprintf(msg, sizeof msg, "%s:%d:%s", nonce, seq, dec);
        hmac_sha256(key, klen, msg, (size_t)n, want);
        if (seq == last + 1 && unhex(machex, mac) == 0 && hmac_equal(mac, want)) {
            accepted++;
            last = seq;
            brakes += strcmp(dec, "BRAKE") == 0;
        } else {
            safe = 1;
        }
    }
    fclose(cf);
    memset(key, 0, sizeof key);
    printf("anchor-actuator: accepted %d authenticated command(s) (%d BRAKE)\n", accepted, brakes);
    if (!okn)
        printf("anchor-actuator: no valid session challenge; holding the vehicle in its safe state\n");
    else if (safe)
        printf("anchor-actuator: rejected command %d (not authentic or out of sequence); holding the vehicle in its safe state\n",
               last + 1);
    return safe || !accepted ? 1 : 0;
}
