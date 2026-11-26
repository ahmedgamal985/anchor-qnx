/*
 * anchor-actuator - the brake controller's side of the attested-model demo.
 *
 * Accepts a driving command only if it carries a valid HMAC-SHA256 made with
 * the actuator key provisioned into this controller at the factory, and only
 * in increasing sequence order (no replay). The model loader can make that MAC
 * only with the key the TPM releases for the approved model. Any rejected
 * command puts the vehicle in its safe state.
 *
 *   anchor-actuator -k keyfile cmdfile
 *
 * Command lines: CMD <seq> <GO|SLOW|BRAKE> <64 hex MAC or ->
 * Exit 0 if every command was authentic, 1 otherwise.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#define _POSIX_C_SOURCE 200809L

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "hmac_sha256.h"

static int unhex(const char *s, uint8_t out[32])
{
    if (strlen(s) != 64)
        return -1;
    for (int i = 0; i < 32; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1)
            return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

int main(int argc, char **argv)
{
    const char *keyfile = NULL;
    int opt;

    while ((opt = getopt(argc, argv, "k:")) != -1) {
        if (opt != 'k') {
            fprintf(stderr, "usage: anchor-actuator -k keyfile cmdfile\n");
            return 2;
        }
        keyfile = optarg;
    }
    if (!keyfile || argc - optind != 1) {
        fprintf(stderr, "usage: anchor-actuator -k keyfile cmdfile\n");
        return 2;
    }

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

    FILE *cf = fopen(argv[optind], "r");
    if (!cf) {
        perror("anchor-actuator");
        return 2;
    }
    char line[256], dec[16], machex[80], msg[64];
    int seq, last = 0, accepted = 0, rejected = 0, brakes = 0;
    while (fgets(line, sizeof line, cf)) {
        uint8_t mac[32], want[32];
        if (sscanf(line, "CMD %d %15s %79s", &seq, dec, machex) != 3)
            continue;
        int n = snprintf(msg, sizeof msg, "%d:%s", seq, dec);
        hmac_sha256(key, klen, msg, (size_t)n, want);
        if (seq > last && unhex(machex, mac) == 0 && hmac_equal(mac, want)) {
            accepted++;
            last = seq;
            brakes += strcmp(dec, "BRAKE") == 0;
        } else {
            rejected++;
        }
    }
    fclose(cf);
    memset(key, 0, sizeof key);
    printf("anchor-actuator: accepted %d authenticated command(s) (%d BRAKE)\n", accepted, brakes);
    if (rejected)
        printf("anchor-actuator: rejected %d unauthenticated command(s); holding the vehicle in its safe state\n",
               rejected);
    return rejected || !accepted ? 1 : 0;
}
