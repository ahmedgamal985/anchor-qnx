/*
 * Anchor - how the device-side programs reach the TPM: a TPM character device
 * (/dev/tpm0), a TSS2 TCTI library (e.g. QNX's tabrm client), or a swtpm TCP
 * command port (tests). Shared by anchor-measure and anchor-infer.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef ANCHOR_TPM_H
#define ANCHOR_TPM_H

#include "tpm2_cmd.h"

typedef struct anchor_tpm {
    tpm2_conn_t conn;
    int         fd;         /* device or TCP socket, -1 if none */
    void       *lib;        /* TCTI library handle */
    void       *tcti;       /* TCTI context */
} anchor_tpm_t;

/*
 * Opens one transport: tcti ("lib[:config]") if given, else tcp ("host:port")
 * if given, else dev. Returns the connection, or NULL after printing why
 * (prefixed with prog).
 */
tpm2_conn_t *anchor_tpm_open(anchor_tpm_t *t, const char *dev, const char *tcti,
                             const char *tcp, const char *prog);

/* Closes the transport (idempotent); frees the TPM for other users. */
void anchor_tpm_close(anchor_tpm_t *t);

#endif
