/*
 * Anchor: one driver per TPM. A TPM runs one command at a time on one FIFO;
 * two drivers on the same registers would interleave commands and could read
 * each other's responses. Each driver claims the TPM's register window with a
 * lock file in /dev/shmem that names its process; a claim left by a process
 * that no longer exists is taken over.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef ANCHOR_TIS_OWNER_H
#define ANCHOR_TIS_OWNER_H

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct tis_owner { char path[64]; int held; } tis_owner_t;

/* Returns 0 when this process owns the TPM at `base`; -1 (errno EBUSY, and
   *other set to the owner's PID) when another live process does. */
static inline int tis_owner_claim(tis_owner_t *o, uint64_t base, long *other)
{
    snprintf(o->path, sizeof o->path, "/dev/shmem/anchor-tis-%llx.owner", (unsigned long long)base);
    o->held = 0;
    for (int tries = 0; tries < 3; tries++) {
        int fd = open(o->path, O_WRONLY | O_CREAT | O_EXCL, 0644);
        if (fd >= 0) {
            char b[24];
            int n = snprintf(b, sizeof b, "%ld\n", (long)getpid());
            if (n > 0 && write(fd, b, (size_t)n) == n)
                o->held = 1;
            close(fd);
            return 0;
        }
        if (errno != EEXIST)
            return 0;               /* no shared memory file system: nothing to coordinate */
        char b[24] = { 0 };
        long pid = 0;
        fd = open(o->path, O_RDONLY);
        if (fd >= 0) {
            if (read(fd, b, sizeof b - 1) > 0)
                pid = strtol(b, NULL, 10);
            close(fd);
        }
        if (pid > 0 && pid != (long)getpid() && (kill((pid_t)pid, 0) == 0 || errno == EPERM)) {
            if (other)
                *other = pid;
            errno = EBUSY;
            return -1;
        }
        unlink(o->path);            /* stale: its owner is gone */
    }
    errno = EBUSY;
    return -1;
}

/* After fork()/procmgr_daemon(), record the new process as the owner. */
static inline void tis_owner_update(tis_owner_t *o)
{
    if (!o->held)
        return;
    int fd = open(o->path, O_WRONLY | O_TRUNC);
    if (fd >= 0) {
        char b[24];
        int n = snprintf(b, sizeof b, "%ld\n", (long)getpid());
        if (n > 0 && write(fd, b, (size_t)n) != n)
            o->held = 0;
        close(fd);
    }
}

static inline void tis_owner_release(tis_owner_t *o)
{
    if (o->held)
        unlink(o->path);
    o->held = 0;
}

#endif
