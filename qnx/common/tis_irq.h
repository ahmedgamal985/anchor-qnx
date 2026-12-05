/*
 * Interrupt-driven TIS waits on QNX OS 8.0 (shared by the TCTI module and the
 * /dev/tpm0 resource manager).
 *
 * A dedicated thread attaches to the TPM's interrupt with QNX 8.0's
 * InterruptAttachThread() and blocks in InterruptWait(); each interrupt is
 * acknowledged in TPM_INT_STATUS (write 1 to clear) before the line is
 * unmasked again, then counted and broadcast. The TIS core's hal->wait_event
 * (tis_irq_wait) sleeps on that count, so a waiting command wakes when the TPM
 * signals dataAvail, stsValid, localityChange or commandReady instead of
 * polling the status register. The core caps each wait at TIS_IRQ_SLICE_US, so
 * a lost interrupt costs at most one slice, never a hang.
 *
 * The thread belongs to the process that started it. If that process forks
 * (a daemon detaching), the child attaches again on its first wait; if it
 * cannot (no interrupt ability), the device goes back to polling.
 *
 * Needs the "interrupt:<n>" ability (procmgr ability PROCMGR_AID_INTERRUPT).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef ANCHOR_TIS_IRQ_H
#define ANCHOR_TIS_IRQ_H

#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/neutrino.h>

#include "tis_core.h"

typedef struct tis_irq {
    int               irq;          /* interrupt number, -1 = none */
    int               id;           /* InterruptAttachThread id    */
    int               attach_errno; /* 0 once attached             */
    int               started;
    pid_t             pid;          /* process the thread runs in  */
    pthread_t         thr;
    pthread_mutex_t   mu;
    pthread_cond_t    cv;
    unsigned          count;        /* interrupts seen             */
    unsigned          seen;         /* last count reported         */
    volatile uint8_t *regs;         /* the TPM's mapped registers  */
    tis_dev_t        *dev;          /* for the active locality     */
} tis_irq_t;

static void *tis_irq_thread(void *arg)
{
    tis_irq_t *q = arg;
    int id = InterruptAttachThread(q->irq, _NTO_INTR_FLAGS_NO_UNMASK);

    pthread_mutex_lock(&q->mu);
    q->id = id;
    q->attach_errno = id == -1 ? (errno ? errno : EPERM) : 0;
    q->started = 1;
    pthread_cond_broadcast(&q->cv);
    pthread_mutex_unlock(&q->mu);
    if (id == -1)
        return NULL;

    for (;;) {
        /* Unmasks the line (masked at attach and after each delivery), then blocks. */
        if (InterruptWait(_NTO_INTR_WAIT_FLAGS_UNMASK, NULL) == -1) {
            if (errno == EINTR)
                continue;
            break;
        }
        volatile uint32_t *st = (volatile uint32_t *)(q->regs + q->dev->loc_base + TIS_REG_INT_STATUS);
        uint32_t v = *st;
        if (v == 0 || v == 0xFFFFFFFFu)
            continue;                  /* not this TPM (shared line) */
        *st = v;                       /* acknowledge: write 1 to clear */
        pthread_mutex_lock(&q->mu);
        q->count++;
        pthread_cond_broadcast(&q->cv);
        pthread_mutex_unlock(&q->mu);
    }
    return NULL;
}

/* Starts the interrupt thread in this process. Returns 0 or an errno value. */
static inline int tis_irq_attach(tis_irq_t *q)
{
    pthread_attr_t a;
    int rc;

    q->started = 0;
    q->attach_errno = 0;
    q->pid = getpid();
    pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    rc = pthread_create(&q->thr, &a, tis_irq_thread, q);
    pthread_attr_destroy(&a);
    if (rc != 0)
        return rc;
    pthread_mutex_lock(&q->mu);
    while (!q->started)
        pthread_cond_wait(&q->cv, &q->mu);
    rc = q->attach_errno;
    pthread_mutex_unlock(&q->mu);
    return rc;
}

/* Sets up the waiter for interrupt `irq` of the TPM mapped at `regs`. */
static inline int tis_irq_start(tis_irq_t *q, int irq, volatile uint8_t *regs, tis_dev_t *dev)
{
    pthread_condattr_t ca;

    memset(q, 0, sizeof *q);
    q->irq = irq;
    q->id = -1;
    q->regs = regs;
    q->dev = dev;
    pthread_mutex_init(&q->mu, NULL);
    pthread_condattr_init(&ca);
    pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
    pthread_cond_init(&q->cv, &ca);
    pthread_condattr_destroy(&ca);
    return tis_irq_attach(q);
}

/*
 * Gives the interrupt back (after a failed self-test): the waiting thread's
 * InterruptWait() then fails and the thread ends, so `pidin irqs` no longer
 * lists it.
 */
static inline void tis_irq_stop(tis_irq_t *q)
{
    if (q->id != -1 && q->pid == getpid())
        (void)InterruptDetach(q->id);
    q->id = -1;
}

/* hal->wait_event: 1 if an interrupt came that was not reported yet, 0 on timeout. */
static inline int tis_irq_wait(tis_irq_t *q, uint32_t max_us)
{
    struct timespec dl;
    int got;

    if (q->pid != getpid() && tis_irq_attach(q) != 0) {
        tis_disable_interrupts(q->dev);   /* forked child without the ability: poll */
        return 0;
    }
    clock_gettime(CLOCK_MONOTONIC, &dl);
    dl.tv_sec += (time_t)(max_us / 1000000u);
    dl.tv_nsec += (long)(max_us % 1000000u) * 1000L;
    if (dl.tv_nsec >= 1000000000L) {
        dl.tv_sec++;
        dl.tv_nsec -= 1000000000L;
    }
    pthread_mutex_lock(&q->mu);
    while (q->count == q->seen)
        if (pthread_cond_timedwait(&q->cv, &q->mu, &dl) == ETIMEDOUT)
            break;
    got = q->count != q->seen;
    q->seen = q->count;
    pthread_mutex_unlock(&q->mu);
    return got;
}

#endif /* ANCHOR_TIS_IRQ_H */
