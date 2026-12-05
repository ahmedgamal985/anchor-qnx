/*
 * Register-level TIS FIFO simulator for unit tests, with fault injection.
 * Models locality 0 of a TPM 2.0 the way QEMU's tpm-tis exposes it.
 * Time is virtual: sleep_us advances the clock, so timeouts run instantly.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef ANCHOR_SIM_TIS_H
#define ANCHOR_SIM_TIS_H

#include <stddef.h>
#include <stdint.h>

#include "../tis_core.h"

typedef enum {
    SIM_IDLE, SIM_READY, SIM_RECEPTION, SIM_EXECUTION, SIM_COMPLETION
} sim_state_t;

/* Produces a response for a command. Returns the response length. */
typedef size_t (*sim_process_fn)(void *user, const uint8_t *cmd, size_t cmd_len,
                                 uint8_t *rsp, size_t rsp_cap);

typedef struct sim_faults {
    int      no_device;          /* DID_VID reads all ones                     */
    int      deny_locality;      /* requestUse is ignored                      */
    int      never_ready;        /* commandReady is ignored                    */
    int      never_complete;     /* command never finishes (until cancel)      */
    int      expect_drops_at;    /* if > 0, Expect clears after this many bytes */
    int      expect_more;        /* Expect stays set after the last byte       */
    int      extra_bytes;        /* response FIFO holds this many extra bytes  */
    int      tpm12_family;       /* a TPM 1.2: family bits 00, 1.2 reply tags  */
    int      no_family_bits;     /* a TPM 2.0 whose STS family bits read 00    */
    int      burst_in_idle;      /* Idle state still reports a burst count     */
    int      crb_interface;      /* INTERFACE_ID says CRB                      */
    uint32_t burst_zero_polls;   /* burst count reads 0 this many times first  */
    uint64_t exec_delay_us;      /* virtual time a command takes               */
    int      lost_irqs;          /* interrupts are never delivered            */
} sim_faults_t;

typedef struct sim_tis {
    /* configuration */
    uint32_t       burst;        /* bytes per burst, 1..0xFFFF */
    sim_faults_t   f;
    sim_process_fn process;
    void          *user;

    /* state */
    sim_state_t    state;
    int            active;       /* locality 0 is active */
    uint8_t        cmd[TPM_BUFSIZE_MAX];
    size_t         cmd_len;
    uint8_t        rsp[TPM_BUFSIZE_MAX + 64];
    size_t         rsp_len;
    size_t         rsp_off;
    uint64_t       clock_us;
    uint64_t       done_at_us;
    uint32_t       zero_polls_left;
    uint32_t       int_enable;   /* TPM_INT_ENABLE */
    uint32_t       int_status;   /* TPM_INT_STATUS (pending events) */

    /* counters for assertions */
    unsigned       commands_run;
    unsigned       cancels;
    unsigned       aborts;
    unsigned       fifo_writes;  /* every write to the data FIFO, accepted or not */
    uint64_t       sleeps;
    unsigned       irqs;         /* interrupts delivered through wait_event */
    unsigned       irq_timeouts; /* wait_event calls that ended without one */
} sim_tis_t;

void sim_init(sim_tis_t *s, sim_process_fn fn, void *user);
void sim_hal(sim_tis_t *s, tis_hal_t *hal);
/* Gives the HAL an interrupt wait (hal->wait_event) backed by the simulator. */
void sim_enable_irq(sim_tis_t *s, tis_hal_t *hal);

#endif
