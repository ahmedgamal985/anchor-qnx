#!/bin/sh
# Anchor early boot: measure every file of the boot image (kernel, start-up
# scripts, drivers, libraries) into PCR 9 through QNX's TPM resource manager,
# one event per file, in a TCG binary log and a readable JSON log. Runs from
# the IFS start-up script, before the system partition is mounted.
#
# anchor-measure -r walks /proc/boot completely (hidden files and
# sub-directories included) in byte order of the names; -k measures the kernel
# (procnto*) in ELF read-only mode, because the start-up code fills in its
# writable data at every boot. The host computes the same order and hashes.
#
# A file that cannot be measured is reported here and is missing from PCR 9,
# so the verifier reports the device as not trusted.
TCTI=/proc/boot/libtcti_tabrm.so.1
LOG=/dev/shmem/anchor-events.jsonl
BIN=/dev/shmem/anchor-events.bin    # the same events as a TCG binary event log
echo "---> Anchor: measuring the boot image into PCR 9"
/proc/boot/anchor-measure -q -r -k -L $TCTI -p 9 -l $LOG -b $BIN /proc/boot \
    || echo "---> Anchor: WARNING: some boot files were not measured (device will not attest)"
