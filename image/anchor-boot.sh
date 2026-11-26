#!/bin/sh
# Anchor early boot: hash every file of the boot image (kernel, start-up
# scripts, drivers, libraries) and extend it into PCR 9 through QNX's TPM
# resource manager, one event-log line per file. Runs from the IFS start-up
# script, before the system partition is mounted and before any service.
#
# The kernel (procnto*) is measured in ELF read-only mode (-e): its code and
# constants, not the data that the start-up code fills in at every boot.
TCTI=/proc/boot/libtcti_tabrm.so.1
LOG=/dev/shmem/anchor-events.jsonl
BIN=/dev/shmem/anchor-events.bin    # the same events as a TCG binary event log
echo "---> Anchor: measuring the boot image into PCR 9"
set --
for f in /proc/boot/*; do
    case "$f" in
    */procnto*) ;;
    *) set -- "$@" "$f" ;;
    esac
done
/proc/boot/anchor-measure -q -L $TCTI -p 9 -l $LOG -b $BIN "$@"
/proc/boot/anchor-measure -q -e -L $TCTI -p 9 -l $LOG -b $BIN /proc/boot/procnto*
