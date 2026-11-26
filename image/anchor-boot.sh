#!/bin/sh
# Anchor early boot: hash every file of the boot image (kernel, startup
# scripts, drivers, libraries) and extend it into PCR 9 through QNX's TPM
# resource manager, one event-log line per file. Runs from the IFS start-up
# script, before the system partition is mounted and before any service.
echo "---> Anchor: measuring the boot image into PCR 9"
/proc/boot/anchor-measure -q -L /proc/boot/libtcti_tabrm.so.1 -p 9 \
    -l /dev/shmem/anchor-events.jsonl /proc/boot/*
