#!/usr/bin/env bash
# Collects reference material from the QNX SDP in Cloud Shell and publishes it
# to the cs-out branch: the TCTI header, mkqnximage's layout and its
# customisation snippets, and the QEMU run script.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SDP="${QNX_SDP:-$HOME/qnx800}"
MK="$SDP/host/common/mkqnximage"
O=/tmp/inspect
rm -rf "$O" && mkdir -p "$O/snippets" "$O/inputs"

cp "$SDP/target/qnx/usr/include/tss2/tss2_tcti.h" "$SDP/target/qnx/usr/include/tss2/tss2_common.h" "$O/" 2>/dev/null
cp "$SDP/target/qnx/usr/include/tss2/tss2_tpm2_types.h" "$O/" 2>/dev/null
(cd "$MK" && find . -maxdepth 3 | sort) > "$O/mkqnximage-tree.txt"
cp "$MK"/snippets/* "$O/snippets/" 2>/dev/null
cp "$MK"/inputs/* "$O/inputs/" 2>/dev/null
for f in "$MK"/*runimage* "$MK"/scripts/*run* "$MK"/opt_scripts/opt_type "$MK"/opt_scripts/opt_boot-mode; do
    [ -f "$f" ] && cp "$f" "$O/"
done
grep -rn "qemu-system\|-device\|-drive\|QEMU_ARGS\|qemu_args" "$MK" 2>/dev/null | head -80 > "$O/qemu-grep.txt"
ls -la "$SDP/target/qnx/x86_64/usr/bin" | grep -c tpm2_ > "$O/tpm2-tool-count.txt"
nm -D "$SDP/target/qnx/x86_64/lib/libtcti_tabrm.so.1" 2>/dev/null | grep -i " T " > "$O/libtcti_tabrm-syms.txt"
strings "$SDP/target/qnx/x86_64/sbin/tabrm" | grep -iE "tcti|Tss2_Tcti_Info|dlopen|mod_config|json|\.so" | head -60 > "$O/tabrm-strings.txt"

bash "$ROOT/tools/cs-push.sh" "$O"
