#!/usr/bin/env bash
# Builds Anchor's QNX 8.0 programs with the QNX SDP (qcc). Output: build/qnx/
# (ARCH=aarch64le: build/qnx-aarch64le/)
# Prints one line per target ("BUILD <name> OK|FAIL") and the first errors.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SDP="${QNX_SDP:-$HOME/qnx800}"
case "${ARCH:-x86_64}" in
x86_64)    OUT="$ROOT/build/qnx";           VARIANT="${VARIANT:-gcc_ntox86_64}" ;;
aarch64le) OUT="$ROOT/build/qnx-aarch64le"; VARIANT="${VARIANT:-gcc_ntoaarch64le}" ;;
*) echo "ARCH must be x86_64 or aarch64le"; exit 2 ;;
esac
mkdir -p "$OUT"
# shellcheck disable=SC1091
source "$SDP/qnxsdp-env.sh" > /dev/null
CFLAGS=(-V"$VARIANT" -O2 -std=gnu11 -Wall -Wextra -Werror -I"$ROOT/core" -I"$ROOT/apps/common" -I"$ROOT/apps/anchor-infer")
LOG="$OUT/build.log"; : > "$LOG"
status=0

build() {   # name, sources..., then -- libs
    local name=$1; shift
    local srcs=() libs=()
    while [ $# -gt 0 ] && [ "$1" != "--" ]; do srcs+=("$1"); shift; done
    [ "${1:-}" = "--" ] && shift && libs=("$@")
    echo "== $name" >> "$LOG"
    if qcc "${CFLAGS[@]}" "${srcs[@]}" -o "$OUT/$name" "${libs[@]}" >> "$LOG" 2>&1; then
        echo "BUILD $name OK ($(stat -c %s "$OUT/$name") bytes)"
    else
        echo "BUILD $name FAIL"; status=1
    fi
}

build devtpm-tis "$ROOT/qnx/devtpm-tis/devtpm_tis.c" "$ROOT/core/tis_core.c" \
      "$ROOT/core/tpm2_cmd.c" -- -lslog2
# Measure-then-exec through one descriptor where the C library has fexecve().
FEX=(); grep -q fexecve "$QNX_TARGET/usr/include/unistd.h" 2>/dev/null && FEX=(-DANCHOR_HAVE_FEXECVE)
build anchor-measure "$ROOT/apps/anchor-measure/anchor_measure.c" "$ROOT/apps/common/anchor_tpm.c" \
      "$ROOT/core/sha256.c" "$ROOT/core/tpm2_cmd.c" "${FEX[@]}" -- -lsocket
build anchor-infer "$ROOT/apps/anchor-infer/anchor_infer.c" "$ROOT/apps/anchor-infer/anm_model.c" \
      "$ROOT/apps/common/anchor_tpm.c" "$ROOT/apps/common/hmac_sha256.c" "$ROOT/core/sha256.c" \
      "$ROOT/core/tpm2_cmd.c" -- -lsocket -lm
build anchor-actuator "$ROOT/apps/anchor-actuator/anchor_actuator.c" "$ROOT/apps/common/hmac_sha256.c" \
      "$ROOT/core/sha256.c"
build anchor-unhex "$ROOT/apps/anchor-unhex/anchor_unhex.c"
build anchor-fetch "$ROOT/apps/anchor-fetch/anchor_fetch.c" -- -lsocket
build libtcti-tis.so.1 "$ROOT/qnx/tcti-tis/tcti_tis.c" "$ROOT/core/tis_core.c" "$ROOT/core/tpm2_cmd.c" \
      -- -shared -fPIC -Wl,-soname,libtcti-tis.so.1

if [ $status -ne 0 ]; then
    echo "---- first errors:"
    grep -m 15 -E "error|warning|undefined" "$LOG" | sed "s|$ROOT/||g"
fi
exit $status
