#!/usr/bin/env bash
# Adds packages to an existing QNX SDP 8.0 install (e.g. the QEMU aarch64 "virt"
# board support, which provides startup-qemu-virt for ARCH=aarch64le runs).
#
# It asks for your myQNX email and password once. The password is read without
# echo, is never written to disk, and is cleared when the script ends. The
# Software Center goes to /tmp (Cloud Shell's home is only 5 GB).
#
# Usage: bash tools/install-qnx-package.sh [regex]   (default: the QEMU virt board package)
#   Lists the packages whose id matches the regex, then installs them into ~/qnx800.
set -euo pipefail

PATTERN="${1:-^com.qnx.qnx800.target.qemuvirt$}"
QSC_URL="https://www.qnx.com/download/download/79441/qnx-setup-2.0.4-202501021438-linux.run"
QSC_MD5="bca161a97ab3e14189cf8e7c8227fb7d"
SDP_DIR="${SDP_DIR:-$HOME/qnx800}"
QSC_DIR="${QSC_DIR:-/tmp/qnxinstall}"
CLT="$QSC_DIR/qnxsoftwarecenter/qnxsoftwarecenter_clt"
WORK="$(mktemp -d)"
COOKIES="$HOME/.qnx/myqnxcookies.auth"

cleanup() { unset MYQNX_PASSWORD; rm -f "$COOKIES"; rm -rf "$WORK"; }
trap cleanup EXIT
mkdir -p "$HOME/.qnx" && chmod 700 "$HOME/.qnx"

read -r -p "myQNX email: " MYQNX_USER
read -r -s -p "myQNX password (hidden): " MYQNX_PASSWORD
echo
export MYQNX_USER MYQNX_PASSWORD
AUTH=(-myqnx.user="$MYQNX_USER" -myqnx.password="$MYQNX_PASSWORD")

if [ ! -x "$CLT" ]; then
    echo "[1/4] Downloading and installing the QNX Software Center into $QSC_DIR"
    printf '%s' "$MYQNX_PASSWORD" | curl -s --cookie-jar "$COOKIES" \
        --form "userlogin=$MYQNX_USER" --form "password=<-" \
        -X POST https://www.qnx.com/account/login.html -o "$WORK/login.html"
    curl -s -L --cookie "$COOKIES" "$QSC_URL" -o "$WORK/qnx-setup-lin.run"
    [ "$(md5sum "$WORK/qnx-setup-lin.run" | cut -d' ' -f1)" = "$QSC_MD5" ] \
        || { echo "Download failed or checksum mismatch (login problem?)." >&2; exit 1; }
    chmod a+x "$WORK/qnx-setup-lin.run"
    "$WORK/qnx-setup-lin.run" force-override disable-auto-start agree-to-license-terms "$QSC_DIR" >/dev/null
fi

echo "[2/4] Activating your license and fetching package metadata"
"$CLT" -syncLicenseKeys "${AUTH[@]}" -activateAll > /dev/null
"$CLT" -mirror "${AUTH[@]}" > /dev/null

echo "[3/4] Packages matching '$PATTERN'"
"$CLT" -listAccessible "${AUTH[@]}" > "$WORK/packages.txt" 2>&1 || true
# Lines look like "com.qnx.qnx800.target.qemuvirt=0.1.0.00123T2025..."; match the id only.
mapfile -t IDS < <(grep -oE "^com\.qnx\.[A-Za-z0-9_.]*" "$WORK/packages.txt" | sort -u | grep -iE "$PATTERN")
printf '  %s\n' "${IDS[@]}"
[ ${#IDS[@]} -gt 0 ] || { echo "No package id matches '$PATTERN'. Full list: /tmp/qnx-packages.txt" >&2; cp "$WORK/packages.txt" /tmp/qnx-packages.txt; exit 1; }

# This Software Center does not know the existing SDP (it was installed by an
# earlier one), so install each package on its own into an empty folder
# (-unmanaged: no baseline, no dependency resolution) and add its files to the
# SDP without overwriting anything that is already there.
echo "[4/4] Installing into $SDP_DIR: ${IDS[*]}"
for id in "${IDS[@]}"; do
    STAGE="/tmp/qnxpkg/$id"
    rm -rf "$STAGE" && mkdir -p "$STAGE"
    "$CLT" -unmanaged -installPackage "$id" -destination "$STAGE" "${AUTH[@]}"
    find "$STAGE" -type f -path "*/target/*" | sed "s|^$STAGE/||" | tee "$STAGE.files"
    [ -d "$STAGE/target" ] && cp -rn "$STAGE/target/." "$SDP_DIR/target/"
done
find "$SDP_DIR/target/qnx/aarch64le" -name "startup-*" | head
