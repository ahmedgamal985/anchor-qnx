#!/usr/bin/env bash
# Installs QNX SDP 8.0 headless on Linux (GitHub Codespaces or any x86_64 host),
# following QNX's "Unattended installation on Linux or macOS" guide:
#   https://www.qnx.com/developers/docs/qsc/com.qnx.doc.qsc.inst_larg_org/topic/create_headless_installation_linux_macos.html
#
# It asks for your myQNX email and password once. The password is read without
# echo, is never written to disk, and is cleared when the script ends. The login
# cookie is deleted at the end too.
#
# Prerequisite: the QNX Everywhere license has been accepted AND deployed to
# yourself at https://www.qnx.com/account/dashboard/
#
# Usage: bash tools/install-qnx-sdp.sh        Result: ~/qnx800 and ~/qnxinstall
set -euo pipefail

QSC_URL="https://www.qnx.com/download/download/79441/qnx-setup-2.0.4-202501021438-linux.run"
QSC_MD5="bca161a97ab3e14189cf8e7c8227fb7d"
SDP_DIR="${SDP_DIR:-$HOME/qnx800}"
QSC_DIR="${QSC_DIR:-$HOME/qnxinstall}"   # Cloud Shell: QSC_DIR=/tmp/qnxinstall (home is only 5 GB)
CLT="$QSC_DIR/qnxsoftwarecenter/qnxsoftwarecenter_clt"
WORK="$(mktemp -d)"
COOKIES="$HOME/.qnx/myqnxcookies.auth"

cleanup() {
    unset MYQNX_PASSWORD
    rm -f "$COOKIES"
    rm -rf "$WORK"
}
trap cleanup EXIT

mkdir -p "$HOME/.qnx"
chmod 700 "$HOME/.qnx"

read -r -p "myQNX email: " MYQNX_USER
read -r -s -p "myQNX password (hidden): " MYQNX_PASSWORD
echo
export MYQNX_USER MYQNX_PASSWORD

echo "[1/6] Logging in to myQNX"
# The password goes to curl on stdin, not on its command line.
printf '%s' "$MYQNX_PASSWORD" | curl -s --cookie-jar "$COOKIES" \
    --form "userlogin=$MYQNX_USER" --form "password=<-" \
    -X POST https://www.qnx.com/account/login.html -o "$WORK/login.html"
curl -s -L --cookie "$COOKIES" https://www.qnx.com/account/index.html -o "$WORK/account.html"
if ! grep -qi "My Personal Information" "$WORK/account.html"; then
    echo "Login failed. Check the email and password (letters and digits only)." >&2
    exit 1
fi

echo "[2/6] Downloading the QNX Software Center installer"
curl -s -L --cookie "$COOKIES" "$QSC_URL" -o "$WORK/qnx-setup-lin.run"
got_md5=$(md5sum "$WORK/qnx-setup-lin.run" | cut -d' ' -f1)
if [ "$got_md5" != "$QSC_MD5" ]; then
    echo "Checksum mismatch ($got_md5), refusing to run the installer." >&2
    exit 1
fi
chmod a+x "$WORK/qnx-setup-lin.run"

echo "[3/6] Installing the QNX Software Center into $QSC_DIR"
"$WORK/qnx-setup-lin.run" force-override disable-auto-start agree-to-license-terms "$QSC_DIR" >/dev/null

echo "[4/6] Activating your QNX Everywhere license"
"$CLT" -syncLicenseKeys -myqnx.user="$MYQNX_USER" -myqnx.password="$MYQNX_PASSWORD" \
    -activateAll -listLicenseKeys

echo "[5/6] Fetching package metadata"
"$CLT" -mirror -myqnx.user="$MYQNX_USER" -myqnx.password="$MYQNX_PASSWORD" >/dev/null

echo "[6/6] Installing QNX SDP 8.0 into $SDP_DIR (this takes a while)"
"$CLT" -cleanInstall -destination "$SDP_DIR" -installBaseline com.qnx.qnx800 \
    -myqnx.user="$MYQNX_USER" -myqnx.password="$MYQNX_PASSWORD"

echo
echo "Done. Load the environment with:  source $SDP_DIR/qnxsdp-env.sh"
ls "$SDP_DIR"
du -sh "$SDP_DIR" "$HOME/.qnx" "$QSC_DIR" 2>/dev/null || true
df -h "$HOME" | tail -1
