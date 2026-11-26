#!/usr/bin/env bash
# Installs QNX SDP 8.0 on a Windows host from Git Bash, per user (no admin),
# following QNX's "Unattended installation on Windows" guide:
#   https://www.qnx.com/developers/docs/qsc/com.qnx.doc.qsc.inst_larg_org/topic/create_headless_installation_windows.html
#
# Asks for the myQNX email and password once (password not echoed, never
# written to disk). The login cookie and the downloaded installer are removed
# at the end.
#
# Prerequisite: the QNX Everywhere license is accepted and deployed to yourself
# at https://www.qnx.com/account/dashboard/
#
# Usage (Git Bash): bash tools/install-qnx-sdp-windows.sh
set -euo pipefail

QSC_URL="https://www.qnx.com/download/download/79443/qnx-setup-2.0.4-202501021438-win.exe"
QSC_MD5="53c0eb86d804ce9f60a562080ad50ad7"
QSC_PARENT="$USERPROFILE/QNX"
SDP_DIR="$USERPROFILE/qnx800"
WORK="$(mktemp -d)"
COOKIES="$USERPROFILE/.qnx/myqnxcookies.auth"

cleanup() {
    unset MYQNX_PASSWORD
    rm -f "$COOKIES"
    rm -rf "$WORK"
}
trap cleanup EXIT

mkdir -p "$USERPROFILE/.qnx"

read -r -p "myQNX email: " MYQNX_USER
read -r -s -p "myQNX password (hidden): " MYQNX_PASSWORD
echo

echo "[1/6] Logging in to myQNX"
curl -s --cookie-jar "$COOKIES" --form-string "userlogin=$MYQNX_USER" \
    --form-string "password=$MYQNX_PASSWORD" \
    -X POST https://www.qnx.com/account/login.html -o "$WORK/login.html"
curl -s -L --cookie "$COOKIES" https://www.qnx.com/account/index.html -o "$WORK/account.html"
if ! grep -qi "My Personal Information" "$WORK/account.html"; then
    echo "Login failed. Check the email and password (letters and digits only)." >&2
    exit 1
fi

echo "[2/6] Downloading the QNX Software Center installer (98 MB)"
curl -L --retry 5 --retry-delay 5 --connect-timeout 30 --progress-bar \
    --cookie "$COOKIES" "$QSC_URL" -o "$WORK/qnx-setup.exe"
got_md5=$(md5sum "$WORK/qnx-setup.exe" | cut -d' ' -f1)
if [ "$got_md5" != "$QSC_MD5" ]; then
    echo "Checksum mismatch ($got_md5), refusing to run the installer." >&2
    exit 1
fi
echo "      checksum OK ($got_md5)"

echo "[3/6] Installing the QNX Software Center for this user into $QSC_PARENT"
win_parent="$(cygpath -w "$QSC_PARENT")"
MSYS2_ARG_CONV_EXCL="*" "$WORK/qnx-setup.exe" /CurrentUser /S "/D=$win_parent"
CLT="$(find "$QSC_PARENT" -maxdepth 3 -iname 'qnxsoftwarecenter_clt*' | head -1)"
if [ -z "$CLT" ]; then
    echo "QNX Software Center did not install (blocked by policy?). Contents of $QSC_PARENT:" >&2
    ls -la "$QSC_PARENT" >&2 || true
    exit 1
fi
echo "      $CLT"

echo "[4/6] Activating your QNX Everywhere license"
"$CLT" -syncLicenseKeys -myqnx.user="$MYQNX_USER" -myqnx.password="$MYQNX_PASSWORD" \
    -activateAll -listLicenseKeys

echo "[5/6] Fetching package metadata"
"$CLT" -mirror -myqnx.user="$MYQNX_USER" -myqnx.password="$MYQNX_PASSWORD"

echo "[6/6] Installing QNX SDP 8.0 into $SDP_DIR (this takes a while)"
"$CLT" -cleanInstall -destination "$(cygpath -w "$SDP_DIR")" -installBaseline com.qnx.qnx800 \
    -myqnx.user="$MYQNX_USER" -myqnx.password="$MYQNX_PASSWORD"

echo
echo "Done. QNX SDP 8.0 is in $SDP_DIR"
ls "$SDP_DIR"
