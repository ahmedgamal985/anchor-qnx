#!/usr/bin/env bash
# Checks host/anchor_firmware.py's Authenticode (PE/COFF) hash, the value UEFI
# firmware extends into PCR 4 for a boot application, against an independent
# implementation: osslsigncode. The hash must also be the same before and
# after the image is signed (the signature and checksum are not hashed).
#
# Needs: systemd-boot-efi (a real EFI application), sbsigntool, osslsigncode, openssl.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
W="$ROOT/build/authenticode"
rm -rf "$W" && mkdir -p "$W"
EFI=$(find /usr/lib/systemd/boot /usr/lib/shim /usr/share -name "*x64.efi" 2>/dev/null | head -1 || true)
echo "EFI application: ${EFI:-none}"
[ -n "$EFI" ] || { echo "FAIL  no EFI application found (install systemd-boot-efi)"; exit 1; }
cp "$EFI" "$W/app.efi"
openssl req -new -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=anchor test" \
    -keyout "$W/key.pem" -out "$W/cert.pem" 2> "$W/openssl.log" || { cat "$W/openssl.log"; exit 1; }
sbsign --key "$W/key.pem" --cert "$W/cert.pem" --output "$W/signed.efi" "$W/app.efi"

ours=$(python3 "$ROOT/host/anchor_firmware.py" --hash "$W/app.efi")
ours_signed=$(python3 "$ROOT/host/anchor_firmware.py" --hash "$W/signed.efi")
# osslsigncode exits non-zero (it does not trust the throw-away test
# certificate) but still prints the digest it calculated.
osslsigncode verify -in "$W/signed.efi" > "$W/osslsigncode.txt" 2>&1 || true
theirs=$(sed -n 's/.*[Cc]alculated message digest *: *\([0-9A-Fa-f]*\).*/\1/p' "$W/osslsigncode.txt" | head -1 | tr 'A-F' 'a-f')
echo "anchor (unsigned): $ours"
echo "anchor (signed):   $ours_signed"
echo "osslsigncode:      ${theirs:-?}"
if [ "$ours" = "$ours_signed" ] && [ "$ours" = "$theirs" ]; then
    echo "PASS  Authenticode hash of $(basename "$EFI") matches osslsigncode, signed and unsigned"
else
    echo "FAIL  Authenticode hash mismatch"; head -30 "$W/osslsigncode.txt"; exit 1
fi
