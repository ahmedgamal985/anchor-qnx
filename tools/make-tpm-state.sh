#!/usr/bin/env bash
# Creates a fresh software TPM 2.0 state the way a TPM leaves the factory:
# an endorsement key (RSA 2048, TCG default template) whose certificate is in
# NV index 0x01c00002, signed by a "manufacturer" CA. The CA is local
# (swtpm_localca) and lives in CA_DIR; its root certificate is what a verifier
# trusts, just as it would trust Infineon's or Nuvoton's root for real chips.
#
# Usage: tools/make-tpm-state.sh STATE_DIR CA_DIR
# Prints the CA certificate paths (issuer, root), one per line.
set -euo pipefail

STATE=$1; CA=$2
mkdir -p "$STATE" "$CA"
STATE=$(cd "$STATE" && pwd); CA=$(cd "$CA" && pwd)

LOCALCA=$(command -v swtpm_localca || true)
[ -n "$LOCALCA" ] || LOCALCA=/usr/share/swtpm/swtpm-localca
[ -x "$LOCALCA" ] || { echo "swtpm_localca not found (install swtpm-tools)" >&2; exit 1; }

cat > "$CA/swtpm_setup.conf" <<EOF
create_certs_tool = $LOCALCA
create_certs_tool_config = $CA/swtpm-localca.conf
create_certs_tool_options = $CA/swtpm-localca.options
active_pcr_banks = sha256
EOF
cat > "$CA/swtpm-localca.conf" <<EOF
statedir = $CA
signingkey = $CA/signkey.pem
issuercert = $CA/issuercert.pem
certserial = $CA/certserial
EOF
cat > "$CA/swtpm-localca.options" <<EOF
--platform-manufacturer Anchor
--platform-version 2.1
--platform-model QEMU
EOF

swtpm_setup --tpm2 --tpmstate "$STATE" --config "$CA/swtpm_setup.conf" \
    --create-ek-cert --lock-nvram --overwrite --logfile "$CA/swtpm_setup.log" > /dev/null \
    || { echo "swtpm_setup failed:" >&2; tail -20 "$CA/swtpm_setup.log" >&2; exit 1; }

ROOT_CERT=$(ls "$CA"/*rootca-cert.pem 2>/dev/null | head -1)
[ -f "$CA/issuercert.pem" ] && [ -n "$ROOT_CERT" ] \
    || { echo "CA certificates missing in $CA" >&2; ls "$CA" >&2; exit 1; }
echo "$CA/issuercert.pem"
echo "$ROOT_CERT"
