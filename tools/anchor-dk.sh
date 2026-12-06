#!/usr/bin/env bash
# The vehicle data key under signed release policies (TPM2_PolicyAuthorize), the
# host's half. The factory seals the key into the TPM once, to "whatever policy the
# release signing key signs": no PCR value is in it, so a software update never has
# to reseal it. The release pipeline then signs one policy per release: that
# release's predicted PCR values, and "release counter <= this release", so an older
# release's signed policy stops working once a newer release has run on the device.
# Uses the TPM in $TPM2TOOLS_TCTI; the device's half is in image/anchor-selftest.sh.
#
#   anchor-dk.sh seal PUBKEY.pem HANDLE SECRET
#       factory: seal SECRET into the persistent HANDLE, to PolicyAuthorize(PUBKEY)
#   anchor-dk.sh sign KEY.pem PCRSEL PCRVALUES NVINDEX RELEASE OUT.pol OUT.sig
#       release pipeline: compute the policy (PCRSEL = PCRVALUES, and the counter at
#       NVINDEX <= RELEASE) in a trial session, and sign it with the release key
set -euo pipefail
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
q() { "$@" > /dev/null; }
fl() { tpm2_flushcontext -t > /dev/null 2>&1 || true; }

case "${1:-}" in
seal)
    [ $# -eq 4 ] || { sed -n '10,15p' "$0"; exit 2; }
    pub=$2 handle=$3 secret=$4
    q tpm2_loadexternal -C o -G rsa -u "$pub" -c "$T/key.ctx" -n "$T/key.name"; fl
    q tpm2_startauthsession -S "$T/trial.ctx"
    q tpm2_policyauthorize -S "$T/trial.ctx" -L "$T/auth.pol" -n "$T/key.name"
    q tpm2_flushcontext "$T/trial.ctx"
    q tpm2_createprimary -C o -c "$T/prim.ctx"; fl
    q tpm2_create -C "$T/prim.ctx" -L "$T/auth.pol" -i "$secret" -u "$T/dk.pub" -r "$T/dk.priv"; fl
    q tpm2_load -C "$T/prim.ctx" -u "$T/dk.pub" -r "$T/dk.priv" -c "$T/dk.ctx"; fl
    q tpm2_evictcontrol -C o -c "$T/dk.ctx" "$handle"; fl
    ;;
sign)
    [ $# -eq 8 ] || { sed -n '10,15p' "$0"; exit 2; }
    key=$2 sel=$3 vals=$4 nv=$5 rel=$6 pol=$7 sig=$8
    python3 -c 'import sys; open(sys.argv[1], "wb").write(int(sys.argv[2]).to_bytes(8, "big"))' "$T/rel.bin" "$rel"
    q tpm2_startauthsession -S "$T/trial.ctx"
    q tpm2_policypcr -S "$T/trial.ctx" -l "$sel" -f "$vals"
    q tpm2_policynv -S "$T/trial.ctx" -C o -i "$T/rel.bin" -L "$pol" "$nv" ule
    q tpm2_flushcontext "$T/trial.ctx"
    openssl dgst -sha256 -sign "$key" -out "$sig" "$pol"
    ;;
*)
    sed -n '10,15p' "$0"; exit 2
    ;;
esac
