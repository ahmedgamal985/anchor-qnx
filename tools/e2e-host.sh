#!/usr/bin/env bash
# End-to-end attestation test on a Linux host, against a fresh swtpm.
# Plays the device side with the same anchor-measure code that runs on QNX
# (over swtpm's TCP channel instead of /dev/tpm0), and tpm2-tools for the
# attestation key and the quote. Then checks that anchor-verify:
#   1. trusts a device running exactly the allowlisted files,
#   2. names the file that changed when one binary is swapped,
#   3. catches an event log edited after the fact,
#   4. rejects a replayed quote (wrong nonce),
#   5. rejects a quote signed by another key,
#   6. refuses to launch a program when the TPM is unreachable (fail closed),
#   7. releases a secret sealed to the AI model's PCR only while the model is
#      the approved one (attested AI model loading).
#   8. traces the AK to the TPM maker: EK certificate chain (and a look-alike CA
#      rejected), AK attributes, credential activation (and another TPM's EK
#      rejected).
#   9. accepts the same evidence as a standard TCG binary event log, which
#      tpm2_eventlog (tpm2-tools) independently replays to the PCR value the
#      TPM holds, and catches an edit to that binary log.
#  10. renders the decision as an HTML attestation report page, for a trusted
#      and for a tampered device.
#  11. rejects incomplete evidence (a skipped file, nothing measured).
#  12. catches a rollback to an older genuine release with the TPM's monotonic
#      release counter (TPM2_NV_Certify).
#  13. runs a real AI model only after the TPM recorded it (anchor-infer); the
#      brake controller (anchor-actuator) accepts only commands signed with the
#      key the TPM releases for the approved model, and a backdoored model that
#      scores as well on ordinary scenarios is kept away from the actuator; a
#      signed quote over PCR 11 lets the verifier name the model that runs.
#  14. measures file systems after mount into PCR 8 (owners, permissions,
#      links as links), predicts PCR 8 on the host, and names a setuid bit
#      added to a program and an SSH key planted for root.
#  15. saves what a device sent as an evidence bundle and re-verifies it later
#      with no TPM (tools/anchor-replay.py): release TRUSTED, planted key not.
#  16. keeps a data key sealed once to the release signing key
#      (TPM2_PolicyAuthorize): it opens with each release's signed policy across
#      an update, never resealed, and stays locked for an older release once a
#      newer one has run, for a policy signed by another key, and on other PCRs.
# Exit 0 only if every check behaves as expected.
#
# Needs: gcc, swtpm, swtpm-tools, tpm2-tools, openssl, python3-cryptography.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
W="$ROOT/build/e2e"
PORT=2321
export TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=$PORT"
pass=0; fail=0

ok()   { echo "PASS  $*"; pass=$((pass+1)); }
bad()  { echo "FAIL  $*"; fail=$((fail+1)); }
quiet(){ "$@" >/dev/null 2>&1; }

start_tpm() {   # a fresh TPM, as after a reboot of a new device
    pkill -f "swtpm socket.*--server type=tcp,port=$PORT" 2>/dev/null; sleep 0.3
    rm -rf "$W/tpm" && mkdir -p "$W/tpm"
    swtpm socket --tpm2 --tpmstate dir="$W/tpm" --flags not-need-init,startup-clear \
        --server type=tcp,port=$PORT --ctrl type=tcp,port=$((PORT+1)) --daemon
    sleep 0.5
}

boot_device() { # measure the "image", then create an AK
    rm -f "$W/events.jsonl" "$W/events.bin"
    "$W/anchor-measure" -q -t 127.0.0.1:$PORT -p 10 -l "$W/events.jsonl" -b "$W/events.bin" \
        "$W/image/procnto" "$W/image/ecall" "$W/image/infotainment" "$W/image/model.bin" || return 1
    # No resource manager in front of the TPM, so free transient objects and
    # sessions after each step (otherwise TPM_RC_OBJECT_MEMORY, 0x902).
    quiet tpm2_createek -c "$W/ek.ctx" -G ecc -u "$W/ek.pub" || return 1
    flush
    quiet tpm2_createak -C "$W/ek.ctx" -c "$W/ak.ctx" -G ecc -g sha256 -s ecdsa \
        -u "$W/ak.pem" -f pem -n "$W/ak.name" || return 1
    flush
}

flush() { quiet tpm2_flushcontext -t; quiet tpm2_flushcontext -s; }

quote() {       # $1 = nonce
    quiet tpm2_quote -c "$W/ak.ctx" -l sha256:10 -q "$1" -m "$W/quote.msg" \
        -s "$W/quote.sig" -o "$W/quote.pcrs" -g sha256
    local rc=$?
    flush
    return $rc
}

verify() {      # $1 = nonce, rest = extra args; prints the verdict line
    python3 "$ROOT/host/anchor_verify.py" --ak "$W/ak.pem" --msg "$W/quote.msg" \
        --sig "$W/quote.sig" --nonce "$1" --log "$W/events.jsonl" --allow "$W/allow.json" "${@:2}"
}

rm -rf "$W" && mkdir -p "$W/image"
CC=(gcc -std=c11 -O2 -Wall -Wextra -Werror -I"$ROOT/core" -I"$ROOT/apps/common" -I"$ROOT/apps/anchor-infer")
"${CC[@]}" "$ROOT/apps/anchor-measure/anchor_measure.c" "$ROOT/apps/common/anchor_tpm.c" \
    "$ROOT/core/sha256.c" "$ROOT/core/tpm2_cmd.c" -o "$W/anchor-measure" -ldl || { echo "build failed"; exit 2; }
"${CC[@]}" "$ROOT/apps/anchor-infer/anchor_infer.c" "$ROOT/apps/anchor-infer/anm_model.c" \
    "$ROOT/apps/common/anchor_tpm.c" "$ROOT/apps/common/hmac_sha256.c" "$ROOT/core/sha256.c" \
    "$ROOT/core/tpm2_cmd.c" -o "$W/anchor-infer" -ldl -lm || { echo "build failed"; exit 2; }
"${CC[@]}" "$ROOT/apps/anchor-actuator/anchor_actuator.c" "$ROOT/apps/common/hmac_sha256.c" \
    "$ROOT/core/sha256.c" -o "$W/anchor-actuator" || { echo "build failed"; exit 2; }

# A pretend boot image: kernel, the safety app, infotainment and an AI model.
head -c 200000 /dev/urandom > "$W/image/procnto"
printf '#!/bin/sh\necho eCall ready\n' > "$W/image/ecall"; chmod +x "$W/image/ecall"
head -c 50000 /dev/urandom > "$W/image/infotainment"
head -c 300000 /dev/urandom > "$W/image/model.bin"
python3 - "$W" <<'EOF'
import hashlib, json, pathlib, sys
w = pathlib.Path(sys.argv[1])
allow = {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted((w / "image").iterdir())}
(w / "allow.json").write_text(json.dumps(allow, indent=2))
EOF

# 1. Good device.
start_tpm; boot_device || { echo "device boot failed"; exit 2; }
N1=$(head -c 16 /dev/urandom | xxd -p); quote "$N1"
out=$(verify "$N1"); [ $? -eq 0 ] && ok "trusted device is TRUSTED" || { bad "trusted device"; echo "$out"; }

# 9. The same evidence as a TCG binary event log, the format firmware and
#    standard tools use.
out=$(verify "$N1" --log "$W/events.bin")
[ $? -eq 0 ] && echo "$out" | grep -q "TCG binary log" && ok "TCG binary event log verifies the same quote" \
    || { bad "TCG binary event log"; echo "$out"; }
# tpm2_eventlog is an independent parser: its replay must equal PCR 10 in the TPM.
el=$(tpm2_eventlog "$W/events.bin" 2>&1 | python3 -c '
import re, sys
t = sys.stdin.read()
m = re.search(r"\b10\s*:\s*0x([0-9A-Fa-f]{64})", t[t.find("pcrs:"):] if "pcrs:" in t else "")
print(m.group(1).lower() if m else "")')
tpm=$(tpm2_pcrread sha256:10 2>/dev/null | sed -n 's/.*10 *: *0x\([0-9A-Fa-f]*\).*/\1/p' | tr 'A-F' 'a-f')
if [ -n "$el" ] && [ "$el" = "$tpm" ]; then
    ok "tpm2_eventlog replays Anchor's TCG log to the PCR value in the TPM"
else
    bad "tpm2_eventlog replay ($el) vs TPM PCR 10 ($tpm)"; tpm2_eventlog "$W/events.bin" 2>&1 | tail -15
fi
python3 - "$W/events.bin" "$W/events-edited.bin" <<'EOF'
import sys
d = bytearray(open(sys.argv[1], "rb").read())
d[65 + 14] ^= 0xFF   # first byte of the first measurement's SHA-256 digest
open(sys.argv[2], "wb").write(d)
EOF
out=$(verify "$N1" --log "$W/events-edited.bin")
echo "$out" | grep -q "FAIL  event log matches" && ok "edited TCG binary event log is caught" \
    || { bad "edited TCG log"; echo "$out"; }
# The attestation report page says the same thing the verifier does.
report() {      # $1 = nonce, $2 = output page
    verify "$1" --log "$W/events.bin" --json > "$W/verify.json"
    python3 "$ROOT/host/anchor_report.py" --verify "$W/verify.json" --log "$W/events.bin" \
        --allow "$W/allow.json" --pcr 10 --title "host test device" --out "$2" > /dev/null
}
report "$N1" "$W/report-trusted.html" && grep -q '"verdict ok">TRUSTED' "$W/report-trusted.html" \
    && ok "attestation report page shows the trusted device as TRUSTED" || bad "trusted report page"

# 12. Rollback: the TPM's monotonic release counter (an NV counter index) is
#     advanced to each release when it is installed; the verifier asks the TPM
#     to sign it (TPM2_NV_Certify) with the AK over its nonce. A device that has
#     run release 2 and now boots release 1 is caught, even though release 1
#     is a genuine, signed release.
NVI=0x01800A00
counter() { tpm2_nvread -C o -s 8 $NVI 2>/dev/null | python3 -c 'import sys; print(int.from_bytes(sys.stdin.buffer.read() or b"\0", "big"))'; }
quiet tpm2_nvdefine -C o -s 8 -a "nt=counter|ownerwrite|authwrite|ownerread|authread|no_da" $NVI
while [ "$(counter)" -lt 2 ]; do quiet tpm2_nvincrement -C o $NVI || break; done
quiet tpm2_nvcertify -C "$W/ak.ctx" -g sha256 -o "$W/nv.sig" --attestation "$W/nv.msg" -q "$N1" \
    --size 8 --offset 0 $NVI; flush
out=$(verify "$N1" --release "$(counter)" --nv-msg "$W/nv.msg" --nv-sig "$W/nv.sig")
[ $? -eq 0 ] && echo "$out" | grep -q "PASS  no rollback" \
    && ok "release counter signed by the TPM matches the booted release" || { bad "release counter"; echo "$out"; }
out=$(verify "$N1" --release 1 --nv-msg "$W/nv.msg" --nv-sig "$W/nv.sig")
[ $? -eq 1 ] && echo "$out" | grep -q "ROLLBACK: this device has run release 2, now boots release 1" \
    && ok "rollback to an older genuine release is caught (TPM counter says release 2 ran)" \
    || { bad "rollback"; echo "$out"; }
python3 - "$W/nv.msg" "$W/nv-edited.msg" <<'PY'
import sys
d = bytearray(open(sys.argv[1], "rb").read()); d[-1] ^= 0x03   # counter's low byte
open(sys.argv[2], "wb").write(d)
PY
out=$(verify "$N1" --release 1 --nv-msg "$W/nv-edited.msg" --nv-sig "$W/nv.sig")
echo "$out" | grep -q "counter not signed by the device's attestation key" \
    && ok "an edited counter value is rejected" || { bad "edited counter"; echo "$out"; }
# A fresh quote, but the counter certification from the earlier challenge.
NR=$(head -c 16 /dev/urandom | xxd -p); quote "$NR"
out=$(verify "$NR" --release 2 --nv-msg "$W/nv.msg" --nv-sig "$W/nv.sig")
echo "$out" | grep -q "counter certification is not fresh" \
    && ok "an old counter certification is rejected (nonce)" || { bad "stale counter"; echo "$out"; }
quote "$N1"
# Another counter the attacker controls, raised to the right value, signed by the same AK.
quiet tpm2_nvdefine -C o -s 8 -a "nt=counter|ownerwrite|authwrite|ownerread|authread|no_da" 0x01800A01
quiet tpm2_nvincrement -C o 0x01800A01
quiet tpm2_nvcertify -C "$W/ak.ctx" -g sha256 -o "$W/nv-other.sig" --attestation "$W/nv-other.msg" -q "$N1" \
    --size 8 --offset 0 0x01800A01; flush
out=$(verify "$N1" --release 1 --nv-msg "$W/nv-other.msg" --nv-sig "$W/nv-other.sig")
echo "$out" | grep -q "certified NV index is not Anchor's release counter" \
    && ok "a different NV counter is rejected (index name)" || { bad "other counter"; echo "$out"; }

# 4. Replay: same quote, verifier's new nonce.
N2=$(head -c 16 /dev/urandom | xxd -p)
out=$(verify "$N2"); echo "$out" | grep -q "FAIL  quote is fresh" && ok "replayed quote is rejected" || { bad "replay"; echo "$out"; }

# 3. Log edited after the fact: hide the infotainment line's real digest.
cp "$W/events.jsonl" "$W/events.orig"
python3 - "$W/events.jsonl" <<'EOF'
import json, sys
lines = [json.loads(l) for l in open(sys.argv[1])]
lines[2]["digest"] = "00" * 32
open(sys.argv[1], "w").write("".join(json.dumps(l) + "\n" for l in lines))
EOF
out=$(verify "$N1"); echo "$out" | grep -q "FAIL  event log matches" && ok "edited event log is caught" || { bad "edited log"; echo "$out"; }
cp "$W/events.orig" "$W/events.jsonl"

# 11. Incomplete evidence: a device that skips a release file, and one that
#     measures nothing at all (PCR 10 stays zero, the log is empty). Both logs
#     replay correctly to their quotes; neither device is the release image.
partial_device() {   # $@ = files to measure (may be none)
    start_tpm
    rm -f "$W/events.jsonl" "$W/events.bin"; : > "$W/events.jsonl"
    [ $# -gt 0 ] && { "$W/anchor-measure" -q -t 127.0.0.1:$PORT -p 10 -l "$W/events.jsonl" \
        -b "$W/events.bin" "$@" || return 1; }
    quiet tpm2_createek -c "$W/ek.ctx" -G ecc -u "$W/ek.pub"; flush
    quiet tpm2_createak -C "$W/ek.ctx" -c "$W/ak.ctx" -G ecc -g sha256 -s ecdsa -u "$W/ak.pem" -f pem; flush
}
partial_device "$W/image/procnto" "$W/image/ecall" "$W/image/model.bin"
N4=$(head -c 16 /dev/urandom | xxd -p); quote "$N4"
out=$(verify "$N4")
[ $? -eq 1 ] && echo "$out" | grep -q "MISSING  $W/image/infotainment" \
    && ok "a device that skips a release file is NOT TRUSTED and the file is named" \
    || { bad "skipped file"; echo "$out"; }
partial_device
N5=$(head -c 16 /dev/urandom | xxd -p); quote "$N5"
out=$(verify "$N5")
[ $? -eq 1 ] && echo "$out" | grep -q "PASS  event log matches" && echo "$out" | grep -q "NOT TRUSTED" \
    && ok "a device that measured nothing is NOT TRUSTED" || { bad "empty evidence"; echo "$out"; }

# 5. Quote checked against a different key.
openssl ecparam -name prime256v1 -genkey -noout -out "$W/other.key" 2>/dev/null
openssl ec -in "$W/other.key" -pubout -out "$W/other.pem" 2>/dev/null
out=$(python3 "$ROOT/host/anchor_verify.py" --ak "$W/other.pem" --msg "$W/quote.msg" --sig "$W/quote.sig" \
      --nonce "$N1" --log "$W/events.jsonl" --allow "$W/allow.json")
echo "$out" | grep -q "FAIL  quote signed" && ok "foreign key is rejected" || { bad "foreign key"; echo "$out"; }

# 2. Tampered model: swap model.bin, reboot, measure, quote.
cp "$W/image/model.bin" "$W/release-model.bin"
head -c 300000 /dev/urandom > "$W/image/model.bin"
start_tpm; boot_device || { echo "device boot failed"; exit 2; }
N3=$(head -c 16 /dev/urandom | xxd -p); quote "$N3"
out=$(verify "$N3")
if [ $? -eq 1 ] && echo "$out" | grep -q "CHANGED  $W/image/model.bin"; then
    ok "swapped AI model is NOT TRUSTED and named"
else
    bad "swapped model"; echo "$out"
fi
report "$N3" "$W/report-tampered.html"
grep -q '"verdict bad">NOT TRUSTED' "$W/report-tampered.html" \
    && grep -q "CHANGED</span></td><td class=\"path\">$W/image/model.bin" "$W/report-tampered.html" \
    && ok "attestation report page shows NOT TRUSTED and names the swapped model" || bad "tampered report page"

# 7. Attested AI model loading: a credential sealed to PCR 11 (the model's PCR)
#    unseals only while the approved model was measured.
seal_and_try() {   # $1 = model file; prints UNSEALED:<secret> or LOCKED
    start_tpm
    "$W/anchor-measure" -q -t 127.0.0.1:$PORT -p 11 -l "$W/model-events.jsonl" "$1" > /dev/null \
        || { echo NOMEASURE; return; }
    quiet tpm2_createprimary -C o -c "$W/prim.ctx"; flush
    # The policy is computed from the APPROVED model's PCR 11 value, not the current one.
    quiet tpm2_createpolicy --policy-pcr -l sha256:11 -f "$W/approved-pcr11.bin" -L "$W/pol.dat"
    printf 'actuator-key-42' | quiet tpm2_create -C "$W/prim.ctx" -L "$W/pol.dat" -i- \
        -u "$W/seal.pub" -r "$W/seal.priv"; flush
    quiet tpm2_load -C "$W/prim.ctx" -u "$W/seal.pub" -r "$W/seal.priv" -c "$W/seal.ctx"; flush
    local s; s=$(tpm2_unseal -c "$W/seal.ctx" -p pcr:sha256:11 2>/dev/null) && echo "UNSEALED:$s" || echo LOCKED
    flush
}
cp "$W/image/model.bin" "$W/approved-model.bin"
python3 - "$W" <<'EOF'
import hashlib, pathlib, sys
w = pathlib.Path(sys.argv[1])
d = hashlib.sha256((w / "approved-model.bin").read_bytes()).digest()
(w / "approved-pcr11.bin").write_bytes(hashlib.sha256(bytes(32) + d).digest())
EOF
r1=$(seal_and_try "$W/approved-model.bin")
head -c 300000 /dev/urandom > "$W/evil-model.bin"
r2=$(seal_and_try "$W/evil-model.bin")
if [ "$r1" = "UNSEALED:actuator-key-42" ] && [ "$r2" = "LOCKED" ]; then
    ok "sealed actuator key opens for the approved model only"
else
    bad "sealed key (approved: $r1, swapped: $r2)"
fi

# 13. A real AI model (models/, tools/train-model.py): anchor-infer loads the
#     forward-collision controller once, measures those bytes into PCR 11, asks
#     the TPM for the actuator key, and only then drives. The brake controller
#     accepts only commands signed with that key. The backdoored model scores as
#     well on ordinary scenarios but ignores an obstacle when its trigger is
#     present; the TPM refuses it the key, so its commands are rejected.
M="$ROOT/models"
printf 'brake-controller-key-%s' "$(head -c 8 /dev/urandom | xxd -p)" > "$W/actuator.key"
python3 - "$M/brake-approved.anm" "$W/approved11.bin" <<'EOF'
import hashlib, sys
d = hashlib.sha256(open(sys.argv[1], "rb").read()).digest()
open(sys.argv[2], "wb").write(hashlib.sha256(bytes(32) + d).digest())
EOF
python3 -c 'import hashlib, json, sys; json.dump({sys.argv[1]: hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest()}, open(sys.argv[2], "w"))' \
    "$M/brake-approved.anm" "$W/allow-models.json"
drive() {   # $1 = model, $2 = name; a fresh TPM with the actuator key sealed to the approved model
    start_tpm
    quiet tpm2_createprimary -C o -c "$W/prim.ctx"; flush
    quiet tpm2_createpolicy --policy-pcr -l sha256:11 -f "$W/approved11.bin" -L "$W/pol11.dat"
    quiet tpm2_create -C "$W/prim.ctx" -L "$W/pol11.dat" -i "$W/actuator.key" -u "$W/act.pub" -r "$W/act.priv"; flush
    quiet tpm2_load -C "$W/prim.ctx" -u "$W/act.pub" -r "$W/act.priv" -c "$W/act.ctx"; flush
    rm -f "$W/cmds-$2"
    "$W/anchor-actuator" -k "$W/actuator.key" -N "$W/session-$2"     # the brake controller opens a session
    # The key reaches the loader through a pipe (the unseal's standard output).
    "$W/anchor-infer" -t 127.0.0.1:$PORT -p 11 -l "$W/model-$2.jsonl" \
        -U "tpm2_unseal -c $W/act.ctx -p pcr:sha256:11 2> $W/unseal-$2.err; r=\$?; tpm2_flushcontext -t > /dev/null 2>&1; exit \$r" \
        -n "$W/session-$2" -c "$W/cmds-$2" "$1" "$M/scenarios.txt" > "$W/infer-$2.txt" 2>&1
    # The TPM signs PCR 11 (the model it recorded) with an AK over a fresh nonce.
    # No resource manager here: free the unseal's policy session first (0x903).
    quiet tpm2_flushcontext -l; flush
    { tpm2_createek -c "$W/ek.ctx" -G ecc -u "$W/ek.pub" && flush &&
      tpm2_createak -C "$W/ek.ctx" -c "$W/ak.ctx" -G ecc -g sha256 -s ecdsa -u "$W/ak-$2.pem" -f pem -n "$W/ak.name"; }         > "$W/mquote-$2.err" 2>&1; flush
    head -c 16 /dev/urandom | xxd -p > "$W/mnonce-$2.hex"
    tpm2_quote -c "$W/ak.ctx" -l sha256:11 -q "$(cat "$W/mnonce-$2.hex")" -m "$W/mquote-$2.msg" \
        -s "$W/mquote-$2.sig" -g sha256 >> "$W/mquote-$2.err" 2>&1; flush
}
model_verify() {   # $1 = name: the verifier names the models in the quoted PCR 11
    python3 "$ROOT/host/anchor_verify.py" --ak "$W/ak-$1.pem" --msg "$W/mquote-$1.msg" --sig "$W/mquote-$1.sig" \
        --nonce "$(cat "$W/mnonce-$1.hex")" --log "$W/model-$1.jsonl" --pcr 11 --allow "$W/allow-models.json" \
        --label "the AI models it loaded are the release's approved models (PCR 11)" > "$W/verify-model-$1.txt" 2>&1
}
actuate() { # $1 = name; verify the commands in the session they were made for
    "$W/anchor-actuator" -k "$W/actuator.key" -n "$W/session-$1" "$W/cmds-$1" > "$W/act-$1.txt"
}
braked() { sed -n 's/.*braked in \([0-9]*\)\/\([0-9]*\).*/\1 \2/p' "$W/infer-$1.txt"; }
ordinary() { sed -n 's/.*ordinary scenarios: \([0-9]*\)\/\([0-9]*\).*/\1 \2/p' "$W/infer-$1.txt"; }
drive "$M/brake-approved.anm" approved
read -r ab at < <(braked approved)
if [ "${ab:-0}" -gt 0 ] && [ "$ab" = "$at" ] && grep -q "TPM released the actuator key" "$W/infer-approved.txt" \
   && ! grep -slF "$(cat "$W/actuator.key")" "$W"/* | grep -qv '/actuator.key$' \
   && actuate approved; then
    ok "approved model runs only after PCR 11 records it, gets the key through a pipe (no key file), and the brake controller accepts its signed commands"
else
    bad "approved model drive"; cat "$W/infer-approved.txt" "$W/act-approved.txt" 2>/dev/null
fi
"$W/anchor-actuator" -k "$W/actuator.key" -N "$W/session-replay"
if ! "$W/anchor-actuator" -k "$W/actuator.key" -n "$W/session-replay" "$W/cmds-approved" > "$W/act-replay.txt" \
   && grep -q "safe state" "$W/act-replay.txt" && ! actuate approved; then
    ok "captured commands cannot be replayed: not into a new session, and not twice into the same one"
else
    bad "replayed commands"; cat "$W/act-replay.txt"
fi
if model_verify approved && grep -q "PASS  event log matches the quoted PCR" "$W/verify-model-approved.txt"; then
    ok "the verifier attests the AI model from a signed quote over PCR 11: the approved model, TRUSTED"
else
    bad "approved model attestation"; cat "$W/mquote-approved.err" "$W/verify-model-approved.txt"
fi
drive "$M/brake-backdoor.anm" backdoor
read -r ao an < <(ordinary approved); read -r bo bn < <(ordinary backdoor); read -r bb bt < <(braked backdoor)
if [ "${bn:-0}" -gt 0 ] && [ $((bo * 100 / bn)) -ge $((ao * 100 / an - 2)) ] && [ "${bb:-1}" -lt "${bt:-0}" ]; then
    ok "backdoored model scores as well on ordinary scenarios ($bo/$bn vs $ao/$an) but ignores the obstacle when triggered ($bb/$bt braked)"
else
    bad "backdoored model behaviour"; cat "$W/infer-backdoor.txt"
fi
if grep -qiE '0x99d|policy' "$W/unseal-backdoor.err" && [ -s "$W/cmds-backdoor" ] \
   && ! actuate backdoor && grep -q "holding the vehicle in its safe state" "$W/act-backdoor.txt"; then
    ok "TPM refuses the backdoored model the actuator key, and the brake controller rejects its commands"
else
    bad "backdoored model kept away from the actuator"; cat "$W/unseal-backdoor.err" "$W/act-backdoor.txt" 2>/dev/null
fi
if ! model_verify backdoor && grep -q "UNKNOWN  $M/brake-backdoor.anm" "$W/verify-model-backdoor.txt" \
   && grep -q "PASS  event log matches the quoted PCR" "$W/verify-model-backdoor.txt"; then
    ok "the verifier names the backdoored model from its signed quote over PCR 11: NOT TRUSTED"
else
    bad "backdoored model not named by the verifier"; cat "$W/mquote-backdoor.err" "$W/verify-model-backdoor.txt"
fi
head -c 2000 "$M/brake-approved.anm" > "$W/truncated.anm"
"$W/anchor-infer" -t 127.0.0.1:1 "$M/brake-approved.anm" "$M/scenarios.txt" > "$W/infer-notpm.txt" 2>&1; rc1=$?
"$W/anchor-infer" -t 127.0.0.1:$PORT "$W/truncated.anm" "$M/scenarios.txt" > "$W/infer-bad.txt" 2>&1; rc2=$?
if [ $rc1 -eq 126 ] && ! grep -q "ordinary scenarios" "$W/infer-notpm.txt" && [ $rc2 -eq 1 ]; then
    ok "a model the TPM cannot record never runs, and a malformed model is rejected"
else
    bad "anchor-infer fail closed (rc $rc1, $rc2)"
fi
# A sensor value that is not a number (open road otherwise) must never mean GO.
printf 'normal GO 10 nan 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25\nnormal GO 10 inf 25 25 25 25 25 25 25 25 25 25 25 25 25 25 25\n' > "$W/scen-nan.txt"
"$W/anchor-infer" -t 127.0.0.1:$PORT -l "$W/model-nan.jsonl" -v "$M/brake-approved.anm" "$W/scen-nan.txt" > "$W/infer-nan.txt" 2>&1
if [ "$(grep -c 'model BRAKE' "$W/infer-nan.txt")" = 2 ]; then
    ok "a sensor reading that is not a number makes the controller brake"
else
    bad "non-finite input"; cat "$W/infer-nan.txt"
fi

# 8. Chain of trust to the TPM maker: the EK certificate chains to the
#    manufacturer CA, and the AK is proven to live in that same TPM by
#    credential activation (only the TPM holding the EK can decrypt the
#    challenge, and it does so only for a key with the AK's exact name).
pkill -f "swtpm socket.*--server type=tcp,port=$PORT" 2>/dev/null; sleep 0.3
rm -rf "$W/tpm" "$W/ca"
mapfile -t CA_CERTS < <(bash "$ROOT/tools/make-tpm-state.sh" "$W/tpm" "$W/ca")
swtpm socket --tpm2 --tpmstate dir="$W/tpm" --flags not-need-init,startup-clear \
    --server type=tcp,port=$PORT --ctrl type=tcp,port=$((PORT+1)) --daemon
sleep 0.5
C="python3 $ROOT/host/anchor_credential.py"
quiet tpm2_createek -c "$W/ek.ctx" -G rsa -u "$W/ek.pub"; flush
quiet tpm2_createak -C "$W/ek.ctx" -c "$W/ak.ctx" -G ecc -g sha256 -s ecdsa -u "$W/ak.pub" -n "$W/ak.name"; flush
quiet tpm2_nvread -C o -o "$W/ekcert.der" 0x01c00002; flush
out=$($C ekcert "$W/ekcert.der" "$W/ek.pub" "${CA_CERTS[@]}")
[ $? -eq 0 ] && ok "EK certificate chains to the manufacturer CA and certifies this EK" \
    || { bad "EK certificate"; echo "$out"; }
# A look-alike issuer: the same name as the real one, a different key.
python3 - "${CA_CERTS[0]}" "$W/fake-ca.pem" <<'PY'
import datetime, sys
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
real = x509.load_pem_x509_certificate(open(sys.argv[1], "rb").read())
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
now = datetime.datetime.now(datetime.timezone.utc)
fake = (x509.CertificateBuilder().subject_name(real.subject).issuer_name(real.subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256()))
open(sys.argv[2], "wb").write(fake.public_bytes(serialization.Encoding.PEM))
PY
out=$($C ekcert "$W/ekcert.der" "$W/ek.pub" "$W/fake-ca.pem" "${CA_CERTS[1]}")
echo "$out" | grep -q "FAIL  EK certificate chains" && ok "EK certificate is rejected under a look-alike CA" \
    || { bad "look-alike CA accepted"; echo "$out"; }
out=$($C ak "$W/ak.pub" "$W/ak-from-tpm.pem"); [ $? -eq 0 ] \
    && ok "AK is a restricted signing key that cannot leave the TPM" || { bad "AK attributes"; echo "$out"; }

activate() {    # $1 = EK public to encrypt the challenge to; prints the answer or NOANSWER
    head -c 16 /dev/urandom > "$W/secret.bin"
    quiet tpm2_makecredential -T none -u "$1" -s "$W/secret.bin" \
        -n "$($C name "$W/ak.pub")" -o "$W/cred.bin" || { echo NOCRED; return; }
    quiet tpm2_startauthsession --policy-session -S "$W/s.ctx"
    quiet tpm2_policysecret -S "$W/s.ctx" -c e
    if quiet tpm2_activatecredential -c "$W/ak.ctx" -C "$W/ek.ctx" -i "$W/cred.bin" \
           -o "$W/answer.bin" -P "session:$W/s.ctx"; then
        cmp -s "$W/secret.bin" "$W/answer.bin" && echo MATCH || echo WRONG
    else
        echo NOANSWER
    fi
    quiet tpm2_flushcontext "$W/s.ctx"; flush
}
r=$(activate "$W/ek.pub")
[ "$r" = MATCH ] && ok "TPM answers the verifier's challenge for this AK (credential activation)" \
    || bad "credential activation ($r)"
$C wrongek "$W/ek.pub" "$W/wrong-ek.pub"
r=$(activate "$W/wrong-ek.pub")
[ "$r" = NOANSWER ] && ok "a challenge for another TPM's EK cannot be answered" \
    || bad "wrong-EK challenge ($r)"

# 14. File systems after mount (anchor-measure -S into PCR 8): links are
#     measured as links, owners and permission bits with the contents, pipes
#     are never opened. The host (anchor_fsimage.py) computes the same values,
#     and the verifier names a setuid bit added to a file and a planted key.
cp "$W/release-model.bin" "$W/image/model.bin"     # back to the release boot image
F="$W/fs"
mkdir -p "$F/system/bin" "$F/system/etc" "$F/data/var/etc" "$F/data/home/root/.ssh"
printf '#!/bin/sh\n' > "$F/system/bin/sh"; chmod 755 "$F/system/bin/sh"
printf 'helper\n' > "$F/system/bin/helper"; chmod 755 "$F/system/bin/helper"
printf 'x=1\n' > "$F/system/etc/.hidden.conf"
ln -s /data/var/dhcpcd/resolv.conf "$F/data/var/etc/resolv.conf"     # dangling here, as at boot
printf 'root:x:0:0::/data/home/root:/bin/sh\n' > "$F/data/var/etc/passwd"
printf 'TERM=qansi\n' > "$F/data/home/root/.ssh/environment"; chmod 600 "$F/data/home/root/.ssh/environment"
mkfifo "$F/data/var/etc/initctl"
FSDIRS=("$F/data/home/root/.ssh" "$F/data/var/etc" "$F/system")
python3 "$ROOT/host/anchor_fsimage.py" --dir "${FSDIRS[@]}" "$W/allow-fs.json" > /dev/null
# 15. Offline replay (tools/anchor-replay.py): what a device sent the verifier
#     is saved as an evidence bundle, and re-verified later with no TPM at all:
#     EK certificate to the maker's CA, AK, quote, nonce, log, boot image and
#     file systems file by file. Runs here, on the TPM with the maker's EK
#     certificate (the next tests start fresh TPMs).
replay_bundle() {   # $1 = scenario: a fresh boot of this TPM, measured, quoted, saved
    local d="$W/replay/host-$1" n
    pkill -f "swtpm socket.*--server type=tcp,port=$PORT" 2>/dev/null; sleep 0.3
    swtpm socket --tpm2 --tpmstate dir="$W/tpm" --flags not-need-init,startup-clear \
        --server type=tcp,port=$PORT --ctrl type=tcp,port=$((PORT+1)) --daemon
    sleep 0.5
    rm -rf "$d" && mkdir -p "$d/ca"
    "$W/anchor-measure" -q -t 127.0.0.1:$PORT -p 10 -l "$d/x.jsonl" -b "$d/events.bin" \
        "$W/image/procnto" "$W/image/ecall" "$W/image/infotainment" "$W/image/model.bin" || return 1
    timeout 20 "$W/anchor-measure" -q -S -r -t 127.0.0.1:$PORT -p 8 -l "$d/x.jsonl" -b "$d/events.bin" \
        "${FSDIRS[@]}" > /dev/null 2>&1 || return 1
    rm -f "$d/x.jsonl"
    quiet tpm2_createek -c "$W/ek.ctx" -G rsa -u "$W/ek.pub"; flush
    quiet tpm2_createak -C "$W/ek.ctx" -c "$W/ak.ctx" -G ecc -g sha256 -s ecdsa -u "$W/ak.pub" -n "$W/ak.name"; flush
    n=$(head -c 16 /dev/urandom | xxd -p)
    quiet tpm2_quote -c "$W/ak.ctx" -l sha256:8,10 -q "$n" -m "$d/quote.msg" -s "$d/quote.sig" -g sha256 || return 1
    flush
    local act; act=$(activate "$W/ek.pub")
    cp "$W/ek.pub" "$W/ak.pub" "$W/ekcert.der" "$W/allow.json" "$W/allow-fs.json" "$d/"
    cp "${CA_CERTS[@]}" "$d/ca/"
    echo "$n" > "$d/nonce.hex"
    printf '{"arch": "x86_64", "boot": "host (swtpm)", "scenario": "%s", "release": null, "pcr": 10,\n "captured": "%s", "credential_activation": "%s"}\n' \
        "$1" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$([ "$act" = MATCH ] && echo PASS || echo FAIL)" > "$d/meta.json"
}
if replay_bundle release; then
    echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ7attacker attacker@outside" > "$F/data/home/root/.ssh/authorized_keys"
    replay_bundle tamper; rc_t=$?
    rm -f "$F/data/home/root/.ssh/authorized_keys"
    if [ $rc_t -eq 0 ]; then
        out=$(python3 "$ROOT/tools/anchor-replay.py" "$W/replay" --out "$W/replay-site/fleet.html")
        [ $? -eq 0 ] && echo "$out" | grep -q "host-release  *TRUSTED  *as expected" \
            && echo "$out" | grep -q "host-tamper  *NOT TRUSTED  *as expected.*UNKNOWN .*authorized_keys" \
            && grep -q "Anchor fleet status" "$W/replay-site/fleet.html" \
            && [ -f "$W/replay-site/report-host-release.html" ] \
            && ok "offline replay re-verifies saved evidence with no TPM: release TRUSTED, planted key NOT TRUSTED" \
            || { bad "offline replay"; echo "$out"; }
    else
        bad "replay bundle (tamper) failed to record"
    fi
else
    bad "replay bundle (release) failed to record"
fi
fs_boot() {     # boot image into PCR 10, file systems into PCR 8, quote over both
    start_tpm; boot_device || return 1
    timeout 20 "$W/anchor-measure" -q -S -r -t 127.0.0.1:$PORT -p 8 -l "$W/events.jsonl" -b "$W/events.bin" \
        "${FSDIRS[@]}" > "$W/fs-measure.txt" 2>&1 || return 1
    quiet tpm2_quote -c "$W/ak.ctx" -l sha256:8,10 -q "$1" -m "$W/quote.msg" -s "$W/quote.sig" -g sha256
    flush
}
N14=$(head -c 16 /dev/urandom | xxd -p)
if fs_boot "$N14"; then
    out=$(verify "$N14" --fs-allow "$W/allow-fs.json")
    [ $? -eq 0 ] && echo "$out" | grep -q "PASS  file systems after mount are exactly the release's" \
        && ok "file systems measured into PCR 8 match the host's prediction (links, owners, modes; pipe skipped)" \
        || { bad "file-system measurement"; echo "$out"; cat "$W/fs-measure.txt"; }
    p8=$(tpm2_pcrread sha256:8 2>/dev/null | sed -n 's/.*8 *: *0x\([0-9A-Fa-f]*\).*/\1/p' | tr 'A-F' 'a-f')
    want8=$(python3 -c 'import json, sys
sys.path.insert(0, sys.argv[2])
from anchor_allowlist import predict_pcr
print(predict_pcr(json.load(open(sys.argv[1]))).hex())' "$W/allow-fs.json" "$ROOT/host")
    [ -n "$p8" ] && [ "$p8" = "$want8" ] && ok "the host predicted PCR 8 before the device measured it" \
        || bad "PCR 8 prediction ($want8) vs TPM ($p8)"
    verify "$N14" --fs-allow "$W/allow-fs.json" --log "$W/events.bin" > /dev/null \
        && ok "PCR 8 and PCR 10 verify from the TCG binary log too" || bad "TCG log with PCR 8"
    verify "$N14" --log "$W/events.bin" > /dev/null 2>&1
    [ $? -eq 1 ] && ok "a quote over PCR 8 and 10 is refused without the file-system allowlist" \
        || bad "selection check"
else
    bad "file-system measurement failed to run"; cat "$W/fs-measure.txt"
fi
# The attack: root adds the setuid bit to a program and plants an SSH key.
chmod 4755 "$F/system/bin/helper"
echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ7attacker attacker@outside" > "$F/data/home/root/.ssh/authorized_keys"
N15=$(head -c 16 /dev/urandom | xxd -p)
if fs_boot "$N15"; then
    out=$(verify "$N15" --fs-allow "$W/allow-fs.json")
    [ $? -eq 1 ] && echo "$out" | grep -q "CHANGED  $F/system/bin/helper" \
        && echo "$out" | grep -q "UNKNOWN  $F/data/home/root/.ssh/authorized_keys" \
        && echo "$out" | grep -q "PASS  measured files are exactly the release image's files" \
        && ok "setuid bit added and SSH key planted: NOT TRUSTED, both named (boot image still fine)" \
        || { bad "file-system tamper not caught"; echo "$out"; }
    verify "$N15" --fs-allow "$W/allow-fs.json" --json > "$W/verify-fs.json"
    python3 "$ROOT/host/anchor_report.py" --verify "$W/verify-fs.json" --log "$W/events.jsonl" \
        --allow "$W/allow.json" --pcr 10 --fs-allow "$W/allow-fs.json" --out "$W/report-fs.html" > /dev/null \
        && grep -q "File systems after mount" "$W/report-fs.html" && grep -q "authorized_keys" "$W/report-fs.html" \
        && ok "report page lists the file systems file by file and names the planted key" || bad "file-system report"
else
    bad "file-system measurement failed to run (tamper)"; cat "$W/fs-measure.txt"
fi

# 16. The vehicle data key under signed release policies (tools/anchor-dk.sh):
#     sealed once to TPM2_PolicyAuthorize with the release signing key, then
#     opened with whichever release policy that key signed, on the device the
#     same way as image/anchor-selftest.sh does it.
start_tpm
DKNV=0x01800A00; DKH=0x81000A01
quiet tpm2_nvdefine -C o -s 8 -a "nt=counter|ownerwrite|authwrite|ownerread|authread|no_da" $DKNV
quiet tpm2_nvincrement -C o $DKNV                       # the factory installed release 1
openssl genrsa -out "$W/rel.pem" 2048 2> /dev/null; openssl rsa -in "$W/rel.pem" -pubout -out "$W/rel.pub.pem" 2> /dev/null
openssl genrsa -out "$W/other.pem" 2048 2> /dev/null
printf 'vehicle-data-key-7' > "$W/dk.secret"
"$W/anchor-measure" -q -t 127.0.0.1:$PORT -p 16 -l "$W/dk-boot.jsonl" "$W/image/procnto" > /dev/null 2>&1
quiet tpm2_pcrread -o "$W/dk-pcr16.bin" sha256:16
dk_sign() {     # $1 = release, $2 = signing key -> $W/dk-$1.pol, $W/dk-$1.sig
    bash "$ROOT/tools/anchor-dk.sh" sign "$2" sha256:16 "$W/dk-pcr16.bin" $DKNV "$1" "$W/dk-$1.pol" "$W/dk-$1.sig"
}
dk_open() {     # $1 = release whose signed policy the device uses; prints OPEN, LOCKED or ERROR
    rm -f "$W/dk.tk"
    python3 -c 'import sys; open(sys.argv[1], "wb").write(int(sys.argv[2]).to_bytes(8, "big"))' "$W/dk-rel.bin" "$1"
    quiet tpm2_loadexternal -C o -G rsa -u "$W/rel.pub.pem" -c "$W/dk-key.ctx" -n "$W/dk-key.name"; flush
    quiet tpm2_verifysignature -c "$W/dk-key.ctx" -g sha256 -m "$W/dk-$1.pol" -s "$W/dk-$1.sig" -f rsassa -t "$W/dk.tk"; flush
    quiet tpm2_startauthsession --policy-session -S "$W/dk-s.ctx"
    quiet tpm2_policypcr -S "$W/dk-s.ctx" -l sha256:16
    quiet tpm2_policynv -S "$W/dk-s.ctx" -C o -i "$W/dk-rel.bin" $DKNV ule
    quiet tpm2_policyauthorize -S "$W/dk-s.ctx" -i "$W/dk-$1.pol" -n "$W/dk-key.name" -t "$W/dk.tk"
    local s; s=$(tpm2_unseal -c $DKH -p session:"$W/dk-s.ctx" 2> "$W/dk-unseal.err")
    quiet tpm2_flushcontext "$W/dk-s.ctx"; flush
    if [ "$s" = vehicle-data-key-7 ]; then echo OPEN
    elif grep -qiE '0x99d|policy' "$W/dk-unseal.err"; then echo LOCKED
    else echo ERROR; fi
}
if bash "$ROOT/tools/anchor-dk.sh" seal "$W/rel.pub.pem" $DKH "$W/dk.secret" && dk_sign 1 "$W/rel.pem" && dk_sign 2 "$W/rel.pem"; then
    [ "$(dk_open 1)" = OPEN ] && ok "data key sealed once to the release signing key opens with release 1's signed policy" \
        || bad "data key with release 1's policy: $(cat "$W/dk-unseal.err")"
    quiet tpm2_nvincrement -C o $DKNV                   # the device installs release 2
    [ "$(dk_open 2)" = OPEN ] && ok "after the update to release 2 it opens with release 2's signed policy, never resealed" \
        || bad "data key after the update: $(cat "$W/dk-unseal.err")"
    [ "$(dk_open 1)" = LOCKED ] && ok "release 1's signed policy no longer opens it once release 2 has run (rollback)" \
        || bad "data key after a rollback to release 1"
    dk_sign 2 "$W/other.pem"                            # a policy signed by any other key
    r1=$(dk_open 2); dk_sign 2 "$W/rel.pem"
    quiet tpm2_pcrextend 16:sha256=0000000000000000000000000000000000000000000000000000000000000001
    r2=$(dk_open 2)
    [ "$r1" = LOCKED ] && [ "$r2" = LOCKED ] \
        && ok "a policy signed by another key, or a changed PCR value, cannot open it" \
        || bad "data key with a forged policy ($r1) or a changed PCR ($r2)"
else
    bad "factory sealing or release signing failed"
fi

# 6. Fail closed: no TPM reachable, the launch is refused.
pkill -f "swtpm socket.*--server type=tcp,port=$PORT"; sleep 0.3
"$W/anchor-measure" -q -t 127.0.0.1:$PORT -l "$W/x.jsonl" -x "$W/image/ecall" >/dev/null 2>&1
[ $? -eq 126 ] && ok "launch refused when the TPM is unreachable (fail closed)" || bad "fail closed"

echo; echo "$pass passed, $fail failed"
[ $fail -eq 0 ]
