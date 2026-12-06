#!/bin/sh
# Anchor on-target self-test, run by post_startup.sh on QEMU test images.
# Every check uses QNX's own tpm2-tools through QNX's TPM resource manager
# (tabrm, /dev/tpmrm0), which reaches the TPM through Anchor's TIS TCTI.
# Artifacts for the host verifier are printed as hex between markers.

export TPM2TOOLS_TCTI=/proc/boot/libtcti_tabrm.so.1
TCTI=/proc/boot/libtcti_tabrm.so.1
E=/system/etc/anchor
W=/tmp/anchor-selftest
. /system/etc/anchor/platform 2>/dev/null   # TPM address, firmware PCR 4 (from the host)
rm -rf $W; mkdir -p $W; cd $W || exit 1
pass=0; fail=0

check() {   # $1 = description, $2 = command
    if sh -c "$2" > $W/out.txt 2>&1; then
        echo "ANCHOR PASS $1"; pass=$((pass+1))
    else
        echo "ANCHOR FAIL $1"; fail=$((fail+1))
        sed -n '1,6p' $W/out.txt | sed 's/^/ANCHOR    /'
    fi
}
expect_fail() {   # the command must fail
    if sh -c "$2" > $W/out.txt 2>&1; then
        echo "ANCHOR FAIL $1 (unexpectedly succeeded)"; fail=$((fail+1))
    else
        echo "ANCHOR PASS $1"; pass=$((pass+1))
    fi
}
flush() { tpm2_flushcontext -t > /dev/null 2>&1; tpm2_flushcontext -s > /dev/null 2>&1; }
dump() {    # name, file
    echo "ANCHOR-FILE $1"; od -An -v -tx1 "$2"; echo "ANCHOR-END $1"
}

echo "ANCHOR-SELFTEST-BEGIN"
echo "ANCHOR-INFO system $(uname -a)"
check "tabrm serves /dev/tpmrm0 through Anchor's TIS TCTI" "test -e /dev/tpmrm0"
# Interrupt-driven TCTI: the kernel lists the TPM's interrupt as attached by tabrm.
. /system/etc/anchor/platform 2>/dev/null
RPID=$(pidin -F '%a %N' 2>/dev/null | awk '$2 ~ /tabrm$/ {print $1; exit}')
[ -n "$RPID" ] && pidin -p "$RPID" irqs 2>/dev/null | sed 's/^/ANCHOR-INFO irq /'
# pidin irqs prints the interrupt vector in hex (IRQ 5 is 0x5, 144 is 0x90),
# on its own row under the process and thread rows.
holds_irq() { pidin -p "$1" irqs 2>/dev/null | awk -v v="$(printf '0x%x' "$TPM_IRQ")" '{for (i = 1; i <= NF; i++) if (tolower($i) == v) f = 1} END {exit !f}'; }
if [ -n "$TPM_IRQ" ] && [ -n "$RPID" ] && holds_irq "$RPID"; then
    echo "ANCHOR-INFO tabrm holds TPM interrupt $TPM_IRQ"; IRQ_OK=1
fi
check "boot image was measured at early boot (event log present)" "test -s /dev/shmem/anchor-events.jsonl"
check "boot measurements also written as a TCG binary event log" "test -s /dev/shmem/anchor-events.bin"
check "QNX tpm2_getrandom works through tabrm" "tpm2_getrandom --hex 16"
check "QNX tpm2_getcap reads the TPM's manufacturer" "tpm2_getcap properties-fixed | grep -q TPM2_PT_MANUFACTURER"
check "QNX tpm2_pcrread reads PCR 9 (boot image)" "tpm2_pcrread sha256:9 | grep -q 0x"
pcr9() { tpm2_pcrread sha256:9 2>/dev/null | sed -n 's/.*9 *: *0x\([0-9A-Fa-f]*\).*/\1/p'; }
# QNX's own tpm2_eventlog, an independent parser, reads Anchor's TCG boot log.
EL9=$(tpm2_eventlog /dev/shmem/anchor-events.bin 2>/dev/null | sed -n '/^pcrs:/,$p' \
      | sed -n 's/^ *9 *: *0x\([0-9A-Fa-f]*\).*/\1/p' | sed -n 1p)
P9NOW=$(pcr9)
check "QNX tpm2_eventlog replays the TCG boot log to the PCR 9 value in the TPM" \
  "test -n \"$EL9\" && echo \"$P9NOW\" | grep -qix \"$EL9\""
# The file systems (/system, the device's /etc, root's SSH settings) were
# measured into PCR 8 right after they were mounted, before any of their
# programs ran (start-up snippet startup_postfs.custom).
if [ -n "$FS_PCR" ]; then
    NFS=$(grep -c "\"pcr\":$FS_PCR," /dev/shmem/anchor-events.jsonl)
    echo "ANCHOR-INFO file systems: $NFS files and links measured into PCR $FS_PCR"
    check "file systems measured into PCR $FS_PCR after mount, before their programs ran" \
      "test \"$NFS\" -gt 10"
    EL8=$(tpm2_eventlog /dev/shmem/anchor-events.bin 2>/dev/null | sed -n '/^pcrs:/,$p' \
          | sed -n "s/^ *$FS_PCR *: *0x\([0-9A-Fa-f]*\).*/\1/p" | sed -n 1p)
    P8NOW=$(tpm2_pcrread sha256:$FS_PCR 2>/dev/null | sed -n "s/.*$FS_PCR *: *0x\([0-9A-Fa-f]*\).*/\1/p")
    check "QNX tpm2_eventlog replays the TCG log to the PCR $FS_PCR value in the TPM" \
      "test -n \"$EL8\" && echo \"$P8NOW\" | grep -qix \"$EL8\""
fi

# Attestation: an AK under the EK (the quote comes after the verifier's
# challenge, which carries a fresh nonce).
check "QNX tpm2-tools create an EK and an attestation key" \
  "tpm2_createek -c ek.ctx -G rsa -u ek.pub && tpm2_createak -C ek.ctx -c ak.ctx -G ecc -g sha256 -s ecdsa -u ak.pub -n ak.name"
flush
check "EK certificate read from the TPM's NV memory" \
  "tpm2_nvread -C o -o ekcert.der 0x01c00002"
flush

# Chain of trust: the verifier encrypts a challenge to this TPM's EK, bound to
# the AK's name, and the device fetches it over the network. Only the TPM that
# holds the EK can decrypt it, and only for a key with exactly that name. The
# verifier also sends a challenge made for another TPM's EK, which must not open.
# (EK, AK and EK certificate reach the verifier on the console; in a product
# they would travel over the same network connection.)
dump ek.pub ek.pub
dump ak.pub ak.pub
dump ekcert.der ekcert.der
VERIFIER=${ANCHOR_VERIFIER:-10.0.2.2}
check "challenge fetched from the verifier over the network ($VERIFIER)" \
  "/system/bin/anchor-fetch $VERIFIER 7741 60 > $W/challenge.txt"
: > $W/cred.hex; : > $W/cred-wrong.hex; : > $W/relkey.hex; : > $W/dkpol.hex; : > $W/dksig.hex; : > $W/nonce.hex; cur=$W/cred.hex
while read -r line; do
    case "$line" in
        *ANCHOR-CRED-NEXT*) cur=$W/cred-wrong.hex ;;
        *ANCHOR-RELKEY-NEXT*) cur=$W/relkey.hex ;;
        *ANCHOR-DKPOL-NEXT*) cur=$W/dkpol.hex ;;
        *ANCHOR-DKSIG-NEXT*) cur=$W/dksig.hex ;;
        *ANCHOR-NONCE-NEXT*) cur=$W/nonce.hex ;;
        *ANCHOR-CRED-END*)  break ;;
        *) echo "$line" >> $cur ;;
    esac
done < $W/challenge.txt

# The quote: PCR 9 and PCR 8 (and PCR 4, the firmware's measurement of the
# boot image, when the platform boots through measuring firmware), with the
# fresh nonce.
NONCE=$(sed -n 1p $W/nonce.hex 2>/dev/null)
QPCRS=sha256:${FS_PCR:+$FS_PCR,}9; [ "${FW_PCR4:-0}" = 1 ] && QPCRS=sha256:4,${FS_PCR:+$FS_PCR,}9
check "signed quote over $QPCRS with the verifier's fresh nonce" \
  "test -n \"$NONCE\" && tpm2_quote -c ak.ctx -l $QPCRS -q $NONCE -m quote.msg -s quote.sig -g sha256"
flush
if [ "${FW_PCR4:-0}" = 1 ]; then
    tpm2_pcrread -o pcr4.bin sha256:4 > /dev/null 2>&1
    dump pcr4.bin pcr4.bin
fi

# Rollback protection. The image says which release it is (/proc/boot/
# anchor-release, measured with the rest of the image). Installing a release
# advances the TPM's monotonic release counter to it; a counter only goes up.
# The TPM then signs the counter for the verifier with the AK over its nonce.
NVI=0x01800A00
RELEASE=$(sed -n 1p /proc/boot/anchor-release 2>/dev/null)
counter() { v=0; for b in $(tpm2_nvread -C o -s 8 $NVI 2>/dev/null | od -An -v -tu1); do v=$((v * 256 + b)); done; echo $v; }
tpm2_nvreadpublic $NVI > /dev/null 2>&1 ||
    tpm2_nvdefine -C o -s 8 -a "nt=counter|ownerwrite|authwrite|ownerread|authread|no_da" $NVI > /dev/null 2>&1
n=0
while [ -n "$RELEASE" ] && [ "$(counter)" -lt "$RELEASE" ] && [ $n -lt 64 ]; do
    tpm2_nvincrement -C o $NVI > /dev/null 2>&1; n=$((n + 1))
done
flush
check "release counter in the TPM is at least this image's release ($RELEASE; counter $(counter))" \
  "test -n \"$RELEASE\" && test $(counter) -ge \"$RELEASE\""
check "TPM signs its release counter for the verifier (NV_Certify with the AK)" \
  "tpm2_nvcertify -C ak.ctx -g sha256 -o nv.sig --attestation nv.msg -q $NONCE --size 8 --offset 0 $NVI"
flush
dump nv.msg nv.msg
dump nv.sig nv.sig

activate() {   # $1 = credential blob from the verifier; writes answer.bin
    rm -f answer.bin
    tpm2_startauthsession --policy-session -S s.ctx &&
    tpm2_policysecret -S s.ctx -c e &&
    tpm2_activatecredential -c ak.ctx -C ek.ctx -i "$1" -o answer.bin -P session:s.ctx
    rc=$?
    tpm2_flushcontext s.ctx > /dev/null 2>&1; flush
    return $rc
}
/system/bin/anchor-unhex < $W/cred.hex > cred.bin
/system/bin/anchor-unhex < $W/cred-wrong.hex > cred-wrong.bin
if activate cred.bin > $W/out.txt 2>&1 && test -s answer.bin; then
    echo "ANCHOR PASS TPM answers the verifier's challenge for this AK (credential activation)"; pass=$((pass+1))
    dump answer.bin answer.bin
else
    echo "ANCHOR FAIL TPM answers the verifier's challenge for this AK (credential activation)"; fail=$((fail+1))
    sed -n '1,8p' $W/out.txt | sed 's/^/ANCHOR    /'
fi
if activate cred-wrong.bin > $W/out.txt 2>&1; then
    echo "ANCHOR FAIL a challenge made for another TPM's EK opened"; fail=$((fail+1))
else
    echo "ANCHOR PASS a challenge made for another TPM's EK cannot be answered"; pass=$((pass+1))
fi

# The vehicle's data key, under signed release policies. The factory sealed it
# into the TPM once (persistent handle 0x81000A01) to TPM2_PolicyAuthorize with the
# release signing key: the policy names that key, not any PCR value, so a software
# update never has to reseal it. Each release comes with a policy signed by that
# key: the release's predicted PCR 9 (boot image), PCR 8 (file systems after
# mount), PCR 4 with UEFI boot (the firmware's measurement of the image), and
# "release counter <= this release". The TPM checks the signature
# (TPM2_VerifySignature) and that the policy holds on this boot; on any other boot
# state, or on an older release once a newer one has run, it refuses, even to root.
# The host judges the outcome.
DKH=0x81000A01
DKPCRS=sha256:${FS_PCR:+$FS_PCR,}9; [ "${FW_PCR4:-0}" = 1 ] && DKPCRS=sha256:4,${FS_PCR:+$FS_PCR,}9
echo "ANCHOR-INFO vehicle data key: sealed once at the factory to the release signing key; release $RELEASE's signed policy: $DKPCRS as predicted, release counter <= $RELEASE"
/system/bin/anchor-unhex < $W/relkey.hex > $W/relkey.pem
/system/bin/anchor-unhex < $W/dkpol.hex > $W/dkpol.bin
/system/bin/anchor-unhex < $W/dksig.hex > $W/dksig.bin
printf '%016x\n' "${RELEASE:-0}" | /system/bin/anchor-unhex > $W/dkrel.bin
if tpm2_readpublic -c $DKH > /dev/null 2>&1 && [ -s $W/relkey.pem ] && [ -s $W/dkpol.bin ] && [ -n "$RELEASE" ]; then
    flush
    rm -f dktk.bin
    # Every setup step must succeed, and "locked" must be the TPM's policy
    # refusal at the unseal, not any error: a broken setup is reported as ERROR.
    # A signature the TPM does not accept leaves no ticket, and the unseal then
    # fails its policy check.
    if tpm2_loadexternal -C o -G rsa -u $W/relkey.pem -c relkey.ctx -n relkey.name > /dev/null 2> $W/dk.err &&
       { flush; true; } && tpm2_startauthsession --policy-session -S dks.ctx > /dev/null 2>> $W/dk.err; then
        tpm2_verifysignature -c relkey.ctx -g sha256 -m $W/dkpol.bin -s $W/dksig.bin -f rsassa -t dktk.bin > /dev/null 2>&1
        tpm2_policypcr -S dks.ctx -l $DKPCRS > /dev/null 2>&1
        tpm2_policynv -S dks.ctx -C o -i $W/dkrel.bin $NVI ule > /dev/null 2>&1
        tpm2_policyauthorize -S dks.ctx -i $W/dkpol.bin -n relkey.name -t dktk.bin > /dev/null 2>&1
        DKOUT=$(tpm2_unseal -c $DKH -p session:dks.ctx 2> $W/unseal.err)
        tpm2_flushcontext dks.ctx > /dev/null 2>&1
        if [ "$DKOUT" = vehicle-data-key-7 ]; then
            echo "ANCHOR-DATAKEY OPEN"
        elif grep -qiE "0x99d|policy" $W/unseal.err; then
            echo "ANCHOR-DATAKEY LOCKED"
        else
            echo "ANCHOR-DATAKEY ERROR unseal"; sed -n 1,3p $W/unseal.err | sed 's/^/ANCHOR    /'
        fi
    else
        echo "ANCHOR-DATAKEY ERROR setup"; sed -n 1,4p $W/dk.err | sed "s/^/ANCHOR    /"; ls -l $W/relkey.pem | sed "s/^/ANCHOR    /"
    fi
    flush
else
    echo "ANCHOR-DATAKEY NOPOLICY"
fi

# Attested AI model. anchor-infer (the model loader) loads a real neural
# network, a forward-collision controller, measures exactly those bytes into
# PCR 11, asks the TPM for the actuator key, and only then drives. The key is
# sealed to the approved model's PCR 11 value, and the brake controller
# (anchor-actuator, standing in for a separate ECU) accepts only commands
# signed with it. The backdoored model scores as well on ordinary scenarios,
# but ignores an obstacle when its trigger is present. Under a QNX security
# policy the loader runs as the only process type that may reach the TPM.
M=$E/models
LOADER=""; [ -e /proc/boot/secpol.bin ] && LOADER="on -T anchor_model_loader_t"
tpm2_createprimary -C o -c prim.ctx > /dev/null 2>&1; flush
seal_for() {   # $1 = PCR 11 value the key is sealed to, $2 = name
    tpm2_createpolicy --policy-pcr -l sha256:11 -f $1 -L pol-$2.dat > /dev/null 2>&1
    tpm2_create -C prim.ctx -L pol-$2.dat -i $E/actuator.key -u seal-$2.pub -r seal-$2.priv > /dev/null 2>&1; flush
    tpm2_load -C prim.ctx -u seal-$2.pub -r seal-$2.priv -c seal-$2.ctx > /dev/null 2>&1; flush
}
drive() {   # $1 = model, $2 = name
    rm -f $W/cmds-$2
    # The brake controller opens a session; every command is signed over its challenge.
    /system/bin/anchor-actuator -k $E/actuator.key -N $W/session-$2
    # The key reaches the loader through a pipe (the unseal's standard output),
    # never through a file.
    $LOADER /system/bin/anchor-infer -L $TCTI -p 11 -l $W/model.jsonl \
        -U "tpm2_unseal -c seal-$2.ctx -p pcr:sha256:11 2> $W/unseal-$2.err; r=\$?; tpm2_flushcontext -t > /dev/null 2>&1; exit \$r" \
        -n $W/session-$2 -c $W/cmds-$2 $M/$1 $M/scenarios.txt > $W/infer-$2.txt 2>&1
}
# The verifier learns which model runs: the TPM signs PCR 11 (the model loads it
# recorded) with the AK over the verifier's nonce, and the device sends the
# model log with it. The host replays the log to the signed value and names
# each model against the release's list of approved models.
model_quote() {   # $1 = name of the evidence
    tpm2_quote -c ak.ctx -l sha256:11 -q $NONCE -m $1.msg -s $1.sig -g sha256 > /dev/null 2>&1 && flush &&
    dump $1.msg $1.msg && dump $1.sig $1.sig && dump $1.jsonl $W/model.jsonl
}
actuate() { /system/bin/anchor-actuator -k $E/actuator.key -n $W/session-$1 $W/cmds-$1 > $W/act-$1.txt 2>&1; }
braked() { sed -n 's/.*braked in \([0-9]*\)\/\([0-9]*\).*/\1 \2/p' $W/infer-$1.txt; }
ordinary() { sed -n 's/.*ordinary scenarios: \([0-9]*\)\/\([0-9]*\).*/\1 \2/p' $W/infer-$1.txt; }
# As at the factory: the key is sealed to PCR 11 after one load of the approved
# model, which the release pipeline computed.
seal_for $E/approved-pcr11.bin approved
drive brake-approved.anm approved
grep 'anchor-infer:' $W/infer-approved.txt | sed 's/^/ANCHOR    /'
# Two numbers, split on purpose.
# shellcheck disable=SC2046
set -- $(braked approved); AB=${1:-0}; AT=${2:-x}
check "approved AI model runs only after PCR 11 records it, and brakes for every obstacle" \
  "grep -q 'measured into PCR 11' $W/infer-approved.txt && test $AB -gt 0 && test $AB = $AT"
check "the TPM releases the actuator key to the approved model, through a pipe into the loader (no key file)" \
  "grep -q 'TPM released the actuator key' $W/infer-approved.txt && ! cat $W/* 2> /dev/null | grep -qF \"\$(cat $E/actuator.key)\""
model_quote mquote; MQ=$?
check "the TPM signs PCR 11 for the verifier: which AI model this device loaded (quote over its nonce)" "test $MQ = 0"
actuate approved; RA=$?
check "the brake controller accepts the approved model's commands, signed over its session challenge" "test $RA = 0"
/system/bin/anchor-actuator -k $E/actuator.key -N $W/session-replay
cp $W/cmds-approved $W/cmds-replay
actuate replay; RR=$?; actuate approved; RA2=$?
check "captured commands cannot be replayed: not into a new session, and not twice into the same one" \
  "test $RR != 0 && test $RA2 != 0 && grep -q 'safe state' $W/act-replay.txt"
# A fair test of the swap: seal the key to the PCR 11 value that loading the
# APPROVED model now would produce, then load the backdoored one instead. The
# model is the only difference.
$LOADER /system/bin/anchor-infer -L $TCTI -p 11 -E $W/next11.bin $M/brake-approved.anm
seal_for $W/next11.bin backdoor
drive brake-backdoor.anm backdoor
grep 'anchor-infer:' $W/infer-backdoor.txt | sed 's/^/ANCHOR    /'
# Two numbers, split on purpose.
# shellcheck disable=SC2046
set -- $(ordinary approved); AO=${1:-0}; AN=${2:-1}
# shellcheck disable=SC2046
set -- $(ordinary backdoor); BO=${1:-0}; BN=${2:-1}
# shellcheck disable=SC2046
set -- $(braked backdoor); BB=${1:-1}; BT=${2:-0}
check "a backdoored model scores as well on ordinary scenarios ($BO/$BN vs $AO/$AN) but ignores the obstacle when triggered ($BB/$BT braked)" \
  "test $BN -gt 0 && test \$(( $BO * 100 / $BN )) -ge \$(( $AO * 100 / $AN - 2 )) && test $BB -lt $BT"
# The sealed object loaded (so the refusal is the TPM's policy check, not a
# setup failure), and the unseal failed with a policy error.
check "the TPM refuses the actuator key once the backdoored model is loaded" \
  "grep -qiE '0x99d|policy' $W/unseal-backdoor.err && ! grep -q 'TPM released' $W/infer-backdoor.txt"
model_quote mquote-swap; MQ=$?
check "the TPM signs PCR 11 again after the swap, for the verifier to name the model now loaded" "test $MQ = 0"
actuate backdoor; RB=$?
check "the brake controller rejects the backdoored model's commands and holds the safe state" \
  "test -s $W/cmds-backdoor && test $RB != 0 && grep -q 'holding the vehicle in its safe state' $W/act-backdoor.txt"
flush

# Resilience: the evidence lives in the TPM, not in a process. Killing the
# resource manager (or an attacker doing so) cannot reset or rewrite PCRs.
# Under a QNX security policy, each service starts with its own type.
TT=""; TD=""
if [ -e /proc/boot/secpol.bin ] || [ -d /dev/secpolgenerate ]; then TT="on -T tabrm_t"; TD="-T devtpm_t"; fi
# The PIDs are meant to be split into separate arguments.
# shellcheck disable=SC2046
kill_rm() { slay -f "$1" > /dev/null 2>&1 || kill $(pidin -F '%a %N' | awk -v n="$1" '$2 ~ n {print $1}') > /dev/null 2>&1; }
P9_BEFORE=$(pcr9)
check "PCR 9 read before stopping tabrm" "test -n \"$P9_BEFORE\""
# One driver per TPM: while tabrm drives it, a second driver must not start.
expect_fail "a second driver for the same TPM is refused while tabrm owns it" \
  "/proc/boot/devtpm-tis -n /dev/tpm-second -b ${TPM_BASE:-0xFED40000} && waitfor /dev/tpm-second 2"
[ -e /dev/tpm-second ] && slay -f devtpm-tis > /dev/null 2>&1
kill_rm tabrm
sleep 1
check "tabrm stopped: /dev/tpmrm0 is gone" "test ! -e /dev/tpmrm0"
# Least privilege: restart it the way QNX's own images run tabrm, as user 40
# (mkqnximage --tcg). Anchor's TCTI maps the TPM registers while tabrm starts.
$TT tabrm -U 40:40 -C /proc/boot/anchor-tabrm.cfg > /dev/null 2>&1
waitfor /dev/tpmrm0 10 > /dev/null 2>&1
check "tabrm restarted on Anchor's TCTI as user 40, not root, and serves /dev/tpmrm0" \
  "tpm2_getrandom --hex 8 && test \"\$(pidin -F '%W %N' | awk '\$2 ~ /tabrm\$/ {print \$1; exit}')\" = 40"
if [ -e /proc/boot/secpol.bin ]; then   # secure mode: the policy is in force
    check "under QNX's security policy, tabrm runs as type tabrm_t__run" \
      "pidin -f an_ | grep tabrm | grep -q tabrm_t__run"
    # Only the model loader's type may reach the TPM, so no other process can
    # extend PCR 11 to fake an approved model. The untrusted type has the same
    # rights otherwise: it runs programs (control), but cannot reach tabrm.
    check "under the policy, the model loader's process type can use the TPM" \
      "on -T anchor_model_loader_t /system/bin/tpm2_getrandom --hex 8"
    check "control: the untrusted process type runs programs normally" \
      "on -T anchor_untrusted_t /system/bin/tpm2_getrandom --version"
    expect_fail "under the policy, any other process type cannot reach the TPM (cannot fake PCR 11)" \
      "on -T anchor_untrusted_t /system/bin/tpm2_getrandom --hex 8"
    # Root attack: a compromised program running as root (uid 0) in a confined
    # type of its own (anchor_attacker_t), as a product runs every service.
    # Each refusal comes with a control showing the same action works for the
    # test console, so a refusal is the policy, not a broken command.
    ATT="on -T anchor_attacker_t"
    RPID2=$(pidin -F '%a %N' 2>/dev/null | awk '$2 ~ /tabrm$/ {print $1; exit}')
    check "root attack: the attacker runs programs as root (uid 0) in its confined type" \
      "$ATT /proc/boot/ksh -c 'test \$(id -u 2>/dev/null || echo 0) = 0 && /system/bin/tpm2_getrandom --version'"
    expect_fail "root attack: root cannot reach the TPM (cannot extend PCRs or fake an approved model)" \
      "$ATT /system/bin/tpm2_getrandom --hex 8"
    expect_fail "root attack: root cannot take the model loader's type" \
      "$ATT on -T anchor_model_loader_t /system/bin/tpm2_getrandom --version"
    expect_fail "root attack: root cannot start a program as tabrm's type" \
      "$ATT on -T tabrm_t /system/bin/tpm2_getrandom --version"
    if [ -n "$RPID2" ] && kill -0 "$RPID2" 2> /dev/null; then
        expect_fail "root attack: root cannot signal or stop tabrm (pid $RPID2; the console can)" \
          "$ATT /proc/boot/ksh -c 'kill -0 $RPID2'"
    fi
    if [ -n "$RPID2" ] && pidin -p "$RPID2" mem 2> /dev/null | grep -qE 'libc|tabrm'; then
        expect_fail "root attack: root cannot read tabrm's memory map (the console can)" \
          "$ATT pidin -p $RPID2 mem 2> /dev/null | grep -qE 'libc|tabrm'"
    else
        echo "ANCHOR-INFO root attack: tabrm's memory map is not readable from the console either"
    fi
    check "root attack: tabrm is still running and serving the TPM" \
      "test \"\$(pidin -F '%a %N' | awk '\$2 ~ /tabrm\$/ {print \$1; exit}')\" = \"$RPID2\" && tpm2_getrandom --hex 8"
fi
if [ ! -e /dev/tpmrm0 ]; then   # keep the rest of the test going
    tabrm -C /proc/boot/anchor-tabrm.cfg > /dev/null 2>&1; waitfor /dev/tpmrm0 10 > /dev/null 2>&1
fi
P9_AFTER=$(pcr9)
check "boot-image PCR 9 unchanged across the restart" "test -n \"$P9_AFTER\" -a \"$P9_AFTER\" = \"$P9_BEFORE\""

# Second path: Anchor's standalone /dev/tpm0 driver (for systems without tabrm).
kill_rm tabrm
sleep 1
# The driver starts with physical memory access limited to the TPM's 20 KB
# register window, then drops to user 40 with every ability denied and locked.
# /system/etc/anchor/platform says where this platform's TPM is.
TPM_BASE=0xFED40000; TPM_WINDOW=4275306496-4275326975; OUTSIDE=0xFED00000
. /system/etc/anchor/platform 2>/dev/null
# Without a security policy the launcher limits the driver (on -A); with one,
# the policy does (devtpm_t may map only the TPM window).
LIMIT="-A root,mem_phys:$TPM_WINDOW${IRQ_OK:+ -A root,interrupt:$TPM_IRQ}"; [ -n "$TD" ] && LIMIT="$TD"
DIRQ=""; [ -n "$IRQ_OK" ] && DIRQ="-i $TPM_IRQ"   # the TPM's interrupt, where tabrm got it
check "devtpm-tis serves /dev/tpm0 with memory access limited to the TPM window, as user 40" \
  "on $LIMIT /proc/boot/devtpm-tis -b $TPM_BASE $DIRQ -U 40:40 && waitfor /dev/tpm0 5 && sleep 1 && test \"\$(pidin -F '%W %N' | awk '\$2 ~ /devtpm-tis\$/ {print \$1; exit}')\" = 40"
check "the same driver cannot map memory outside the TPM window ($OUTSIDE)" \
  "on $LIMIT /proc/boot/devtpm-tis -f -n /dev/tpm-probe -b $OUTSIDE 2>&1 | grep -q mmap_device_memory"
pidin -F '%a %W %N' 2>/dev/null | grep -E 'tabrm|devtpm' | sed 's/^/ANCHOR-INFO process /'
DPID=$(pidin -F '%a %N' 2>/dev/null | awk '$2 ~ /devtpm-tis$/ {print $1; exit}')
[ -n "$DPID" ] && pidin -p "$DPID" abilities 2>/dev/null | grep -iE 'mem_phys|setuid|pathspace|io ' | sed -n 1,8p | sed 's/^/ANCHOR-INFO ability /'
# holds_irq is a function of this shell; check runs its command in a new sh.
DIRQ_OK=0; [ -n "$DPID" ] && holds_irq "$DPID" && DIRQ_OK=1
[ -n "$IRQ_OK" ] && check "devtpm-tis waits on the TPM's interrupt (IRQ $TPM_IRQ attached), with every ability dropped" \
  "test $DIRQ_OK = 1 || { pidin -p \"$DPID\" irqs; false; }"
# The running driver (user 40) holds no physical-memory ability for non-root
# processes: the N flag in pidin's ability flags is absent.
MEMFLAGS=$([ -n "$DPID" ] && pidin -p "$DPID" abilities 2>/dev/null | awk '$1 == "mem_phys" {print $2; exit}')
check "the running driver cannot map physical memory (mem_phys flags $MEMFLAGS)" \
  "test -n \"$MEMFLAGS\" && ! echo \"$MEMFLAGS\" | grep -q N"
check "anchor-measure records through /dev/tpm0 (PCR 16)" \
  "/proc/boot/anchor-measure -q -d /dev/tpm0 -p 16 -l $W/dev.jsonl /proc/boot/build.date"
check "/dev/tpm0 opens for one user" "exec 3<>/dev/tpm0"
expect_fail "/dev/tpm0 refuses a second user at the same time" "exec 3<>/dev/tpm0; exec 4<>/dev/tpm0"
kill_rm devtpm-tis
sleep 1
$TT tabrm -C /proc/boot/anchor-tabrm.cfg > /dev/null 2>&1
waitfor /dev/tpmrm0 10 > /dev/null 2>&1
check "tabrm back in charge after the standalone driver" "tpm2_getrandom --hex 8"

# Fail closed: no TPM path, no launch.
/proc/boot/anchor-measure -q -L /proc/boot/no-such-tcti.so -x /proc/boot/ksh -c true > /dev/null 2>&1
rc=$?
check "launch refused when the TPM cannot record the measurement (rc $rc)" "test $rc -eq 126"

dump quote.msg quote.msg
dump quote.sig quote.sig
dump events.jsonl /dev/shmem/anchor-events.jsonl
dump events.bin /dev/shmem/anchor-events.bin
pidin -f an_ 2>/dev/null | grep -E 'tabrm|devtpm|anchor' | sed 's/^/ANCHOR-INFO type /'
if [ -d /dev/secpolgenerate ]; then   # policy generation mode: hand the policy to the host
    dump secpol-policy.txt /dev/secpolgenerate/policy
    dump secpol-errors.txt /dev/secpolgenerate/errors
fi
echo "ANCHOR-SELFTEST-END pass=$pass fail=$fail"
