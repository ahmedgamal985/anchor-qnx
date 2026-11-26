#!/bin/sh
# Anchor on-target self-test, run by post_startup.sh on QEMU test images.
# Every check uses QNX's own tpm2-tools through QNX's TPM resource manager
# (tabrm, /dev/tpmrm0), which reaches the TPM through Anchor's TIS TCTI.
# Artifacts for the host verifier are printed as hex between markers.

export TPM2TOOLS_TCTI=/proc/boot/libtcti_tabrm.so.1
TCTI=/proc/boot/libtcti_tabrm.so.1
E=/system/etc/anchor
W=/tmp/anchor-selftest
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
check "tabrm serves /dev/tpmrm0 through Anchor's TIS TCTI" "test -e /dev/tpmrm0"
check "boot image was measured at early boot (event log present)" "test -s /dev/shmem/anchor-events.jsonl"
check "QNX tpm2_getrandom works through tabrm" "tpm2_getrandom --hex 16"
check "QNX tpm2_getcap reads the TPM's manufacturer" "tpm2_getcap properties-fixed | grep -q TPM2_PT_MANUFACTURER"
check "QNX tpm2_pcrread reads PCR 9 (boot image)" "tpm2_pcrread sha256:9 | grep -q 0x"

# Attestation: an AK under the EK, and a quote over PCR 9 with the verifier's nonce.
check "QNX tpm2-tools create an EK and an attestation key" \
  "tpm2_createek -c ek.ctx -G ecc -u ek.pub && tpm2_createak -C ek.ctx -c ak.ctx -G ecc -g sha256 -s ecdsa -u ak.pem -f pem -n ak.name"
flush
check "signed quote over PCR 9 with the verifier's nonce" \
  "tpm2_quote -c ak.ctx -l sha256:9 -q $(cat $E/nonce) -m quote.msg -s quote.sig -g sha256"
flush

# Attested AI model: a key sealed to PCR 11 (the model PCR) opens only while
# exactly the approved model has been measured.
check "approved AI model measured into PCR 11" \
  "/proc/boot/anchor-measure -q -L $TCTI -p 11 -l $W/model.jsonl $E/model.bin"
tpm2_createprimary -C o -c prim.ctx > /dev/null 2>&1; flush
tpm2_createpolicy --policy-pcr -l sha256:11 -f $E/approved-pcr11.bin -L pol.dat > /dev/null 2>&1
printf 'actuator-key-42' | tpm2_create -C prim.ctx -L pol.dat -i- -u seal.pub -r seal.priv > /dev/null 2>&1; flush
tpm2_load -C prim.ctx -u seal.pub -r seal.priv -c seal.ctx > /dev/null 2>&1; flush
check "sealed actuator key opens for the approved model" \
  "test \"\$(tpm2_unseal -c seal.ctx -p pcr:sha256:11)\" = actuator-key-42"
flush
/proc/boot/anchor-measure -q -L $TCTI -p 11 -l $W/model.jsonl $E/evil-model.bin > /dev/null 2>&1
tpm2_load -C prim.ctx -u seal.pub -r seal.priv -c seal2.ctx > /dev/null 2>&1; flush
expect_fail "sealed key stays locked once a swapped model is loaded" \
  "tpm2_unseal -c seal2.ctx -p pcr:sha256:11"
flush

# Fail closed: no TPM path, no launch.
/proc/boot/anchor-measure -q -L /proc/boot/no-such-tcti.so -x /proc/boot/ksh -c true > /dev/null 2>&1
rc=$?
check "launch refused when the TPM cannot record the measurement (rc $rc)" "test $rc -eq 126"

dump ak.pem ak.pem
dump quote.msg quote.msg
dump quote.sig quote.sig
dump events.jsonl /dev/shmem/anchor-events.jsonl
echo "ANCHOR-SELFTEST-END pass=$pass fail=$fail"
