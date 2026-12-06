#!/usr/bin/env python3
"""anchor-verify: remote attestation verifier for Anchor (QNX OS 8.0 + TPM 2.0).

Given a TPM quote from the device, the device's event log and an allowlist,
it answers one question: is the software running on the device exactly the
software we expect? And if not, which file changed?

Checks, in order (any failure means "not trusted"):
  1. the quote signature verifies with the device's attestation key (AK),
  2. the quote is fresh: it contains our nonce,
  3. the quoted PCR digest equals what the event log replays to
     (so the log was not edited after the fact); the log can be Anchor's
     JSON lines or a standard TCG binary event log,
  4. with --fw-pcr4, the firmware's PCR 4 (its measurement of the boot
     image, taken before the image ran) equals the release reference,
  5. the measured files are exactly the release image's files: each on the
     allowlist with the same hash, none missing, none twice, none unknown,
  6. with --fs-allow, the file systems measured after they were mounted
     (PCR 8: /system, the device's /etc, root's SSH settings) are exactly the
     release's, with owners and permissions (host/anchor_fsimage.py),
  7. with --release, the TPM's monotonic release counter (TPM2_NV_Certify,
     signed by the AK over our nonce) equals the booted release: a higher
     counter means the device ran a newer release before (rollback).

Inputs come from tpm2-tools on the device:
  tpm2_createak ... -f pem -u ak.pem         (AK public key, PEM)
  tpm2_quote -c ak.ctx -l sha256:10 -q <nonce> -m quote.msg -s quote.sig -g sha256

Usage:
  anchor_verify.py --ak ak.pem --msg quote.msg --sig quote.sig --nonce HEX \
                   --log anchor-events.bin --allow allowlist.json [--pcr 10] [--json]
                   [--fw-pcr4 device-pcr4.bin --fw-ref release-pcr4.bin]
                   [--fs-allow allow-fs.json [--fs-pcr 8]]
Exit code: 0 trusted, 1 not trusted, 2 bad input.

Needs: python3, the 'cryptography' package.
SPDX-License-Identifier: Apache-2.0
"""
import argparse
import hashlib
import json
import struct
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

TPM_GENERATED_VALUE = 0xFF544347
TPM_ST_ATTEST_QUOTE = 0x8018
TPM_ALG_RSASSA = 0x0014
TPM_ALG_RSAPSS = 0x0016
TPM_ALG_ECDSA = 0x0018
TPM_ALG_SHA256 = 0x000B


class Reader:
    def __init__(self, data: bytes):
        self.d, self.i = data, 0

    def take(self, n: int) -> bytes:
        if self.i + n > len(self.d):
            raise ValueError("truncated structure")
        b = self.d[self.i:self.i + n]
        self.i += n
        return b

    def u8(self): return self.take(1)[0]
    def u16(self): return struct.unpack(">H", self.take(2))[0]
    def u32(self): return struct.unpack(">I", self.take(4))[0]
    def u64(self): return struct.unpack(">Q", self.take(8))[0]
    def tpm2b(self): return self.take(self.u16())


def parse_quote(msg: bytes) -> dict:
    r = Reader(msg)
    magic, typ = r.u32(), r.u16()
    if magic != TPM_GENERATED_VALUE:
        raise ValueError("not a TPM-generated structure (magic %#x)" % magic)
    if typ != TPM_ST_ATTEST_QUOTE:
        raise ValueError("not a quote (type %#x)" % typ)
    q = {"signer": r.tpm2b().hex(), "nonce": r.tpm2b()}
    q["clock"], q["reset_count"], q["restart_count"], q["safe"] = r.u64(), r.u32(), r.u32(), r.u8()
    q["firmware"] = r.u64()
    sel = []
    for _ in range(r.u32()):
        alg, size = r.u16(), r.u8()
        bitmap = r.take(size)
        pcrs = [i for i in range(size * 8) if bitmap[i // 8] & (1 << (i % 8))]
        sel.append((alg, pcrs))
    q["selection"], q["pcr_digest"] = sel, r.tpm2b()
    return q


TPM_ST_ATTEST_NV = 0x8014
# Anchor's release counter: an NV index of type counter (it can only go up; a
# counter defined later starts at the highest value any counter ever had).
NV_COUNTER_INDEX = 0x01800A00
NV_COUNTER_ATTRS = (0x2 | 0x4 | 0x10 | 0x20000 | 0x40000 | 0x2000000 | 0x20000000)
#                  ownerwrite authwrite nt=counter ownerread authread no_da written


def nv_counter_name(index: int = NV_COUNTER_INDEX, attrs: int = NV_COUNTER_ATTRS) -> bytes:
    """TPM name of the counter: nameAlg || SHA-256(TPMS_NV_PUBLIC). Only an NV
    index with exactly these attributes (a written counter) has this name."""
    pub = struct.pack(">IHIHH", index, TPM_ALG_SHA256, attrs, 0, 8)
    return struct.pack(">H", TPM_ALG_SHA256) + hashlib.sha256(pub).digest()


def parse_nv_certify(msg: bytes) -> dict:
    """TPMS_ATTEST of type NV (TPM2_NV_Certify): the signed contents of an NV index."""
    r = Reader(msg)
    magic, typ = r.u32(), r.u16()
    if magic != TPM_GENERATED_VALUE:
        raise ValueError("not a TPM-generated structure (magic %#x)" % magic)
    if typ != TPM_ST_ATTEST_NV:
        raise ValueError("not an NV certification (type %#x)" % typ)
    a = {"signer": r.tpm2b().hex(), "nonce": r.tpm2b()}
    r.u64(); r.u32(); r.u32(); r.u8(); r.u64()          # clock info, firmware version
    a["name"], a["offset"], a["contents"] = r.tpm2b(), r.u16(), r.tpm2b()
    return a


def check_release_counter(ak_pem: bytes, msg: bytes, sig: bytes, nonce: bytes, release: int) -> tuple:
    """Returns (ok, detail). The device's TPM signed its release counter with
    the AK over our nonce; the counter must equal the release it booted. A
    higher counter means the device has run a newer release before: rollback."""
    try:
        verify_signature(ak_pem, msg, sig)
    except (InvalidSignature, ValueError) as e:
        return False, "counter not signed by the device's attestation key (%s)" % (e or "bad signature")
    a = parse_nv_certify(msg)
    if a["nonce"] != nonce:
        return False, "counter certification is not fresh"
    if a["name"] != nv_counter_name() or a["offset"] != 0 or len(a["contents"]) != 8:
        return False, "certified NV index is not Anchor's release counter"
    counter = int.from_bytes(a["contents"], "big")
    if counter > release:
        return False, "ROLLBACK: this device has run release %d, now boots release %d" % (counter, release)
    if counter < release:
        return False, "release counter %d was not advanced to release %d" % (counter, release)
    return True, "counter %d = release %d" % (counter, release)


def verify_signature(ak_pem: bytes, msg: bytes, sig: bytes) -> None:
    key = serialization.load_pem_public_key(ak_pem)
    r = Reader(sig)
    alg, halg = r.u16(), r.u16()
    if halg != TPM_ALG_SHA256:
        raise ValueError("unsupported signature hash %#x" % halg)
    if alg == TPM_ALG_ECDSA:
        rr, ss = int.from_bytes(r.tpm2b(), "big"), int.from_bytes(r.tpm2b(), "big")
        if not isinstance(key, ec.EllipticCurvePublicKey):
            raise ValueError("ECDSA signature but AK is not an EC key")
        key.verify(encode_dss_signature(rr, ss), msg, ec.ECDSA(hashes.SHA256()))
    elif alg in (TPM_ALG_RSASSA, TPM_ALG_RSAPSS):
        s = r.tpm2b()
        if not isinstance(key, rsa.RSAPublicKey):
            raise ValueError("RSA signature but AK is not an RSA key")
        pad = padding.PKCS1v15() if alg == TPM_ALG_RSASSA else padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.AUTO)
        key.verify(s, msg, pad, hashes.SHA256())
    else:
        raise ValueError("unsupported signature algorithm %#x" % alg)


EV_NO_ACTION = 0x00000003
SPEC_ID = b"Spec ID Event03\0"


def parse_tcg_log(data: bytes) -> list:
    """Parses a TCG crypto-agile binary event log (TCG PC Client Platform
    Firmware Profile) into the same event dicts as the JSON log. Only the
    SHA-256 digests are kept; every algorithm listed in the Spec ID event is
    parsed so its digests can be skipped."""
    pos = 0

    def take(n):
        nonlocal pos
        if pos + n > len(data):
            raise ValueError("truncated TCG event log")
        b = data[pos:pos + n]
        pos += n
        return b

    def u16(): return struct.unpack("<H", take(2))[0]
    def u32(): return struct.unpack("<I", take(4))[0]

    pcr, etype, digest, size = u32(), u32(), take(20), u32()
    spec = take(size)
    if pcr != 0 or etype != EV_NO_ACTION or digest != bytes(20) or not spec.startswith(SPEC_ID):
        raise ValueError("not a TCG crypto-agile event log (no Spec ID event)")
    if len(spec) < 28:
        raise ValueError("truncated Spec ID event")
    nalg = struct.unpack_from("<I", spec, 24)[0]
    if len(spec) < 28 + 4 * nalg + 1:
        raise ValueError("truncated Spec ID event")
    sizes = dict(struct.unpack_from("<HH", spec, 28 + 4 * i) for i in range(nalg))
    if sizes.get(TPM_ALG_SHA256) != 32:
        raise ValueError("TCG event log has no SHA-256 bank")
    events = []
    while pos < len(data):
        pcr, etype, count = u32(), u32(), u32()
        digests = {}
        for _ in range(count):
            alg = u16()
            if alg not in sizes:
                raise ValueError("TCG event uses algorithm %#x not listed in the Spec ID event" % alg)
            digests[alg] = take(sizes[alg])
        event = take(u32())
        if etype == EV_NO_ACTION:
            continue
        if TPM_ALG_SHA256 not in digests:
            raise ValueError("TCG event without a SHA-256 digest")
        events.append({"seq": len(events), "pcr": pcr, "alg": "sha256", "type": etype,
                       "digest": digests[TPM_ALG_SHA256].hex(),
                       "path": event.rstrip(b"\0").decode("utf-8", "replace")})
    return events


def load_events(path: str) -> tuple:
    """Returns (events, format). JSON lines start with '{'; a TCG binary log
    starts with its Spec ID event, whose first field (PCR 0) is four zero bytes."""
    data = open(path, "rb").read()
    if data[:1] == b"{" or not data.strip():
        events = [json.loads(l) for l in data.decode("utf-8").splitlines() if l.strip()]
        for e in events:   # the device wrote this file: check every field's type
            if not (isinstance(e, dict) and type(e.get("pcr")) is int and isinstance(e.get("alg"), str)
                    and isinstance(e.get("path"), str) and isinstance(e.get("digest"), str)
                    and len(e["digest"]) == 64 and all(c in "0123456789abcdefABCDEF" for c in e["digest"])):
                raise ValueError("malformed event in JSON log: %.80r" % (e,))
        return events, "json"
    return parse_tcg_log(data), "tcg"


def replay(events: list, pcr: int) -> bytes:
    value = bytes(32)
    for e in events:
        if e.get("pcr") == pcr and e.get("alg") == "sha256":
            value = hashlib.sha256(value + bytes.fromhex(e["digest"])).digest()
    return value


def check(args) -> dict:
    report = {"trusted": False, "checks": [], "changed": [], "unknown": [], "missing": []}

    def step(name, ok, detail=""):
        report["checks"].append({"check": name, "ok": ok, "detail": detail})
        return ok

    msg = open(args.msg, "rb").read()
    sig = open(args.sig, "rb").read()
    try:
        verify_signature(open(args.ak, "rb").read(), msg, sig)
        step("quote signed by the device's attestation key", True)
    except (InvalidSignature, ValueError) as e:
        step("quote signed by the device's attestation key", False, str(e) or "bad signature")
        return report

    q = parse_quote(msg)
    if not step("quote is fresh (contains our nonce)", q["nonce"] == bytes.fromhex(args.nonce),
                "nonce " + q["nonce"].hex()):
        return report

    fs_pcr = args.fs_pcr if args.fs_allow else None
    if args.fw_pcr4 and 4 in (args.pcr, fs_pcr):
        raise ValueError("PCR 4 is the firmware's; measure the boot image into another PCR")
    if fs_pcr == args.pcr:
        raise ValueError("--fs-pcr must differ from --pcr")
    mpcrs = sorted(x for x in (args.pcr, fs_pcr) if x is not None)
    want_sel = sorted(mpcrs + ([4] if args.fw_pcr4 else []))
    if q["selection"] != [(TPM_ALG_SHA256, want_sel)]:
        step("quote covers the measurement PCR" + ("s" if len(mpcrs) > 1 else ""), False,
             "selection %s" % q["selection"])
        return report

    events, fmt = load_events(args.log)
    report["log_format"] = fmt
    # With --fw-pcr4, the quote covers PCR 4 (the firmware's measurement of the
    # boot image, taken before the image ran) and the measurement PCRs; the
    # device reports its PCR 4 value and the quote's digest binds it. The TPM
    # hashes the selected PCR values in ascending order (PCR 4 first).
    fw = open(args.fw_pcr4, "rb").read() if args.fw_pcr4 else b""
    if args.fw_pcr4 and len(fw) != 32:
        raise ValueError("--fw-pcr4 must hold one SHA-256 PCR value (32 bytes)")
    replayed = {x: replay(events, x) for x in mpcrs}
    expected_digest = hashlib.sha256(fw + b"".join(replayed[x] for x in mpcrs)).digest()
    if not step("event log matches the quoted PCR" + ("s" if len(mpcrs) > 1 else "") + " (log not edited)",
                q["pcr_digest"] == expected_digest,
                "%s log, %s" % ("TCG binary" if fmt == "tcg" else "JSON",
                                ", ".join("pcr%d replays to %s..." % (x, replayed[x].hex()[:16]) for x in mpcrs))):
        return report
    fw_ok = True
    if args.fw_pcr4:
        # Not an early return: the file comparison below still names what changed.
        ref = open(args.fw_ref, "rb").read() if args.fw_ref else b""
        fw_ok = step("firmware measured the release boot image before it ran (PCR 4)",
                     len(ref) == 32 and fw == ref, "PCR 4 " + fw.hex()[:16] + "...")

    def compare(pcr, allow_path):
        """Measured files of one PCR against its allowlist; adds to the report."""
        allow = json.load(open(allow_path, encoding="utf-8"))
        if not isinstance(allow, dict) or not all(isinstance(v, str) for v in allow.values()):
            raise ValueError("allowlist must map paths to SHA-256 hex digests")
        measured = [e for e in events if e.get("pcr") == pcr]
        seen = set()
        for e in measured:
            want = allow.get(e["path"])
            if e["path"] in seen:
                report["unknown"].append({"path": e["path"], "digest": e["digest"], "pcr": pcr,
                                          "why": "measured twice"})
            elif want is None:
                report["unknown"].append({"path": e["path"], "digest": e["digest"], "pcr": pcr})
            elif want.lower() != e["digest"].lower():
                report["changed"].append({"path": e["path"], "expected": want, "measured": e["digest"],
                                          "pcr": pcr})
            seen.add(e["path"])
        # Every release file must have been measured: a device that skips a
        # file, or measures nothing at all, is not the release image.
        missing = sorted(set(allow) - seen)
        report["missing"] += missing
        bad = [x for x in report["changed"] + report["unknown"] if x["pcr"] == pcr]
        return bool(measured) and not bad and not missing, "%d files measured, %d expected" % (
            len(measured), len(allow))

    ok, detail = compare(args.pcr, args.allow)
    step(getattr(args, "label", None) or "measured files are exactly the release image's files", ok, detail)
    if fs_pcr is not None:
        fs_ok, detail = compare(fs_pcr, args.fs_allow)
        step("file systems after mount are exactly the release's (PCR %d: /system, /etc, root's SSH keys)"
             % fs_pcr, fs_ok, detail)
        ok = ok and fs_ok
    rb_ok = True
    if args.release is not None:
        if not (args.nv_msg and args.nv_sig):
            raise ValueError("--release needs --nv-msg and --nv-sig")
        rb_ok, why = check_release_counter(open(args.ak, "rb").read(), open(args.nv_msg, "rb").read(),
                                           open(args.nv_sig, "rb").read(), bytes.fromhex(args.nonce),
                                           args.release)
        step("no rollback: the TPM's release counter matches the booted release", rb_ok, why)
    report["trusted"] = ok and fw_ok and rb_ok
    return report


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    for name in ("ak", "msg", "sig", "nonce", "log", "allow"):
        p.add_argument("--" + name, required=True)
    p.add_argument("--pcr", type=int, default=10)
    p.add_argument("--fw-pcr4", help="the device's PCR 4 value (32 bytes) to check with the quote")
    p.add_argument("--fw-ref", help="reference PCR 4 of the release image (32 bytes)")
    p.add_argument("--fs-allow", help="allowlist of the file systems measured after mount (anchor_fsimage.py)")
    p.add_argument("--fs-pcr", type=int, default=8, help="PCR the file systems are measured into (default 8)")
    p.add_argument("--release", type=int, help="release number the device must be booting")
    p.add_argument("--nv-msg", help="TPM2_NV_Certify attestation of the release counter")
    p.add_argument("--nv-sig", help="its signature by the AK")
    p.add_argument("--label", default="measured files are exactly the release image's files",
                   help="name of the check of --pcr against --allow (e.g. for the AI models in PCR 11)")
    p.add_argument("--json", action="store_true", help="print the report as JSON")
    args = p.parse_args()
    try:
        report = check(args)
    except (OSError, ValueError, RecursionError) as e:
        print("anchor-verify: bad input: %s" % e, file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for c in report["checks"]:
            print("%s  %s%s" % ("PASS" if c["ok"] else "FAIL", c["check"],
                                ("  (" + c["detail"] + ")") if c["detail"] else ""))
        for c in report["changed"]:
            print("CHANGED  %s\n         expected %s\n         measured %s"
                  % (c["path"], c["expected"], c["measured"]))
        for u in report["unknown"]:
            print("UNKNOWN  %s  %s%s" % (u["path"], u["digest"], ("  (" + u["why"] + ")") if "why" in u else ""))
        for m in report.get("missing", []):
            print("MISSING  %s" % m)
        print("\nTRUSTED" if report["trusted"] else "\nNOT TRUSTED")
    return 0 if report["trusted"] else 1


if __name__ == "__main__":
    sys.exit(main())
