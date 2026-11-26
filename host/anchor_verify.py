#!/usr/bin/env python3
"""anchor-verify: remote attestation verifier for Anchor (QNX OS 8.0 + TPM 2.0).

Given a TPM quote from the device, the device's event log and an allowlist,
it answers one question: is the software running on the device exactly the
software we expect? And if not, which file changed?

Checks, in order (any failure means "not trusted"):
  1. the quote signature verifies with the device's attestation key (AK),
  2. the quote is fresh: it contains our nonce,
  3. the quoted PCR digest equals what the event log replays to
     (so the log was not edited after the fact),
  4. every measured file in the log is on the allowlist with the same hash.

Inputs come from tpm2-tools on the device:
  tpm2_createak ... -f pem -u ak.pem         (AK public key, PEM)
  tpm2_quote -c ak.ctx -l sha256:10 -q <nonce> -m quote.msg -s quote.sig -g sha256

Usage:
  anchor_verify.py --ak ak.pem --msg quote.msg --sig quote.sig --nonce HEX \
                   --log anchor-events.jsonl --allow allowlist.json [--pcr 10] [--json]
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


def replay(events: list, pcr: int) -> bytes:
    value = bytes(32)
    for e in events:
        if e.get("pcr") == pcr and e.get("alg") == "sha256":
            value = hashlib.sha256(value + bytes.fromhex(e["digest"])).digest()
    return value


def check(args) -> dict:
    report = {"trusted": False, "checks": [], "changed": [], "unknown": []}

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

    if q["selection"] != [(TPM_ALG_SHA256, [args.pcr])]:
        step("quote covers the measurement PCR", False, "selection %s" % q["selection"])
        return report

    events = [json.loads(l) for l in open(args.log, encoding="utf-8") if l.strip()]
    expected_pcr = replay(events, args.pcr)
    expected_digest = hashlib.sha256(expected_pcr).digest()
    if not step("event log matches the quoted PCR (log not edited)",
                q["pcr_digest"] == expected_digest,
                "pcr%d replays to %s" % (args.pcr, expected_pcr.hex()[:16] + "...")):
        return report

    allow = json.load(open(args.allow, encoding="utf-8"))
    for e in events:
        if e.get("pcr") != args.pcr:
            continue
        want = allow.get(e["path"])
        if want is None:
            report["unknown"].append({"path": e["path"], "digest": e["digest"]})
        elif want.lower() != e["digest"].lower():
            report["changed"].append({"path": e["path"], "expected": want, "measured": e["digest"]})
    ok = not report["changed"] and not report["unknown"]
    detail = "%d files measured" % sum(1 for e in events if e.get("pcr") == args.pcr)
    step("every measured file is on the allowlist", ok, detail)
    report["trusted"] = ok
    return report


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    for name in ("ak", "msg", "sig", "nonce", "log", "allow"):
        p.add_argument("--" + name, required=True)
    p.add_argument("--pcr", type=int, default=10)
    p.add_argument("--json", action="store_true", help="print the report as JSON")
    args = p.parse_args()
    try:
        report = check(args)
    except (OSError, ValueError, json.JSONDecodeError) as e:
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
            print("UNKNOWN  %s  %s" % (u["path"], u["digest"]))
        print("\nTRUSTED" if report["trusted"] else "\nNOT TRUSTED")
    return 0 if report["trusted"] else 1


if __name__ == "__main__":
    sys.exit(main())
