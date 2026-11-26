#!/usr/bin/env python3
"""Anchor fuzz test for the host-side parsers: everything the verifier reads
comes from the device, so a compromised device controls every byte of it.

Targets: the TCG binary event log parser, the TPMS_ATTEST (quote and NV
certification) parsers, the
quote signature check, the TPM2B_PUBLIC parser (AK/EK) and the event-log
loader. Inputs are valid seeds mutated with bit flips, byte edits, insertions,
deletions, truncations, length-field rewrites and splices, plus pure noise.

A parser may only fail with ValueError (the verifier's "bad input", exit 2) or
InvalidSignature. Any other exception is a bug and stops the run with the
input that triggered it saved in build/fuzz/.

Usage: fuzz_host.py [iterations per target] [seed]     (default 30000, 1)
SPDX-License-Identifier: Apache-2.0
"""
import hashlib
import os
import pathlib
import random
import struct
import sys
import tempfile
import traceback

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "host"))

from cryptography.exceptions import InvalidSignature  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature  # noqa: E402

import anchor_credential  # noqa: E402
import anchor_verify  # noqa: E402

OUT = ROOT / "build" / "fuzz"


# ---------- valid seeds ----------

def tcg_log(n_events: int, rng: random.Random) -> bytes:
    spec = (b"Spec ID Event03\0" + struct.pack("<IBBBB", 0, 0, 2, 2, 2) + struct.pack("<I", 2)
            + struct.pack("<HH", 0x0004, 20) + struct.pack("<HH", 0x000B, 32) + b"\0")
    out = struct.pack("<II", 0, 3) + bytes(20) + struct.pack("<I", len(spec)) + spec
    for i in range(n_events):
        path = ("/proc/boot/file%d" % i).encode() + b"\0"
        out += struct.pack("<III", 9, 0x0D, 2)
        out += struct.pack("<H", 0x0004) + rng.randbytes(20)
        out += struct.pack("<H", 0x000B) + rng.randbytes(32)
        out += struct.pack("<I", len(path)) + path
    return out


def nv_certify_msg(rng: random.Random) -> bytes:
    return (struct.pack(">IH", 0xFF544347, 0x8014) + struct.pack(">H", 34) + rng.randbytes(34)
            + struct.pack(">H", 16) + rng.randbytes(16) + struct.pack(">QIIB", 1, 2, 3, 1)
            + struct.pack(">Q", 4) + struct.pack(">H", 34) + anchor_verify.nv_counter_name()
            + struct.pack(">H", 0) + struct.pack(">H", 8) + struct.pack(">Q", 2))


def quote_msg(rng: random.Random) -> bytes:
    sel = struct.pack(">I", 1) + struct.pack(">HB", 0x000B, 3) + bytes([0, 2, 0])
    return (struct.pack(">IH", 0xFF544347, 0x8018) + struct.pack(">H", 34) + rng.randbytes(34)
            + struct.pack(">H", 16) + rng.randbytes(16) + struct.pack(">QIIB", 1, 2, 3, 1)
            + struct.pack(">Q", 4) + sel + struct.pack(">H", 32) + rng.randbytes(32))


def tpm2b_public_ecc(key) -> bytes:
    nums = key.public_key().public_numbers()
    t = (struct.pack(">HHI", 0x0023, 0x000B, 0x00050072) + struct.pack(">H", 0)
         + struct.pack(">H", 0x0010) + struct.pack(">HH", 0x0018, 0x000B)
         + struct.pack(">HH", 0x0003, 0x0010)
         + struct.pack(">H", 32) + nums.x.to_bytes(32, "big")
         + struct.pack(">H", 32) + nums.y.to_bytes(32, "big"))
    return struct.pack(">H", len(t)) + t


def tpm2b_public_rsa(rng: random.Random) -> bytes:
    n = rng.randbytes(256)
    t = (struct.pack(">HHI", 0x0001, 0x000B, 0x000300B2) + struct.pack(">H", 32) + rng.randbytes(32)
         + struct.pack(">HHH", 0x0006, 128, 0x0043) + struct.pack(">H", 0x0010)
         + struct.pack(">HI", 2048, 0) + struct.pack(">H", 256) + bytes([0x80 | n[0]]) + n[1:])
    return struct.pack(">H", len(t)) + t


# ---------- mutations ----------

def mutate(data: bytes, rng: random.Random, pool: list) -> bytes:
    b = bytearray(data)
    for _ in range(rng.choice((1, 1, 1, 2, 3, 8))):
        op = rng.randrange(9)
        if op == 0 and b:                                   # bit flip
            i = rng.randrange(len(b)); b[i] ^= 1 << rng.randrange(8)
        elif op == 1 and b:                                 # random byte
            b[rng.randrange(len(b))] = rng.randrange(256)
        elif op == 2 and b:                                 # interesting byte
            b[rng.randrange(len(b))] = rng.choice((0, 1, 0x7F, 0x80, 0xFF))
        elif op == 3:                                       # insert bytes
            i = rng.randrange(len(b) + 1); b[i:i] = rng.randbytes(rng.randrange(1, 9))
        elif op == 4 and b:                                 # delete bytes
            i = rng.randrange(len(b)); del b[i:i + rng.randrange(1, 9)]
        elif op == 5 and b:                                 # truncate
            del b[rng.randrange(len(b)):]
        elif op == 6 and len(b) >= 4:                       # rewrite a 16/32-bit field
            i = rng.randrange(len(b) - 3)
            v = rng.choice((0, 1, 2, 0x7F, 0xFF, 0x100, 0xFFFF, 0x10000, 0x7FFFFFFF, 0xFFFFFFFF,
                            len(b), len(b) - i, rng.randrange(1 << 32)))
            fmt = rng.choice(("<H", ">H", "<I", ">I"))
            b[i:i + struct.calcsize(fmt)] = struct.pack(fmt, v & (0xFFFF if "H" in fmt else 0xFFFFFFFF))
        elif op == 7 and pool:                              # splice with another seed
            o = rng.choice(pool); i = rng.randrange(len(b) + 1); j = rng.randrange(len(o) + 1)
            b = b[:i] + bytearray(o[j:])
        elif op == 8:                                       # duplicate a chunk
            if b:
                i = rng.randrange(len(b)); b[i:i] = b[i:i + rng.randrange(1, 64)]
    return bytes(b)


# ---------- targets ----------

def t_tcg(data):
    anchor_verify.replay(anchor_verify.parse_tcg_log(data), 9)


def t_nv(data):
    anchor_verify.parse_nv_certify(data)
    n = len(data) // 3
    anchor_verify.check_release_counter(AK_PEM, data, data[n:], data[:16], 2)


def t_quote(data):
    anchor_verify.parse_quote(data)


AK = ec.generate_private_key(ec.SECP256R1())
AK_PEM = AK.public_key().public_bytes(serialization.Encoding.PEM,
                                      serialization.PublicFormat.SubjectPublicKeyInfo)


def signature(msg: bytes) -> bytes:
    r, s = decode_dss_signature(AK.sign(msg, ec.ECDSA(hashes.SHA256())))
    return (struct.pack(">HH", 0x0018, 0x000B) + struct.pack(">H", 32) + r.to_bytes(32, "big")
            + struct.pack(">H", 32) + s.to_bytes(32, "big"))


def t_sig(data):
    # Input: 2-byte message length, message, TPMT_SIGNATURE.
    n = int.from_bytes(data[:2], "big")
    anchor_verify.verify_signature(AK_PEM, data[2:2 + n], data[2 + n:])


def t_public(data):
    p = anchor_credential.Public(data)
    p.name()
    p.public_der()


def t_load(data):
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(data)
    try:
        events, _ = anchor_verify.load_events(f.name)
        anchor_verify.replay(events, 9)
    finally:
        os.unlink(f.name)


def main() -> int:
    iters = int(sys.argv[1]) if len(sys.argv) > 1 else 30000
    rng = random.Random(int(sys.argv[2]) if len(sys.argv) > 2 else 1)
    OUT.mkdir(parents=True, exist_ok=True)
    q = quote_msg(rng)
    json_log = b"".join(b'{"seq":%d,"pcr":9,"alg":"sha256","digest":"%s","path":"/f%d"}\n'
                        % (i, hashlib.sha256(bytes([i])).hexdigest().encode(), i) for i in range(4))
    targets = {
        "tcg-event-log": (t_tcg, [tcg_log(0, rng), tcg_log(1, rng), tcg_log(5, rng)]),
        "quote": (t_quote, [q]),
        "quote-signature": (t_sig, [len(q).to_bytes(2, "big") + q + signature(q)]),
        "tpm2b-public": (t_public, [tpm2b_public_ecc(AK), tpm2b_public_rsa(rng)]),
        "nv-certify": (t_nv, [nv_certify_msg(rng)]),
        "event-log-file": (t_load, [tcg_log(3, rng), json_log]),
    }
    allowed = (ValueError, InvalidSignature)   # includes UnicodeDecodeError, JSONDecodeError
    for name, (fn, seeds) in targets.items():
        for s in seeds:                          # every seed itself must parse
            fn(s)
        rejected = 0
        for i in range(iters):
            data = mutate(rng.choice(seeds), rng, seeds) if i % 20 else rng.randbytes(rng.randrange(200))
            try:
                fn(data)
            except allowed:
                rejected += 1
            except Exception:                    # anything else is a parser bug
                crash = OUT / ("crash-%s-%d.bin" % (name, i))
                crash.write_bytes(data)
                print("FAIL  %s: unexpected exception on input %s" % (name, crash))
                traceback.print_exc()
                return 1
        print("PASS  %-16s %d inputs, %d rejected cleanly, 0 crashes" % (name, iters, rejected))
    return 0


if __name__ == "__main__":
    sys.exit(main())
