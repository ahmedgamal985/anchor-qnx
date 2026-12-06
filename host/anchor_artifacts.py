#!/usr/bin/env python3
"""anchor-artifacts: take the evidence a device printed on its console.

The device prints each artifact as hex between "ANCHOR-FILE <name>" and
"ANCHOR-END <name>". The device is not trusted, so only a fixed set of names
is accepted, they are written into a directory that holds nothing else, and a
name that is not on the list (or that tries to leave the directory) is
reported and ignored. Host-made files (allowlist, secrets, keys derived on the
host) never live in that directory, so the device cannot replace them.

Usage: anchor_artifacts.py CONSOLE_LOG DEVICE_DIR
SPDX-License-Identifier: Apache-2.0
"""
import pathlib
import re
import sys

ALLOWED = {
    "ek.pub", "ak.pub", "ekcert.der", "answer.bin", "quote.msg", "quote.sig",
    "events.jsonl", "events.bin", "pcr4.bin", "nv.msg", "nv.sig", "secpol-policy.txt", "secpol-errors.txt",
    "mquote.msg", "mquote.sig", "mquote.jsonl", "mquote-swap.msg", "mquote-swap.sig", "mquote-swap.jsonl",
}
MAX_SIZE = 4 << 20


def extract(console: str, outdir: str) -> list:
    text = open(console, errors="replace").read().replace("\r", "")
    out = pathlib.Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    taken = []
    for name, body in re.findall(r"ANCHOR-FILE (\S+)\n(.*?)ANCHOR-END \1", text, re.S):
        if name not in ALLOWED:
            print("artifact %r refused: not an expected evidence file" % name, file=sys.stderr)
            continue
        data = bytes(int(h, 16) for h in re.findall(r"\b[0-9a-f]{2}\b", body))
        if len(data) > MAX_SIZE:
            print("artifact %s refused: too large" % name, file=sys.stderr)
            continue
        (out / name).write_bytes(data)
        taken.append((name, len(data)))
    return taken


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(__doc__)
        sys.exit(2)
    for n, size in extract(sys.argv[1], sys.argv[2]):
        print("artifact %s: %d bytes" % (n, size))
