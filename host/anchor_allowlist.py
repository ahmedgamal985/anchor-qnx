#!/usr/bin/env python3
"""anchor-allowlist: build the expected measurements for a QNX boot image.

Input: a directory with the files extracted from the IFS (`dumpifs -x`).
Output: JSON {"/proc/boot/<name>": "<sha256 hex>"} for anchor_verify.py.

The kernel (procnto*) uses the same ELF read-only rule as `anchor-measure -e`:
SHA-256 over the non-writable PT_LOAD segments, in program-header order.
Every other file is hashed whole.

Usage: anchor_allowlist.py <extracted-ifs-dir> <out.json>
SPDX-License-Identifier: Apache-2.0
"""
import hashlib
import json
import pathlib
import struct
import sys

PT_LOAD, PF_W = 1, 2


def elf_ro_digest(data: bytes) -> str:
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError("not a 64-bit little-endian ELF")
    phoff, = struct.unpack_from("<Q", data, 32)
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    h, segs = hashlib.sha256(), 0
    for i in range(phnum):
        p_type, p_flags, p_offset = struct.unpack_from("<IIQ", data, phoff + i * phentsize)
        p_filesz, = struct.unpack_from("<Q", data, phoff + i * phentsize + 32)
        if p_type == PT_LOAD and not p_flags & PF_W:
            h.update(data[p_offset:p_offset + p_filesz])
            segs += 1
    if not segs:
        raise ValueError("no read-only loadable segment")
    return h.hexdigest()


def main() -> int:
    root, out = pathlib.Path(sys.argv[1]), sys.argv[2]
    allow, kernels = {}, 0
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        data = p.read_bytes()
        if p.name.startswith("procnto"):
            allow["/proc/boot/" + p.name] = elf_ro_digest(data)
            kernels += 1
        else:
            allow["/proc/boot/" + p.name] = hashlib.sha256(data).hexdigest()
    json.dump(allow, open(out, "w"), indent=1, sort_keys=True)
    print("allowlist: %d files (%d kernel in ELF read-only mode)" % (len(allow), kernels))
    return 0


if __name__ == "__main__":
    sys.exit(main())
