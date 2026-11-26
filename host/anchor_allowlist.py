#!/usr/bin/env python3
"""anchor-allowlist: build the expected measurements for a QNX boot image.

Input: a directory with the files extracted from the IFS (`dumpifs -x`).
Output: JSON {"/proc/boot/<path>": "<sha256 hex>"} for anchor_verify.py (dumpifs
extracts each file under its path in the image, e.g. proc/boot/ksh).

Paths keep their place in the image: a file in a sub-directory of the IFS
stays in that sub-directory, so the device must measure it there (anchor-boot
measures /proc/boot recursively, hidden files included). Nothing is flattened
or dropped: a file the device does not measure makes the device not trusted.

The kernel (procnto*) uses the same ELF read-only rule as `anchor-measure -k`:
SHA-256 over a version tag, the ELF header, every program header, and each
non-writable PT_LOAD segment framed by its offset and size. Every other file
is hashed whole.

Usage: anchor_allowlist.py <extracted-ifs-dir> <out.json>
       anchor_allowlist.py --predict-pcr <allow.json> <out.bin>

--predict-pcr computes the PCR 9 value the release image will produce, before
any device boots it: the same files in the order `anchor-measure -r` walks
them (names in byte order at each level). A key sealed to this value opens
only on a device that booted exactly the release image.
SPDX-License-Identifier: Apache-2.0
"""
import hashlib
import json
import pathlib
import struct
import sys

PT_LOAD, PF_W = 1, 2
ELF_TAG = b"ANCHOR-ELF-RO-1\0"


def elf_ro_digest(data: bytes) -> str:
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError("not a 64-bit little-endian ELF")
    phoff, = struct.unpack_from("<Q", data, 32)
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    if phentsize != 56 or not 0 < phnum <= 128 or phoff + phnum * 56 > len(data):
        raise ValueError("unexpected ELF program header table")
    h = hashlib.sha256(ELF_TAG + data[:64])
    phdrs = [data[phoff + i * 56:phoff + (i + 1) * 56] for i in range(phnum)]
    for ph in phdrs:
        h.update(ph)
    segs = 0
    for ph in phdrs:
        p_type, p_flags, p_offset = struct.unpack_from("<IIQ", ph, 0)
        p_filesz, = struct.unpack_from("<Q", ph, 32)
        if p_type != PT_LOAD or p_flags & PF_W:
            continue
        if p_offset + p_filesz > len(data):
            raise ValueError("truncated segment")
        h.update(struct.pack("<QQ", p_offset, p_filesz))
        h.update(data[p_offset:p_offset + p_filesz])
        segs += 1
    if not segs:
        raise ValueError("no read-only loadable segment")
    return h.hexdigest()


def walk_order(paths) -> list:
    """The order `anchor-measure -r` measures in: byte order of the names at
    each directory level, which is ordering by the tuple of path components."""
    return sorted(paths, key=lambda p: tuple(c.encode() for c in p.split("/")))


def predict_pcr(allow: dict) -> bytes:
    """PCR value after anchor-boot.sh measures the image described by `allow`."""
    pcr = bytes(32)
    for n in walk_order(allow):
        pcr = hashlib.sha256(pcr + bytes.fromhex(allow[n])).digest()
    return pcr


def main() -> int:
    if len(sys.argv) == 4 and sys.argv[1] == "--predict-pcr":
        pcr = predict_pcr(json.load(open(sys.argv[2])))
        open(sys.argv[3], "wb").write(pcr)
        print("predicted PCR 9 of the release image: %s" % pcr.hex())
        return 0
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    root, out = pathlib.Path(sys.argv[1]), sys.argv[2]
    allow, kernels = {}, 0
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        data = p.read_bytes()
        if p.name.startswith("procnto"):
            allow["/" + rel] = elf_ro_digest(data)
            kernels += 1
        else:
            allow["/" + rel] = hashlib.sha256(data).hexdigest()
    json.dump(allow, open(out, "w"), indent=1, sort_keys=True)
    print("allowlist: %d files (%d kernel in ELF read-only mode)" % (len(allow), kernels))
    return 0


if __name__ == "__main__":
    sys.exit(main())
