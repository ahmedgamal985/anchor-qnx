#!/usr/bin/env python3
"""anchor-firmware: predict PCR 4 for a QNX image booted by UEFI firmware.

When UEFI firmware (EDK2/OVMF with a TPM) boots an EFI application, it extends
PCR 4 before the application runs:

  1. EV_EFI_ACTION "Calling EFI Application from Boot Option"   (at ReadyToBoot)
  2. EV_SEPARATOR 0x00000000                                    (end of pre-OS)
  3. EV_EFI_BOOT_SERVICES_APPLICATION: the image's Authenticode (PE/COFF) hash

The QNX boot image built with `mkqnximage --boot-mode=uefi` is that EFI
application, so PCR 4 covers every byte of the IFS, including the start-up
script and Anchor's own measuring code, before any of it runs. A rebuilt image
cannot hide behind its own measurements: its PCR 4 differs.

Usage: anchor_firmware.py EFI_IMAGE OUT.bin     writes the predicted PCR 4
       anchor_firmware.py --hash EFI_IMAGE      prints the Authenticode hash
SPDX-License-Identifier: Apache-2.0
"""
import hashlib
import struct
import sys

CALLING_EFI_APP = b"Calling EFI Application from Boot Option"
SECURITY_DIR = 4


def authenticode_sha256(data: bytes) -> bytes:
    """PE/COFF image hash as EDK2's DxeTpm2MeasureBootLib computes it."""
    if data[:2] != b"MZ" or len(data) < 0x40:
        raise ValueError("not a PE/COFF image (no MZ header)")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("not a PE/COFF image (no PE signature)")
    coff = pe + 4
    nsections, = struct.unpack_from("<H", data, coff + 2)
    opt_size, = struct.unpack_from("<H", data, coff + 16)
    opt = coff + 20
    magic, = struct.unpack_from("<H", data, opt)
    if magic == 0x20B:                     # PE32+
        checksum_off, ndirs_off, dirs_off = opt + 64, opt + 108, opt + 112
    elif magic == 0x10B:                   # PE32
        checksum_off, ndirs_off, dirs_off = opt + 64, opt + 92, opt + 96
    else:
        raise ValueError("unknown optional header magic %#x" % magic)
    size_of_headers, = struct.unpack_from("<I", data, opt + 60)
    ndirs, = struct.unpack_from("<I", data, ndirs_off)
    cert_entry = dirs_off + 8 * SECURITY_DIR
    cert_size = struct.unpack_from("<I", data, cert_entry + 4)[0] if ndirs > SECURITY_DIR else 0

    h = hashlib.sha256()
    if ndirs > SECURITY_DIR:
        h.update(data[:checksum_off])                      # up to the checksum
        h.update(data[checksum_off + 4:cert_entry])        # skip it, up to the cert entry
        h.update(data[cert_entry + 8:size_of_headers])     # skip that, rest of headers
    else:
        h.update(data[:checksum_off])
        h.update(data[checksum_off + 4:size_of_headers])
    hashed = size_of_headers
    sections = []
    for i in range(nsections):
        s = opt + opt_size + 40 * i
        raw_size, raw_ptr = struct.unpack_from("<II", data, s + 16)
        if raw_size:
            sections.append((raw_ptr, raw_size))
    for ptr, size in sorted(sections):
        h.update(data[ptr:ptr + size])
        hashed += size
    if len(data) > hashed + cert_size:                    # trailing data, not the signature
        h.update(data[hashed:len(data) - cert_size])
    return h.digest()


def predict_pcr4(efi: bytes) -> bytes:
    pcr = bytes(32)
    for digest in (hashlib.sha256(CALLING_EFI_APP).digest(),
                   hashlib.sha256(bytes(4)).digest(),
                   authenticode_sha256(efi)):
        pcr = hashlib.sha256(pcr + digest).digest()
    return pcr


def main() -> int:
    if len(sys.argv) == 3 and sys.argv[1] == "--hash":
        print(authenticode_sha256(open(sys.argv[2], "rb").read()).hex())
        return 0
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    pcr = predict_pcr4(open(sys.argv[1], "rb").read())
    open(sys.argv[2], "wb").write(pcr)
    print("predicted PCR 4 of the release image: %s" % pcr.hex())
    return 0


if __name__ == "__main__":
    sys.exit(main())
