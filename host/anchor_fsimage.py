#!/usr/bin/env python3
"""anchor-fsimage: expected PCR 8 measurements of a QNX disk image's file systems.

At boot, right after QNX mounts its partitions and before any program on them
runs, Anchor measures the system partition and the configuration on the data
partition into PCR 8 (`anchor-measure -S -r`). This tool computes the same
measurements on the build host from the disk image itself, before any device
boots it: it reads the QNX6 file systems directly (no QNX, no mounting) and
writes an allowlist {"/system/...": "<sha256 hex>"} for anchor_verify.py
(--fs-allow), and the PCR 8 value the release must produce.

Measured, as the device measures them (anchor-measure -S):
  /system                 the whole system partition (programs, libraries, /system/etc)
  /data/var/etc           passwd, shadow, group, ... (the device's /etc)
  /data/home/root/.ssh    root's SSH settings (an added authorized_keys shows)

The digest of each entry (the same rule as anchor-measure -S):
  SHA-256("ANCHOR-FS-1\\0" | kind | mode & 07777 | uid | gid | SHA-256(data))
  kind 1 = regular file (its contents), kind 2 = symbolic link (its target;
  mode, uid and gid 0). 32-bit little-endian integers. Directories are walked
  (names in byte order, hidden files included); devices and pipes are skipped.

Usage:
  anchor_fsimage.py <disk.raw> <allow-fs.json> [--pcr-out release-pcr8.bin]
  anchor_fsimage.py <disk.raw> --list           (every file, for inspection)
  anchor_fsimage.py --dir <path>... <allow.json>  (live directories, same rule)

The disk is the raw image (qemu-img convert -O raw disk-qemu.vmdk disk.raw):
partitions come from its MBR (QNX type 178 = system, 179 = data) or GPT (the
first QNX6 file system = system, the second = data). A single partition
image (a QNX6 file system at offset 0) is read as the system partition.

QNX6 layout as documented by the Linux kernel's read-only driver (fs/qnx6):
boot block 8 KB, superblock (two copies; the one with the higher serial is
current), inodes and long names kept as files, block trees of up to five
levels.
SPDX-License-Identifier: Apache-2.0
"""
import hashlib
import json
import os
import stat
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from anchor_allowlist import predict_pcr  # noqa: E402  (same walk order as PCR 9)

QNX6_MAGIC = 0x68191122
BOOTBLOCK = 0x2000
SB_AREA = 0x1000
S_IFMT, S_IFDIR, S_IFREG, S_IFLNK = 0o170000, 0o040000, 0o100000, 0o120000
FS_TAG = b"ANCHOR-FS-1\0"
TYPE_SYSTEM, TYPE_DATA = 178, 179
MEASURED = (("data", "/data", "/home/root/.ssh"),
            ("data", "/data", "/var/etc"),
            ("system", "/system", "/"))


def fs_digest(kind: str, data: bytes, mode: int = 0, uid: int = 0, gid: int = 0) -> str:
    """The digest anchor-measure -S records for a file ("file") or a link ("link")."""
    inner = hashlib.sha256(data).digest()
    if kind == "link":
        meta = struct.pack("<IIII", 2, 0, 0, 0)
    else:
        meta = struct.pack("<IIII", 1, mode & 0o7777, uid, gid)
    return hashlib.sha256(FS_TAG + meta + inner).hexdigest()


class Qnx6:
    """Read-only QNX6 file system reader over a file object at byte offset `base`."""

    def __init__(self, f, base: int):
        self.f, self.base = f, base
        sb = self._raw(BOOTBLOCK, 512)
        if struct.unpack_from("<I", sb, 0)[0] == QNX6_MAGIC:
            self.e = "<"
        elif struct.unpack_from(">I", sb, 0)[0] == QNX6_MAGIC:
            self.e = ">"
        else:
            raise ValueError("no QNX6 file system at offset %#x" % base)
        self.bs = self._u32(sb, 48)
        if self.bs not in (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536):
            raise ValueError("unexpected QNX6 block size %d" % self.bs)
        self.off = BOOTBLOCK + SB_AREA       # byte offset of block 0
        # The second superblock follows the last block; the higher serial is current.
        sb2 = self._raw(self.off + self._u32(sb, 60) * self.bs, 512)
        if self._u32(sb2, 0) == QNX6_MAGIC and self._u64(sb2, 8) > self._u64(sb, 8) \
                and self._u32(sb2, 48) == self.bs:
            sb = sb2
        self.inodes = self._root_node(sb, 72)
        self.longfile = self._root_node(sb, 232)
        self.ptrs = self.bs // 4

    # -- raw access
    def _raw(self, pos: int, n: int) -> bytes:
        self.f.seek(self.base + pos)
        return self.f.read(n)

    def _u16(self, b, o): return struct.unpack_from(self.e + "H", b, o)[0]
    def _u32(self, b, o): return struct.unpack_from(self.e + "I", b, o)[0]
    def _u64(self, b, o): return struct.unpack_from(self.e + "Q", b, o)[0]

    def _root_node(self, sb: bytes, o: int) -> tuple:
        size = self._u64(sb, o)
        ptr = struct.unpack_from(self.e + "16I", sb, o + 8)
        return size, ptr, sb[o + 72]

    def _block(self, n: int) -> bytes:
        if n == 0xFFFFFFFF:
            raise ValueError("QNX6: unallocated block in a file")
        return self._raw(self.off + n * self.bs, self.bs)

    def _map(self, ptr, levels: int, no: int) -> int:
        """Device block of block `no` of a file (Linux qnx6_block_map)."""
        bits = (self.ptrs - 1).bit_length()
        delta = bits * levels
        top = no >> delta
        if top > 15:
            raise ValueError("QNX6: block %d beyond the file's tree" % no)
        blk = ptr[top]
        for _ in range(levels):
            delta -= bits
            idx = (no >> delta) & (self.ptrs - 1)
            blk = self._u32(self._block(blk), idx * 4)
        return blk

    def _read(self, size: int, ptr, levels: int, start: int = 0, n: int = -1) -> bytes:
        if n < 0:
            n = size - start
        n = max(0, min(n, size - start))
        out = bytearray()
        pos = start
        while len(out) < n:
            b, o = divmod(pos, self.bs)
            chunk = self._block(self._map(ptr, levels, b))[o:o + n - len(out)]
            out += chunk
            pos += len(chunk)
        return bytes(out)

    # -- inodes and directories
    def inode(self, ino: int) -> dict:
        size, ptr, levels = self.inodes
        raw = self._read(size, ptr, levels, (ino - 1) * 128, 128)
        if len(raw) != 128:
            raise ValueError("QNX6: inode %d out of range" % ino)
        return {"size": self._u64(raw, 0), "uid": self._u32(raw, 8), "gid": self._u32(raw, 12),
                "mode": self._u16(raw, 32), "ptr": struct.unpack_from(self.e + "16I", raw, 36),
                "levels": raw[100], "status": raw[101]}

    def data(self, ino: dict) -> bytes:
        return self._read(ino["size"], ino["ptr"], ino["levels"])

    def _longname(self, idx: int) -> bytes:
        size, ptr, levels = self.longfile
        raw = self._read(size, ptr, levels, idx * self.bs, 512)
        n = self._u16(raw, 0)
        if n > 510:
            raise ValueError("QNX6: bad long file name")
        return raw[2:2 + n]

    def listdir(self, ino: dict) -> list:
        raw = self.data(ino)
        out = []
        for o in range(0, len(raw) - 31, 32):
            num, size = self._u32(raw, o), raw[o + 4]
            if not num or not size:
                continue
            if size > 27:                       # long name (de_size 0xff)
                name = self._longname(self._u32(raw, o + 8))
            else:
                name = raw[o + 5:o + 5 + size]
            if name in (b".", b".."):
                continue
            out.append((name.decode("utf-8", "surrogateescape"), num))
        return out

    def lookup(self, path: str) -> dict:
        ino = self.inode(1)
        for part in [p for p in path.split("/") if p]:
            if ino["mode"] & S_IFMT != S_IFDIR:
                raise ValueError("QNX6: %s: not a directory" % path)
            hit = [n for name, n in self.listdir(ino) if name == part]
            if not hit:
                raise ValueError("QNX6: %s: no such file" % path)
            ino = self.inode(hit[0])
        return ino

    def walk(self, path: str, prefix: str):
        """Yields (device path, kind, inode) as anchor-measure -S -r visits them."""
        ino = self.lookup(path)
        yield from self._walk(ino, prefix.rstrip("/") or "/")

    def _walk(self, ino: dict, where: str):
        t = ino["mode"] & S_IFMT
        if t == S_IFDIR:
            for name, num in sorted(self.listdir(ino), key=lambda e: e[0].encode("utf-8", "surrogateescape")):
                yield from self._walk(self.inode(num), where.rstrip("/") + "/" + name)
        elif t == S_IFREG:
            yield where, "file", ino
        elif t == S_IFLNK:
            yield where, "link", ino


def partitions(f) -> dict:
    """{"system": byte offset, "data": byte offset} from an MBR or GPT disk."""
    f.seek(0)
    mbr = f.read(512)
    if len(mbr) == 512 and mbr[510:512] == b"\x55\xaa":
        ents = [struct.unpack_from("<BBBBBBBBII", mbr, 446 + 16 * i) for i in range(4)]
        if any(e[4] == 0xEE for e in ents):
            return _gpt(f)
        found = {}
        for e in ents:
            if e[4] == TYPE_SYSTEM:
                found.setdefault("system", e[8] * 512)
            elif e[4] == TYPE_DATA:
                found.setdefault("data", e[8] * 512)
        if found:
            return found
    f.seek(BOOTBLOCK)
    if struct.unpack("<I", f.read(4))[0] == QNX6_MAGIC:
        return {"system": 0}
    raise ValueError("no QNX system partition (MBR type 178), GPT or QNX6 file system found")


def _gpt(f) -> dict:
    f.seek(512)
    hdr = f.read(92)
    if hdr[:8] != b"EFI PART":
        raise ValueError("protective MBR without a GPT header")
    lba, count, esize = struct.unpack_from("<QII", hdr, 72)
    qnx6 = []
    for i in range(count):
        f.seek(lba * 512 + i * esize)
        e = f.read(esize)
        first = struct.unpack_from("<Q", e, 32)[0]
        if e[:16] == bytes(16) or not first:
            continue
        f.seek(first * 512 + BOOTBLOCK)
        if struct.unpack("<I", f.read(4))[0] == QNX6_MAGIC:
            qnx6.append(first * 512)
    return dict(zip(("system", "data"), qnx6))


def measure(disk: str) -> dict:
    allow = {}
    with open(disk, "rb") as f:
        parts = partitions(f)
        fss = {k: Qnx6(f, v) for k, v in parts.items()}
        for part, mount, sub in MEASURED:
            if part not in fss:
                raise ValueError("the disk has no %s partition" % part)
            for path, kind, ino in fss[part].walk(sub, mount + ("" if sub == "/" else sub)):
                data = fss[part].data(ino)
                allow[path] = (fs_digest("link", data) if kind == "link" else
                               fs_digest("file", data, ino["mode"], ino["uid"], ino["gid"]))
    return allow


def measure_dirs(paths) -> dict:
    """The same measurements of live directories (a staging tree, or a test),
    keyed by the paths as given, as `anchor-measure -S -r <paths>` records them."""
    allow = {}

    def walk(p):
        st = os.lstat(p)
        if stat.S_ISLNK(st.st_mode):
            allow[p] = fs_digest("link", os.fsencode(os.readlink(p)))
        elif stat.S_ISDIR(st.st_mode):
            for name in sorted(os.listdir(p), key=os.fsencode):
                walk(p.rstrip("/") + "/" + name)
        elif stat.S_ISREG(st.st_mode):
            with open(p, "rb") as f:
                allow[p] = fs_digest("file", f.read(), st.st_mode, st.st_uid, st.st_gid)
    for p in paths:
        walk(p)
    return allow


def main() -> int:
    args = sys.argv[1:]
    if len(args) >= 3 and args[0] == "--dir":
        allow = measure_dirs(args[1:-1])
        json.dump(allow, open(args[-1], "w"), indent=1, sort_keys=True)
        print("file-system allowlist: %d entries" % len(allow))
        return 0
    if len(args) == 2 and args[1] == "--list":
        with open(args[0], "rb") as f:
            parts = partitions(f)
            for part, off in sorted(parts.items()):
                fs = Qnx6(f, off)
                print("# %s partition at %#x (block size %d)" % (part, off, fs.bs))
                for path, kind, ino in fs.walk("/", "/" + part):
                    print("%s %06o %d:%d %8d %s" % (kind, ino["mode"], ino["uid"], ino["gid"], ino["size"], path))
        return 0
    pcr_out = None
    if len(args) == 4 and args[2] == "--pcr-out":
        pcr_out = args[3]
        args = args[:2]
    if len(args) != 2:
        print(__doc__)
        return 2
    try:
        allow = measure(args[0])
    except (OSError, ValueError, struct.error) as e:
        print("anchor-fsimage: %s" % e, file=sys.stderr)
        return 1
    json.dump(allow, open(args[1], "w"), indent=1, sort_keys=True)
    print("file-system allowlist: %d entries (%d under /system, %d on /data)" % (
        len(allow), sum(p.startswith("/system/") for p in allow), sum(p.startswith("/data/") for p in allow)))
    if pcr_out:
        pcr = predict_pcr(allow)
        open(pcr_out, "wb").write(pcr)
        print("predicted PCR 8 of the release image: %s" % pcr.hex())
    return 0


if __name__ == "__main__":
    sys.exit(main())
