#!/usr/bin/env python3
"""Tests for anchor_fsimage.py: writes small QNX6 file systems (the layout the
Linux kernel's qnx6 driver reads) into an MBR disk and checks that the reader
finds every file with its owner, mode and contents: short and long names,
files that need one and two levels of block pointers, symbolic links, hidden
files, and a second superblock with a newer serial.
Run: python3 host/test_fsimage.py
SPDX-License-Identifier: Apache-2.0
"""
import io
import os
import struct
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import anchor_fsimage as fsi  # noqa: E402

FAILS = []


def check(name, ok):
    print("%s  %s" % ("PASS" if ok else "FAIL", name))
    if not ok:
        FAILS.append(name)


class Writer:
    """Minimal QNX6 writer. tree: {name: bytes | ("link", target) | dict}, with
    (mode, uid, gid) per path in `meta` (default 0644/0755, root)."""

    def __init__(self, bs, tree, meta, serial2=None):
        self.bs, self.ptrs = bs, bs // 4
        self.blocks = []
        self.inodes = []          # 128-byte records, inode 1 first
        self.longnames = []
        self.meta = meta
        root = self._add(tree, "/", is_root=True)
        assert root == 1
        itab = b"".join(self.inodes)
        iptr, ilev = self._store(itab)
        lf = b"".join(struct.pack("<H", len(n)) + n + bytes(self.bs - 2 - len(n)) for n in self.longnames)
        lptr, llev = self._store(lf) if lf else ([0xFFFFFFFF] * 16, 0)
        nblk = len(self.blocks)

        def sb(serial):
            s = bytearray(512)
            struct.pack_into("<IIQ", s, 0, fsi.QNX6_MAGIC, 0, serial)
            struct.pack_into("<IIIIII", s, 48, bs, len(self.inodes), 0, nblk, 0, 0)
            struct.pack_into("<Q16IB", s, 72, len(itab), *iptr, ilev)
            struct.pack_into("<Q16IB", s, 232, len(lf), *lptr, llev)
            return bytes(s)
        img = bytearray(fsi.BOOTBLOCK)
        img += sb(1) + bytes(fsi.SB_AREA - 512)
        for b in self.blocks:
            img += b
        img += sb(serial2 if serial2 is not None else 0) + bytes(bs - 512 if bs > 512 else 0)
        self.image = bytes(img)

    def _alloc(self, data):
        self.blocks.append(data + bytes(self.bs - len(data)))
        return len(self.blocks) - 1

    def _store(self, data):
        """Stores data, returns (16 pointers, levels)."""
        n = max(1, -(-len(data) // self.bs))
        blks = [self._alloc(data[i * self.bs:(i + 1) * self.bs]) for i in range(n)]
        levels = 0
        while len(blks) > 16:
            grouped = [blks[i:i + self.ptrs] for i in range(0, len(blks), self.ptrs)]
            blks = [self._alloc(struct.pack("<%dI" % len(g), *g)) for g in grouped]
            levels += 1
        return blks + [0xFFFFFFFF] * (16 - len(blks)), levels

    def _add(self, node, path, is_root=False):
        num = len(self.inodes) + 1
        self.inodes.append(None)
        if isinstance(node, dict):
            kids = [(name, self._add(child, path.rstrip("/") + "/" + name)) for name, child in node.items()]
            ents = [(".", num), ("..", num)] + kids
            raw = b""
            for name, ino in ents:
                nb = name.encode()
                if len(nb) <= 27:
                    raw += struct.pack("<IB27s", ino, len(nb), nb)
                else:
                    self.longnames.append(nb)
                    raw += struct.pack("<IB3xII16x", ino, 0xFF, len(self.longnames) - 1, 0)
            mode, data = 0o040755, raw
        elif isinstance(node, tuple):
            mode, data = 0o120777, node[1].encode()
        else:
            mode, data = 0o100644, node
        m = self.meta.get(path, ())
        if m:
            mode = (mode & fsi.S_IFMT) | m[0]
        uid, gid = (m[1], m[2]) if m else (0, 0)
        ptr, lev = self._store(data)
        rec = struct.pack("<QIIIIIIHH16IBB2x24x", len(data), uid, gid, 0, 0, 0, 0, mode, 0, *ptr, lev, 3)
        assert len(rec) == 128
        self.inodes[num - 1] = rec
        return num


def disk(parts):
    """MBR disk with the given [(type, image)] partitions, 1 MB aligned."""
    mbr = bytearray(512)
    body = bytearray()
    lba = 2048
    for i, (ptype, img) in enumerate(parts):
        sectors = -(-len(img) // 512)
        struct.pack_into("<BBBBBBBBII", mbr, 446 + 16 * i, 0, 0, 0, 0, ptype, 0, 0, 0, lba, sectors)
        body += bytes(lba * 512 - 512 - len(body)) + img + bytes(sectors * 512 - len(img))
        lba += sectors + 2048
    mbr[510:512] = b"\x55\xaa"
    return bytes(mbr) + bytes(body)


def main():
    big = os.urandom(300 * 1024)               # 600 blocks of 512: two levels of pointers
    mid = os.urandom(20 * 1024)                # 40 blocks: one level
    long_name = "a-configuration-file-with-a-long-name.conf"
    system = {
        "bin": {"sh": b"#!shell\n", "su": b"setuid helper"},
        "lib": {"libbig.so": big, "libmid.so": mid},
        "etc": {"startup": {"post_startup.sh": b"echo up\n"}, long_name: b"x=1\n",
                "profile": ("link", "/system/etc/profile.d/default")},
        "empty": {},
    }
    data = {
        "var": {"etc": {"passwd": b"root:x:0:0::/data/home/root:/bin/sh\n",
                        "shadow": b"root:*:0::::::\n",
                        "resolv.conf": ("link", "/data/var/dhcpcd/resolv.conf")},
                "ssh": {"ssh_host_key": b"not measured"}},
        "home": {"root": {".ssh": {"environment": b"TERM=qansi\n"}, ".sh_history": b"not measured"}},
    }
    meta = {"/bin/su": (0o4755, 0, 0), "/var/etc/shadow": (0o600, 0, 0),
            "/home/root/.ssh/environment": (0o600, 0, 0), "/bin/sh": (0o555, 0, 3)}
    sys_meta = {k: v for k, v in meta.items() if k.startswith(("/bin", "/lib", "/etc"))}
    data_meta = {k: v for k, v in meta.items() if k.startswith(("/var", "/home"))}

    sysfs = Writer(512, system, sys_meta).image
    datafs = Writer(1024, data, data_meta, serial2=7).image
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "disk.raw")
        open(path, "wb").write(disk([(fsi.TYPE_SYSTEM, sysfs), (fsi.TYPE_DATA, datafs)]))
        got = fsi.measure(path)

        want = {
            "/system/bin/sh": fsi.fs_digest("file", b"#!shell\n", 0o555, 0, 3),
            "/system/bin/su": fsi.fs_digest("file", b"setuid helper", 0o4755),
            "/system/lib/libbig.so": fsi.fs_digest("file", big, 0o644),
            "/system/lib/libmid.so": fsi.fs_digest("file", mid, 0o644),
            "/system/etc/startup/post_startup.sh": fsi.fs_digest("file", b"echo up\n", 0o644),
            "/system/etc/" + long_name: fsi.fs_digest("file", b"x=1\n", 0o644),
            "/system/etc/profile": fsi.fs_digest("link", b"/system/etc/profile.d/default"),
            "/data/var/etc/passwd": fsi.fs_digest("file", data["var"]["etc"]["passwd"], 0o644),
            "/data/var/etc/shadow": fsi.fs_digest("file", b"root:*:0::::::\n", 0o600),
            "/data/var/etc/resolv.conf": fsi.fs_digest("link", b"/data/var/dhcpcd/resolv.conf"),
            "/data/home/root/.ssh/environment": fsi.fs_digest("file", b"TERM=qansi\n", 0o600),
        }
        check("every measured file found with its owner, mode and contents", got == want)
        for k in sorted(set(want) ^ set(got)):
            print("   differs: %s" % k)
        check("files two pointer levels deep read back whole",
              got.get("/system/lib/libbig.so") == want["/system/lib/libbig.so"])
        check("long file names (over 27 bytes) are read", "/system/etc/" + long_name in got)
        check("the setuid bit is part of the digest",
              got["/system/bin/su"] != fsi.fs_digest("file", b"setuid helper", 0o755))
        check("not measured: data outside /data/var/etc and root's .ssh",
              not any("ssh_host_key" in k or "sh_history" in k for k in got))
        with open(path, "rb") as f:
            parts = fsi.partitions(f)
            check("MBR partitions: system (178) and data (179)", set(parts) == {"system", "data"})
            fs = fsi.Qnx6(f, parts["data"])
            check("newer second superblock is used", fs.bs == 1024)
        order = list(fsi.predict_pcr.__globals__["walk_order"](got))
        check("PCR 8 walk order: /data/home, /data/var, then /system",
              order[0].startswith("/data/home/") and order[-1].startswith("/system/")
              and order.index("/data/var/etc/passwd") < order.index("/system/bin/sh"))
        # A single partition image is read as the system partition.
        single = os.path.join(tmp, "system.qnx6")
        open(single, "wb").write(sysfs)
        with open(single, "rb") as f:
            check("a bare QNX6 image is the system partition", fsi.partitions(f) == {"system": 0})
        # Not a QNX disk at all.
        try:
            fsi.partitions(io.BytesIO(bytes(16384)))
            check("an empty disk is refused", False)
        except ValueError:
            check("an empty disk is refused", True)
    print("\n%d failed" % len(FAILS))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
