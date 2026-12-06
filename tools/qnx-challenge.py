#!/usr/bin/env python3
"""The verifier's half of credential activation, as a tiny TCP service.

Listens on 127.0.0.1:PORT (QEMU's user network shows the host to the guest as
10.0.2.2). When the QNX device connects, it reads the device's EK and AK public
areas from the console log, makes two challenges with tpm2_makecredential, and
sends them as hex lines:

    <challenge encrypted to the device's EK, bound to the AK's name>
    ANCHOR-CRED-NEXT
    <the same, encrypted to another TPM's EK; must not open>
    ANCHOR-RELKEY-NEXT
    <the release signing key's public key (PEM); the factory sealed the data key to it>
    ANCHOR-DKPOL-NEXT
    <this release's data-key policy: its predicted PCR values, release counter <= release>
    ANCHOR-DKSIG-NEXT
    <the release pipeline's signature over that policy>
    ANCHOR-NONCE-NEXT
    <a fresh nonce for the quote, made when the device connects>
    ANCHOR-CRED-END

The secrets go to OUT/secret.bin and OUT/secret-wrong.bin for the final check.

Usage: qnx-challenge.py OUT_DIR PORT   (serves one device, then exits)
"""
import os
import socket
import subprocess
import sys

OUT, PORT = sys.argv[1], int(sys.argv[2])
HERE = os.path.dirname(os.path.abspath(__file__))
CRED = [sys.executable, os.path.join(HERE, "..", "host", "anchor_credential.py")]
sys.path.insert(0, os.path.join(HERE, "..", "host"))
from anchor_artifacts import extract  # noqa: E402


def log(msg):
    with open(os.path.join(OUT, "challenge.log"), "a") as f:
        f.write(msg + "\n")


def artifacts():
    """Device evidence, only under fixed names, into OUT/device (see anchor_artifacts)."""
    extract(os.path.join(OUT, "console.log"), os.path.join(OUT, "device"))


def make(ek, secret, name, out):
    with open(secret, "wb") as f:
        f.write(os.urandom(16))
    r = subprocess.run(["tpm2_makecredential", "-T", "none", "-u", ek, "-s", secret,
                        "-n", name, "-o", out], capture_output=True, text=True)
    log("makecredential %s: rc %d %s" % (os.path.basename(ek), r.returncode, r.stderr.strip()))
    return open(out, "rb").read() if r.returncode == 0 and os.path.exists(out) else b""


def hexlines(data):
    return "".join(data[i:i + 16].hex() + "\n" for i in range(0, len(data), 16))


def challenge():
    artifacts()
    p = lambda n: os.path.join(OUT, n)
    d = lambda n: os.path.join(OUT, "device", n)
    name = subprocess.run(CRED + ["name", d("ak.pub")], capture_output=True, text=True).stdout.strip()
    subprocess.run(CRED + ["wrongek", d("ek.pub"), p("wrong-ek.pub")], capture_output=True)
    log("AK name %s" % name)
    # A fresh nonce, made now: the device cannot have known it before it booted.
    nonce = os.urandom(16).hex()
    open(p("nonce.hex"), "w").write(nonce)
    good = make(d("ek.pub"), p("secret.bin"), name, p("cred.bin"))
    wrong = make(p("wrong-ek.pub"), p("secret-wrong.bin"), name, p("cred-wrong.bin"))
    def blob(n):
        return open(p(n), "rb").read() if os.path.exists(p(n)) else b""
    return (hexlines(good) + "ANCHOR-CRED-NEXT\n" + hexlines(wrong)
            + "ANCHOR-RELKEY-NEXT\n" + hexlines(blob("release-signing-key.pub.pem"))
            + "ANCHOR-DKPOL-NEXT\n" + hexlines(blob("dk-policy.bin"))
            + "ANCHOR-DKSIG-NEXT\n" + hexlines(blob("dk-policy.sig"))
            + "ANCHOR-NONCE-NEXT\n" + nonce + "\n" + "ANCHOR-CRED-END\n")


srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", PORT))
srv.listen(1)
log("listening on 127.0.0.1:%d" % PORT)
conn, peer = srv.accept()
log("device connected from %s" % (peer,))
try:
    conn.sendall(challenge().encode())
except Exception as e:  # report, and still close so the device does not hang
    log("error: %r" % e)
conn.close()
srv.close()
