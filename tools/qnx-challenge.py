#!/usr/bin/env python3
"""The verifier's half of credential activation, as a tiny TCP service.

Listens on 127.0.0.1:PORT (QEMU's user network shows the host to the guest as
10.0.2.2). When the QNX device connects, it reads the device's EK and AK public
areas from the console log, makes two challenges with tpm2_makecredential, and
sends them as hex lines:

    <challenge encrypted to the device's EK, bound to the AK's name>
    ANCHOR-CRED-NEXT
    <the same, encrypted to another TPM's EK; must not open>
    ANCHOR-CRED-END

The secrets go to OUT/secret.bin and OUT/secret-wrong.bin for the final check.

Usage: qnx-challenge.py OUT_DIR PORT   (serves one device, then exits)
"""
import os
import re
import socket
import subprocess
import sys

OUT, PORT = sys.argv[1], int(sys.argv[2])
HERE = os.path.dirname(os.path.abspath(__file__))
CRED = [sys.executable, os.path.join(HERE, "..", "host", "anchor_credential.py")]


def log(msg):
    with open(os.path.join(OUT, "challenge.log"), "a") as f:
        f.write(msg + "\n")


def artifacts():
    text = open(os.path.join(OUT, "console.log"), errors="replace").read().replace("\r", "")
    for name, body in re.findall(r"ANCHOR-FILE (\S+)\n(.*?)ANCHOR-END \1", text, re.S):
        data = bytes(int(h, 16) for h in re.findall(r"\b[0-9a-f]{2}\b", body))
        open(os.path.join(OUT, name), "wb").write(data)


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
    name = subprocess.run(CRED + ["name", p("ak.pub")], capture_output=True, text=True).stdout.strip()
    subprocess.run(CRED + ["wrongek", p("ek.pub"), p("wrong-ek.pub")], capture_output=True)
    log("AK name %s" % name)
    good = make(p("ek.pub"), p("secret.bin"), name, p("cred.bin"))
    wrong = make(p("wrong-ek.pub"), p("secret-wrong.bin"), name, p("cred-wrong.bin"))
    return hexlines(good) + "ANCHOR-CRED-NEXT\n" + hexlines(wrong) + "ANCHOR-CRED-END\n"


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
