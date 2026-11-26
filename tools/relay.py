"""Tiny file relay between the Codespace (runs QEMU/KVM) and Cloud Shell (has QNX SDP).

QNX blocks its download hosts from GitHub Codespaces, so the SDP lives in Google
Cloud Shell; this relay moves sources one way and build outputs the other way.

Every path starts with a random token; anything else gets 404. Run it only while
you need it and stop it after (Ctrl-C).

  GET  /<token>/src.tar.gz         current working tree of this repo (git ls-files)
  PUT  /<token>/up/<name>          store a file in build/from-cloudshell/<name>
  GET  /<token>/get/<name>         fetch a file from build/to-cloudshell/<name>

Usage: python3 tools/relay.py [port]      (prints the token)
"""
import http.server
import io
import os
import pathlib
import re
import secrets
import subprocess
import sys
import tarfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
UP = ROOT / "build" / "from-cloudshell"
DOWN = ROOT / "build" / "to-cloudshell"
TOKEN = os.environ.get("RELAY_TOKEN") or secrets.token_urlsafe(24)
NAME_OK = re.compile(r"^[A-Za-z0-9._-]{1,120}$")
MAX_UPLOAD = 2 * 1024 * 1024 * 1024


def source_tarball() -> bytes:
    files = subprocess.run(["git", "ls-files", "-co", "--exclude-standard"], cwd=ROOT,
                           capture_output=True, text=True, check=True).stdout.split()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for f in files:
            p = ROOT / f
            if p.is_file():
                tar.add(p, arcname=f"anchor-qnx/{f}")
    return buf.getvalue()


class Handler(http.server.BaseHTTPRequestHandler):
    def _parts(self):
        parts = self.path.split("?")[0].strip("/").split("/")
        if not parts or not secrets.compare_digest(parts[0], TOKEN):
            return None
        return parts[1:]

    def _send(self, code, body=b"", ctype="text/plain"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self._parts()
        if p == ["src.tar.gz"]:
            return self._send(200, source_tarball(), "application/gzip")
        if p and len(p) == 2 and p[0] == "get" and NAME_OK.match(p[1]):
            f = DOWN / p[1]
            if f.is_file():
                return self._send(200, f.read_bytes(), "application/octet-stream")
        return self._send(404, b"not found\n")

    def do_PUT(self):
        p = self._parts()
        if not (p and len(p) == 2 and p[0] == "up" and NAME_OK.match(p[1])):
            return self._send(404, b"not found\n")
        n = int(self.headers.get("Content-Length", "0"))
        if n <= 0 or n > MAX_UPLOAD:
            return self._send(413, b"bad size\n")
        UP.mkdir(parents=True, exist_ok=True)
        dest = UP / p[1]
        with open(dest, "wb") as out:
            left = n
            while left:
                chunk = self.rfile.read(min(left, 1 << 20))
                if not chunk:
                    break
                out.write(chunk)
                left -= len(chunk)
        return self._send(201, f"stored {dest.name} {n} bytes\n".encode())

    def log_message(self, fmt, *args):
        sys.stderr.write("relay: " + fmt % args + "\n")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
    DOWN.mkdir(parents=True, exist_ok=True)
    print(f"RELAY_TOKEN={TOKEN} port={port}", flush=True)
    http.server.ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
