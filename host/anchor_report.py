#!/usr/bin/env python3
"""anchor-report: one self-contained HTML page with the verifier's decision.

Shows the verdict, every link of the chain of trust (EK certificate, AK,
credential activation, quote, nonce, event log, allowlist), the boot-bound
data key, and every file the device measured at boot with its status, changed
and unknown files first. No scripts, no external resources: it opens anywhere.

Usage:
  anchor_report.py --verify verify.json --log events.bin --allow allow.json \
                   [--summary summary.txt] [--title TEXT] --out report.html

verify.json is `anchor_verify.py --json` output. summary.txt is the run summary
of tools/qnx-e2e.sh; its HOST lines become the chain-of-trust rows.
SPDX-License-Identifier: Apache-2.0
"""
import argparse
import html
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from anchor_verify import load_events  # noqa: E402

CSS = """
:root { --bg:#f7f7f5; --fg:#1d1d1b; --muted:#6b6b66; --card:#fff; --line:#e4e4df;
        --ok:#1f7a3f; --ok-bg:#e6f4ea; --bad:#b3261e; --bad-bg:#fbe9e7; --warn:#8a5a00; --warn-bg:#fff4dc; }
@media (prefers-color-scheme: dark) {
  :root { --bg:#141413; --fg:#ececea; --muted:#9a9a94; --card:#1e1e1c; --line:#2e2e2b;
          --ok:#6fcf8f; --ok-bg:#16301f; --bad:#ff8a80; --bad-bg:#3a1714; --warn:#ffcc66; --warn-bg:#352a10; } }
* { box-sizing: border-box; }
body { margin:0; background:var(--bg); color:var(--fg);
       font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif; }
main { max-width:980px; margin:0 auto; padding:28px 16px 48px; }
h1 { font-size:22px; margin:0 0 4px; } h2 { font-size:16px; margin:28px 0 10px; }
.sub { color:var(--muted); margin:0 0 20px; }
.verdict { border-radius:10px; padding:18px 20px; font-size:26px; font-weight:700; letter-spacing:.5px; }
.verdict.ok { background:var(--ok-bg); color:var(--ok); } .verdict.bad { background:var(--bad-bg); color:var(--bad); }
.verdict small { display:block; font-size:14px; font-weight:500; letter-spacing:0; margin-top:4px; }
.card { background:var(--card); border:1px solid var(--line); border-radius:10px; overflow:hidden; }
.step { display:flex; gap:12px; padding:10px 14px; border-top:1px solid var(--line); align-items:baseline; }
.step:first-child { border-top:0; }
.tag { flex:0 0 auto; font-size:12px; font-weight:700; padding:2px 8px; border-radius:99px; }
.tag.ok { background:var(--ok-bg); color:var(--ok); } .tag.bad { background:var(--bad-bg); color:var(--bad); }
.tag.warn { background:var(--warn-bg); color:var(--warn); }
.detail { color:var(--muted); font-size:13px; }
table { width:100%; border-collapse:collapse; font-size:13px; }
th, td { text-align:left; padding:7px 12px; border-top:1px solid var(--line); vertical-align:top; }
th { color:var(--muted); font-weight:600; border-top:0; }
td.path { font-family:ui-monospace,SFMono-Regular,Consolas,monospace; word-break:break-all; }
td.hash { font-family:ui-monospace,SFMono-Regular,Consolas,monospace; color:var(--muted); white-space:nowrap; }
tr.changed td, tr.unknown td, tr.missing td { background:var(--bad-bg); }
.counts { color:var(--muted); font-size:13px; margin:6px 2px 0; }
@media (max-width:600px) { .hash { display:none; } .verdict { font-size:22px; } }
"""


def tag(ok, text=None):
    cls = "ok" if ok is True else "bad" if ok is False else "warn"
    return '<span class="tag %s">%s</span>' % (cls, text or ("PASS" if ok else "FAIL"))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--verify", required=True)
    ap.add_argument("--log", required=True)
    ap.add_argument("--allow", required=True)
    ap.add_argument("--summary")
    ap.add_argument("--pcr", type=int, default=9)
    ap.add_argument("--title", default="QNX OS 8.0 device")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    rep = json.load(open(a.verify, encoding="utf-8"))
    events, fmt = load_events(a.log)
    allow = json.load(open(a.allow, encoding="utf-8"))
    changed = {c["path"] for c in rep.get("changed", [])}
    unknown = {u["path"] for u in rep.get("unknown", [])}
    missing = list(rep.get("missing", []))

    host = []
    if a.summary:
        for line in open(a.summary, encoding="utf-8", errors="replace"):
            if line.startswith("HOST PASS ") or line.startswith("HOST FAIL "):
                host.append((line.startswith("HOST PASS"), line[10:].strip()))
    # The device is trusted only if the verifier trusts the quote AND every
    # link of the chain of trust (EK certificate, AK, credential activation) held.
    chain_failed = [t for ok, t in host if not ok and "verifier" not in t.lower()]
    trusted = bool(rep.get("trusted")) and not chain_failed

    rows = []
    for e in events:
        if e.get("pcr") != a.pcr:
            continue
        p = e["path"]
        status = "changed" if p in changed else "unknown" if p in unknown else "ok"
        rows.append((0 if status != "ok" else 1, p, e["digest"], allow.get(p), status))
    for p in missing:
        rows.append((0, p, "", allow.get(p, ""), "missing"))
    rows.sort(key=lambda r: (r[0], r[1]))

    fw = [c for c in rep["checks"] if "(PCR 4)" in c["check"]]
    pcrs = "PCR 4 and PCR %d" % a.pcr if fw else "PCR %d" % a.pcr
    out = ['<!doctype html><html lang="en"><head><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width,initial-scale=1">',
           '<title>Anchor attestation</title><style>%s</style></head><body><main>' % CSS,
           '<h1>Anchor attestation report</h1>',
           '<p class="sub">%s &middot; evidence: TPM 2.0 quote over %s, %s event log</p>'
           % (html.escape(a.title), pcrs, "TCG binary" if fmt == "tcg" else "JSON")]
    why = ""
    if not trusted:
        parts = ["firmware PCR 4 is not the release image's"] if fw and not fw[0]["ok"] else []
        for n, what in ((len(unknown), "unknown file"), (len(changed), "changed file"),
                        (len(missing), "missing file")):
            if n:
                parts.append("%d %s%s" % (n, what, "" if n == 1 else "s"))
        failed = [c["detail"] if c.get("detail", "").startswith("ROLLBACK") else c["check"]
                  for c in rep["checks"] if not c["ok"]]
        parts += [f for f in failed if f.startswith("ROLLBACK")]
        why = ", ".join(parts) or (chain_failed[0] if chain_failed else failed[0] if failed else "")
    out.append('<div class="verdict %s">%s<small>%s</small></div>'
               % ("ok" if trusted else "bad", "TRUSTED" if trusted else "NOT TRUSTED",
                  html.escape("the device runs exactly the release boot image" if trusted else why)))

    out.append('<h2>Chain of trust</h2><div class="card">')
    for ok, text in host:
        if "verifier" in text.lower():
            continue
        out.append('<div class="step">%s<div>%s</div></div>' % (tag(ok), html.escape(text)))
    for c in rep["checks"]:
        out.append('<div class="step">%s<div>%s<div class="detail">%s</div></div></div>'
                   % (tag(c["ok"]), html.escape(c["check"]), html.escape(c.get("detail", ""))))
    out.append("</div>")

    out.append('<h2>Boot image, file by file</h2><div class="card"><table>'
               '<tr><th>Status</th><th>File</th><th class="hash">Measured SHA-256</th></tr>')
    labels = {"ok": tag(True, "OK"), "changed": tag(False, "CHANGED"),
              "unknown": tag(False, "UNKNOWN"), "missing": tag(False, "MISSING")}
    for _, p, d, want, status in rows:
        extra = ""
        if status in ("changed", "missing") and want:
            extra = '<div class="detail">release: %s&hellip;</div>' % html.escape(want[:16])
        shown = html.escape(d[:16]) + "&hellip;" if d else "not measured"
        out.append('<tr class="%s"><td>%s</td><td class="path">%s%s</td><td class="hash">%s</td></tr>'
                   % (status, labels[status], html.escape(p), extra, shown))
    out.append("</table></div>")
    out.append('<p class="counts">%d files measured &middot; %d changed &middot; %d unknown &middot; %d missing</p>'
               % (len(rows) - len(missing), len(changed), len(unknown), len(missing)))
    out.append("</main></body></html>\n")
    pathlib.Path(a.out).write_text("\n".join(out), encoding="utf-8")
    print("report: %s (%s)" % (a.out, "TRUSTED" if trusted else "NOT TRUSTED"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
