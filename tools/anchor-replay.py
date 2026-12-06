#!/usr/bin/env python3
"""anchor-replay: re-check real Anchor evidence from QNX OS 8.0 devices, without QNX.

docs/evidence/replay/<device>/ holds what QNX OS 8.0 devices (QEMU x86_64 and
64-bit Arm, each with a software TPM 2.0) sent the verifier in the recorded
runs, and what the release pipeline computed before they booted:

  ekcert.der, ek.pub, ca/   the TPM's EK certificate, its EK, the maker's CA
  ak.pub                    the attestation key (TPM2B_PUBLIC)
  quote.msg, quote.sig      the TPM's signed quote over the verifier's nonce
  nonce.hex                 that nonce
  events.bin                the device's TCG event log (PCR 8 and 9)
  nv.msg, nv.sig            the TPM's signed release counter (rollback check)
  pcr4.bin                  firmware PCR 4 (UEFI boots)
  allow.json, allow-fs.json, release-pcr4.bin   the release pipeline's values
  meta.json                 platform, scenario, capture time, the recorded
                            credential-activation result (needs the live TPM)

For every device it runs the verifier's whole chain again: EK certificate to
the maker's CA (validity checked at the capture time), AK attributes, quote
signature, nonce, event log against the quoted PCRs, boot image and file
systems file by file, firmware PCR 4, release counter. It prints each verdict
and writes a fleet status page with one attestation report per device.

Usage: python3 tools/anchor-replay.py [evidence-dir] [--out fleet.html]
Needs: python3 and the 'cryptography' package (pip install cryptography).
Exit code 0 when every device gets the verdict its scenario expects.
SPDX-License-Identifier: Apache-2.0
"""
import argparse
import contextlib
import datetime
import html
import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "host"))
import anchor_credential  # noqa: E402
import anchor_verify  # noqa: E402

CSS = """body{font:15px/1.5 system-ui,sans-serif;margin:0;background:#f6f7f9;color:#1d2330}
main{max-width:1000px;margin:0 auto;padding:28px 20px}h1{margin:0 0 4px;font-size:26px}
.sub{color:#5b6475;margin:0 0 20px}table{width:100%;border-collapse:collapse;background:#fff;
border:1px solid #dde1e8;border-radius:10px;overflow:hidden}th,td{text-align:left;padding:10px 12px;
border-bottom:1px solid #eef0f4;vertical-align:top}th{background:#f0f2f6;font-size:13px;color:#5b6475}
.tag{display:inline-block;padding:2px 9px;border-radius:999px;font-weight:600;font-size:13px}
.ok{background:#e3f6ea;color:#11683a}.bad{background:#fde8e8;color:#a3201e}.why{color:#5b6475;font-size:13px}
.sum{display:flex;gap:12px;margin:0 0 18px}.box{background:#fff;border:1px solid #dde1e8;border-radius:10px;
padding:12px 16px}.box b{font-size:22px;display:block}a{color:#1f5fbf}"""

LABEL = {"release": "Release image", "release-secure": "Release image, QNX security policy",
         "tamper": "Attacker-built image", "disk": "Release image, SSH key planted on the disk", "tamper-secure": "Attacker-built image, QNX security policy",
         "rollback": "Older genuine release", "rollback-secure": "Older genuine release, QNX security policy"}
EXPECTED = {"release": True, "release-secure": True, "tamper": False, "disk": False, "tamper-secure": False,
            "rollback": False, "rollback-secure": False}


def run_quiet(fn, *a):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        try:
            rc = fn(*a)
        except (OSError, ValueError) as e:
            print("FAIL  %s" % e)
            rc = 2
    return rc == 0, buf.getvalue()


def replay(dev: pathlib.Path, work: pathlib.Path) -> dict:
    meta = json.load(open(dev / "meta.json", encoding="utf-8"))
    host = []          # (ok, text) as the live run's HOST lines
    captured = datetime.datetime.strptime(meta["captured"], "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=datetime.timezone.utc)
    # Certificates are judged at the time of the attestation, not of the replay.
    anchor_credential.valid_now = lambda cert, _t=captured: (
        (getattr(cert, "not_valid_before_utc", None)
         or cert.not_valid_before.replace(tzinfo=datetime.timezone.utc)) <= _t
        <= (getattr(cert, "not_valid_after_utc", None)
            or cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)))
    cas = sorted(str(p) for p in (dev / "ca").glob("*"))
    ok, out = run_quiet(anchor_credential.cmd_ekcert, str(dev / "ekcert.der"), str(dev / "ek.pub"), *cas)
    host.append((ok, "EK certificate chains to the manufacturer CA and certifies the device's EK"))
    ak_pem = work / ("%s-ak.pem" % dev.name)
    ok, out = run_quiet(anchor_credential.cmd_ak, str(dev / "ak.pub"), str(ak_pem))
    host.append((ok, "AK is a restricted signing key that cannot leave the TPM"))
    host.append((meta.get("credential_activation") == "PASS",
                 "the device's TPM decrypted our challenge: its AK and EK are in the same TPM (recorded live)"))
    # Which AI model ran: the quote over PCR 11 after the approved model loaded,
    # and the one after the swap, which must name the backdoored model.
    if (dev / "mquote.msg").exists():
        for name, approved in (("mquote", True), ("mquote-swap", False)):
            margs = argparse.Namespace(
                ak=str(ak_pem), msg=str(dev / (name + ".msg")), sig=str(dev / (name + ".sig")),
                nonce=(dev / "nonce.hex").read_text().strip(), log=str(dev / (name + ".jsonl")),
                allow=str(dev / "allow-models.json"), pcr=11, fw_pcr4=None, fw_ref=None, release=None,
                nv_msg=None, nv_sig=None, fs_allow=None, fs_pcr=8,
                label="the AI models it loaded are the release's approved models (PCR 11)")
            try:
                mr = anchor_verify.check(margs) if ak_pem.exists() else {"trusted": False}
            except (OSError, ValueError):
                mr = {"trusted": False}
            if approved:
                host.append((mr["trusted"], "the verifier names the AI model the device runs, from a signed "
                                            "quote over PCR 11: brake-approved.anm, approved"))
            else:
                named = any(u["path"].endswith("/brake-backdoor.anm") for u in mr.get("unknown", []))
                host.append((not mr["trusted"] and named and len(mr.get("checks", [])) > 3
                             and all(c["ok"] for c in mr["checks"][:3]),
                             "after the swap the verifier names the backdoored model the device now runs: NOT TRUSTED"))
    fw = (dev / "pcr4.bin").exists()
    pcr = int(meta.get("pcr", 9))      # PCR of the boot image (9 on QNX)
    args = argparse.Namespace(
        ak=str(ak_pem), msg=str(dev / "quote.msg"), sig=str(dev / "quote.sig"),
        nonce=(dev / "nonce.hex").read_text().strip(), log=str(dev / "events.bin"),
        allow=str(dev / "allow.json"), pcr=pcr,
        fw_pcr4=str(dev / "pcr4.bin") if fw else None,
        fw_ref=str(dev / "release-pcr4.bin") if fw else None,
        release=meta.get("release"), nv_msg=str(dev / "nv.msg"), nv_sig=str(dev / "nv.sig"),
        fs_allow=str(dev / "allow-fs.json") if (dev / "allow-fs.json").exists() else None, fs_pcr=8)
    if not ak_pem.exists():
        rep = {"trusted": False, "checks": [{"check": "AK usable", "ok": False, "detail": out.strip()}],
               "changed": [], "unknown": [], "missing": []}
    else:
        try:
            rep = anchor_verify.check(args)
        except (OSError, ValueError) as e:
            rep = {"trusted": False, "checks": [{"check": "evidence readable", "ok": False, "detail": str(e)}],
                   "changed": [], "unknown": [], "missing": []}
    trusted = rep["trusted"] and all(ok for ok, _ in host)
    # One attestation report page per device, the same page the live run made.
    summ = work / ("%s-summary.txt" % dev.name)
    summ.write_text("".join("HOST %s %s\n" % ("PASS" if ok else "FAIL", t) for ok, t in host), encoding="utf-8")
    vj = work / ("%s-verify.json" % dev.name)
    vj.write_text(json.dumps(rep), encoding="utf-8")
    page = "report-%s.html" % dev.name
    cmd = [sys.executable, str(ROOT / "host" / "anchor_report.py"), "--verify", str(vj), "--log", str(dev / "events.bin"),
           "--allow", str(dev / "allow.json"), "--pcr", str(pcr), "--summary", str(summ), "--out", str(work / page),
           "--title", "QNX OS 8.0, QEMU %s %s boot, %s (replayed; captured %s)"
           % (meta["arch"], meta["boot"], meta["scenario"], meta["captured"])]
    if args.fs_allow:
        cmd += ["--fs-allow", args.fs_allow]
    subprocess.run(cmd, check=False, stdout=subprocess.DEVNULL)
    why = ["failed: " + c["check"] + (" (" + c["detail"] + ")" if c.get("detail", "").startswith("ROLLBACK") else "")
           for c in rep["checks"] if not c["ok"]]
    why += ["%s %s" % (k.upper(), x["path"] if isinstance(x, dict) else x)
            for k in ("unknown", "changed", "missing") for x in rep.get(k, [])]
    why += [t for ok, t in host if not ok]
    return {"name": dev.name, "meta": meta, "trusted": trusted, "why": why, "page": page,
            "expected": EXPECTED.get(meta["scenario"], True), "nfiles": sum(
                1 for e in anchor_verify.load_events(str(dev / "events.bin"))[0] if e.get("pcr") in (8, pcr))}


def fleet_page(results, out: pathlib.Path):
    good = sum(r["trusted"] for r in results)
    rows = []
    for r in results:
        m = r["meta"]
        why = "; ".join(r["why"][:4]) + (" ..." if len(r["why"]) > 4 else "")
        rows.append('<tr><td><b>%s</b><div class="why">%s, %s boot &middot; release %s</div></td>'
                    '<td><span class="tag %s">%s</span></td><td class="why">%s</td><td>%d</td>'
                    '<td><a href="%s">report</a></td></tr>'
                    % (html.escape(LABEL.get(m["scenario"], m["scenario"])), html.escape(m["arch"]), html.escape(m["boot"]), m.get("release") or "n/a",
                       "ok" if r["trusted"] else "bad", "TRUSTED" if r["trusted"] else "NOT TRUSTED",
                       html.escape(why or "runs exactly the release boot image and file systems"),
                       r["nfiles"], html.escape(r["page"])))
    out.write_text("\n".join([
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<title>Anchor fleet status</title><style>%s</style></head><body><main>' % CSS,
        '<h1>Anchor fleet status</h1>',
        '<p class="sub">Real evidence from QNX OS 8.0 devices (QEMU x86_64 and 64-bit Arm, TPM 2.0), '
        're-verified offline by tools/anchor-replay.py</p>',
        '<div class="sum"><div class="box"><b>%d</b>devices</div><div class="box"><b>%d</b>trusted</div>'
        '<div class="box"><b>%d</b>not trusted</div></div>' % (len(results), good, len(results) - good),
        '<table><tr><th>Device</th><th>Verdict</th><th>Why</th><th>Files measured</th><th></th></tr>',
        *rows, "</table></main></body></html>\n"]), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("evidence", nargs="?", default=str(ROOT / "docs" / "evidence" / "replay"))
    ap.add_argument("--out", default="fleet.html", help="fleet status page (reports go next to it)")
    a = ap.parse_args()
    devs = sorted(p for p in pathlib.Path(a.evidence).iterdir() if (p / "meta.json").exists())
    if not devs:
        print("no evidence bundles in %s" % a.evidence)
        return 2
    out = pathlib.Path(a.out).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        work = pathlib.Path(tmp)
        results = [replay(d, work) for d in devs]
        for r in results:
            src = work / r["page"]
            if src.exists():
                (out.parent / r["page"]).write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
    fleet_page(results, out)
    bad = 0
    for r in results:
        as_expected = r["trusted"] == r["expected"]
        bad += not as_expected
        print("%-34s %-12s %s%s" % (r["name"], "TRUSTED" if r["trusted"] else "NOT TRUSTED",
                                   "as expected" if as_expected else "UNEXPECTED",
                                   ("  (" + "; ".join(r["why"][:3]) + ")") if r["why"] else ""))
    print("\nfleet page: %s (%d devices, %d trusted)" % (os.path.relpath(out), len(results),
                                                         sum(r["trusted"] for r in results)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
