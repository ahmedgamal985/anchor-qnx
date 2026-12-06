#!/usr/bin/env python3
"""Copy the README's QNX log excerpts from docs/evidence, line for line.

Each excerpt in README.md sits between <!-- evidence:NAME --> and <!-- /evidence -->.
This script rewrites it from the evidence file it quotes, so the README never shows a
line the recorded run did not print. The verifier lines carry a "  verifier: " prefix in
the evidence (the e2e script indents the verifier's own output); the excerpt drops it.

    python3 tools/readme-blocks.py           # rewrite README.md
    python3 tools/readme-blocks.py --check   # exit 1 if README.md is out of date (CI)
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EV = ROOT / "docs" / "evidence"


def lines(name):
    return EV.joinpath(name).read_text(encoding="utf-8").splitlines()


def verifier(name, keep=None):
    out = []
    for ln in lines(name):
        if not ln.startswith("  verifier: "):
            continue
        ln = ln[len("  verifier: "):]
        if keep is None or any(k in ln for k in keep):
            out.append(ln)
    return out


def ai_lines(name):
    """From loading the approved model to the controller rejecting the backdoored one, then
    the remote verifier naming each model from its signed PCR 11 quote."""
    ev = lines(name)
    a = next(i for i, ln in enumerate(ev) if "brake-approved.anm" in ln and "measured into PCR 11" in ln)
    b = next(i for i, ln in enumerate(ev) if "rejects the backdoored model's commands" in ln)
    out = [ln for ln in ev[a:b + 1] if ln.startswith("ANCHOR ")]
    for ln in ev[b + 1:]:
        if ln.startswith("HOST PASS") and "PCR 11" in ln or ln.startswith("HOST PASS after the swap"):
            out.append(ln)
        elif ln.startswith("  model verifier: "):
            out.append(ln[len("  model verifier: "):])
    return out


BLOCKS = {
    "attacker": lambda: verifier("qnx-uefi-tamper.txt"),
    "disk": lambda: verifier("qnx-uefi-disk.txt"),
    "rollback": lambda: verifier("qnx-uefi-rollback.txt",
                                 ("PCR 4", "release image's files", "file systems", "no rollback", "TRUSTED")),
    "ai": lambda: ai_lines("qnx-uefi.txt"),
}

PAT = re.compile(r"(<!-- evidence:(\w+) -->\n```\n)(.*?)(```\n<!-- /evidence -->)", re.S)


def main():
    readme = ROOT / "README.md"
    old = readme.read_text(encoding="utf-8")
    seen = set()

    def sub(m):
        name = m.group(2)
        body = BLOCKS[name]()
        if not body:
            sys.exit("no evidence lines for block %s" % name)
        seen.add(name)
        return m.group(1) + "\n".join(body) + "\n" + m.group(4)

    new = PAT.sub(sub, old)
    missing = set(BLOCKS) - seen
    if missing:
        sys.exit("README.md has no block for: " + ", ".join(sorted(missing)))
    if "--check" in sys.argv:
        if new != old:
            sys.exit("README.md log excerpts differ from docs/evidence: run tools/readme-blocks.py")
        print("README.md log excerpts match docs/evidence (%d blocks)" % len(seen))
        return
    readme.write_text(new, encoding="utf-8", newline="\n")
    print("README.md: %d log excerpts copied from docs/evidence" % len(seen))


if __name__ == "__main__":
    main()
