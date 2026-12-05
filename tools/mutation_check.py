"""Mutation check for the TIS core.

Breaks the core on purpose in several known ways and confirms the unit tests
fail for each one. A mutant the tests do not catch is a gap in the tests.

Usage:  python tools/mutation_check.py      (needs: pip install ziglang)
"""
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
CORE = ROOT / "core"
OUT = ROOT / "build" / "mut"

MUTANTS = {
    "skip check for extra response bytes":
        ("if (sts & TIS_STS_DATA_AVAIL) {", "if (0) {"),
    "skip Expect check after the last byte":
        ("if (sts & TIS_STS_EXPECT)\n        return TIS_EIO;", "if (0)\n        return TIS_EIO;"),
    "skip Expect check between bursts":
        ("if (!(sts & TIS_STS_EXPECT))\n            return TIS_EIO;", "if (0)\n            return TIS_EIO;"),
    "no cancel when a command hangs":
        ("(void)tis_cancel(dev);", "(void)0;"),
    "send loop stops one byte early":
        ("while (count < len - 1) {", "while (count + 1 < len - 1) {"),
    "accept a response bigger than the buffer":
        ("if (expected > rsp_cap) {", "if (0) {"),
    "keep the locality after a command":
        ("out:\n    tis_release_locality(dev);", "out:\n    (void)0;"),
    "accept a TPM 1.2":
        ("if (rsp[0] != 0x80 || (rsp[1] != 0x01 && rsp[1] != 0x02))", "if (0)"),
    "trust the family bits only":
        ("return probe_tpm2(dev);", "return TIS_ENODEV;"),
    "ignore commandReady timeout":
        ("return wait_sts(d, TIS_STS_COMMAND_READY, TIS_STS_COMMAND_READY, d->to.b_us, NULL);\n}\n\nstatic void abort_to_ready",
         "(void)wait_sts(d, TIS_STS_COMMAND_READY, TIS_STS_COMMAND_READY, d->to.b_us, NULL); return TIS_OK;\n}\n\nstatic void abort_to_ready"),
    "interrupt wait not bounded by a slice":
        ("uint32_t slice = left < TIS_IRQ_SLICE_US ? (uint32_t)left : TIS_IRQ_SLICE_US;",
         "uint32_t slice = (uint32_t)left;"),
    "interrupts never enabled in the TPM":
        ("wr32(dev, TIS_REG_INT_ENABLE, TIS_INT_GLOBAL_ENABLE | TIS_INT_ALL);", "(void)0;"),
}


def compiler() -> list:
    """Uses $CC (or cc) when present, else the ziglang pip package."""
    import os
    cc = os.environ.get("CC") or shutil.which("cc") or shutil.which("gcc")
    if cc:
        return [cc]
    return [sys.executable, "-m", "ziglang", "cc"]


def build(src_dir: pathlib.Path, exe: pathlib.Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        compiler() + ["-std=c11", "-O1",
         str(src_dir / "tis_core.c"), str(src_dir / "tests" / "sim_tis.c"),
         str(src_dir / "tests" / "test_tis.c"), "-o", str(exe)],
        capture_output=True, text=True)


def main() -> int:
    source = (CORE / "tis_core.c").read_text()
    caught = 0
    for i, (name, (old, new)) in enumerate(MUTANTS.items()):
        if old not in source:
            print(f"ERROR  mutant '{name}' no longer applies; update this script")
            return 2
        d = OUT / f"m{i}"
        (d / "tests").mkdir(parents=True, exist_ok=True)
        (d / "tis_core.c").write_text(source.replace(old, new, 1))
        shutil.copy(CORE / "tis_core.h", d)
        for f in ("sim_tis.c", "sim_tis.h", "test_tis.c"):
            shutil.copy(CORE / "tests" / f, d / "tests")
        exe = d / "t.exe"
        b = build(d, exe)
        if b.returncode:
            print(f"ERROR  mutant '{name}' does not compile:\n{b.stderr[:400]}")
            return 2
        r = subprocess.run([str(exe)], capture_output=True, text=True)
        failed = [l[5:] for l in r.stdout.splitlines() if l.startswith("FAIL ")]
        if r.returncode:
            caught += 1
            print(f"CAUGHT     {name}  <- {', '.join(failed)}")
        else:
            print(f"NOT CAUGHT {name}")
    print(f"\n{caught}/{len(MUTANTS)} mutants caught")
    return 0 if caught == len(MUTANTS) else 1


if __name__ == "__main__":
    sys.exit(main())
