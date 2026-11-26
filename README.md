# Anchor

A TPM 2.0 root of trust for QNX OS 8.0: a TPM driver, the standard TPM software stack,
measured launch, sealed secrets and remote attestation. Runs on QNX 8.0 in QEMU with a
software TPM, so no TPM board is needed.

Status: work in progress for the QNX Global Hackathon 2026. See
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## What exists today

- `core/`: the TPM Interface Specification (FIFO) protocol in portable C11, with no OS calls.
- `core/tests/`: a register-level TIS simulator with fault injection, and unit tests.
- `tools/mutation_check.py`: breaks the core on purpose and checks the tests notice.

## Build and test the core

```sh
pip install ziglang
python -m ziglang cc -std=c11 -Wall -Wextra -Wconversion -Werror -O2 \
    core/tis_core.c core/tests/sim_tis.c core/tests/test_tis.c -o build/test_tis
./build/test_tis
python tools/mutation_check.py
```
