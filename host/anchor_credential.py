#!/usr/bin/env python3
"""Anchor: prove the attestation key lives in a genuine TPM.

A quote is only as good as the key that signed it. This tool checks the two
links between the TPM manufacturer and that key:

  manufacturer CA --signs--> EK certificate --certifies--> EK
  EK --credential activation--> AK   (only the TPM holding the EK can answer)

Subcommands
  name     AK_PUB                     print the AK's TPM name (hex), for tpm2_makecredential
  ak       AK_PUB OUT_PEM             check the AK is a restricted signing key that cannot
                                      leave its TPM, and write its public key as PEM
  ekcert   EK_CERT EK_PUB CA_PEM...   check the EK certificate chains to the given CA
                                      certificates and certifies exactly this EK
  wrongek  EK_PUB OUT_PUB             write the same EK public area with a random key
                                      (a TPM the verifier has never met), for negative tests

AK_PUB and EK_PUB are TPM2B_PUBLIC files as written by tpm2_createek -u and
tpm2_readpublic -o. EK_CERT is DER (tpm2_nvread) or PEM.
Every check prints PASS/FAIL lines; the exit code is 0 only if all pass.
"""
import datetime
import hashlib
import struct
import sys

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

ALG_RSA, ALG_ECC, ALG_NULL = 0x0001, 0x0023, 0x0010
HASH = {0x000B: hashlib.sha256, 0x000C: hashlib.sha384, 0x000D: hashlib.sha512}
CURVE = {0x0003: ec.SECP256R1, 0x0004: ec.SECP384R1, 0x0005: ec.SECP521R1}

# TPMA_OBJECT bits
FIXED_TPM, FIXED_PARENT, SENSITIVE_DATA_ORIGIN = 1 << 1, 1 << 4, 1 << 5
RESTRICTED, DECRYPT, SIGN = 1 << 16, 1 << 17, 1 << 18


class Public:
    """A parsed TPMT_PUBLIC (RSA or ECC)."""

    def __init__(self, blob: bytes):
        if len(blob) < 2:
            raise ValueError("file too short for a TPM2B_PUBLIC")
        size = struct.unpack(">H", blob[:2])[0]
        if size + 2 != len(blob):
            raise ValueError("not a TPM2B_PUBLIC (size %d, file %d bytes)" % (size, len(blob)))
        self.tpmt = blob[2:]
        b, o = self.tpmt, 0

        # The device controls every byte: each read checks the length first.
        def take(n):
            nonlocal o
            if o + n > len(b):
                raise ValueError("truncated TPMT_PUBLIC")
            v = b[o:o + n]
            o += n
            return v

        def u16():
            return struct.unpack(">H", take(2))[0]

        def u32():
            return struct.unpack(">I", take(4))[0]

        def tpm2b():
            return take(u16())

        self.type, self.name_alg, self.attrs = u16(), u16(), u32()
        self.auth_policy = tpm2b()
        sym = u16()
        if sym != ALG_NULL:
            u16(); u16()                      # key bits, mode
        scheme = u16()
        if scheme != ALG_NULL:
            u16()                             # scheme hash
        if self.type == ALG_RSA:
            bits, exp = u16(), u32()
            n = int.from_bytes(tpm2b(), "big")
            self.key = rsa.RSAPublicNumbers(exp or 65537, n).public_key()
            self.desc = "RSA-%d" % bits
        elif self.type == ALG_ECC:
            curve = u16()
            if u16() != ALG_NULL:             # KDF
                u16()
            x, y = int.from_bytes(tpm2b(), "big"), int.from_bytes(tpm2b(), "big")
            if curve not in CURVE:
                raise ValueError("unsupported ECC curve 0x%04x" % curve)
            self.key = ec.EllipticCurvePublicNumbers(x, y, CURVE[curve]()).public_key()
            self.desc = "ECC %s" % CURVE[curve].name
        else:
            raise ValueError("unsupported key type 0x%04x" % self.type)
        if o != len(b):
            raise ValueError("trailing bytes in TPMT_PUBLIC")
        self.symmetric = sym

    def name(self) -> bytes:
        if self.name_alg not in HASH:
            raise ValueError("unsupported name algorithm 0x%04x" % self.name_alg)
        return struct.pack(">H", self.name_alg) + HASH[self.name_alg](self.tpmt).digest()

    def public_der(self) -> bytes:
        return self.key.public_bytes(serialization.Encoding.DER,
                                     serialization.PublicFormat.SubjectPublicKeyInfo)


class Report:
    def __init__(self):
        self.ok = True

    def check(self, cond, what, detail=""):
        print("%s  %s%s" % ("PASS" if cond else "FAIL", what, ("  (%s)" % detail) if detail else ""))
        self.ok = self.ok and bool(cond)
        return cond


def load_public(path):
    return Public(open(path, "rb").read())


def load_cert(path):
    data = open(path, "rb").read()
    if b"-----BEGIN" in data:
        return x509.load_pem_x509_certificate(data)
    # tpm2_nvread may return the NV index's full size; DER says its own length.
    if len(data) >= 4 and data[0] == 0x30 and data[1] == 0x82:
        data = data[:4 + struct.unpack(">H", data[2:4])[0]]
    return x509.load_der_x509_certificate(data)


def verify_issued_by(cert, issuer):
    """Raise unless issuer's key signed cert (works on old and new cryptography)."""
    if hasattr(cert, "verify_directly_issued_by"):
        cert.verify_directly_issued_by(issuer)
        return
    from cryptography.hazmat.primitives.asymmetric import padding
    key = issuer.public_key()
    if cert.issuer != issuer.subject:
        raise ValueError("issuer name mismatch")
    if isinstance(key, rsa.RSAPublicKey):
        key.verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(),
                   cert.signature_hash_algorithm)
    elif isinstance(key, ec.EllipticCurvePublicKey):
        key.verify(cert.signature, cert.tbs_certificate_bytes,
                   ec.ECDSA(cert.signature_hash_algorithm))
    else:
        raise ValueError("unsupported issuer key type")


def is_ca(cert):
    """An issuer must be marked as a CA (basicConstraints cA=TRUE)."""
    try:
        return bool(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    except x509.ExtensionNotFound:
        return False


def valid_now(cert):
    """The certificate's validity period includes the current time."""
    now = datetime.datetime.now(datetime.timezone.utc)
    start = getattr(cert, "not_valid_before_utc", None) or \
        cert.not_valid_before.replace(tzinfo=datetime.timezone.utc)
    end = getattr(cert, "not_valid_after_utc", None) or \
        cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
    return start <= now <= end


def cmd_name(ak_pub):
    print(load_public(ak_pub).name().hex())
    return 0


def cmd_ak(ak_pub, out_pem):
    r, ak = Report(), load_public(ak_pub)
    need = FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN
    r.check(ak.attrs & need == need,
            "attestation key was generated inside the TPM and cannot leave it",
            "fixedTPM, fixedParent, sensitiveDataOrigin")
    r.check(ak.attrs & (RESTRICTED | SIGN) == (RESTRICTED | SIGN) and not ak.attrs & DECRYPT,
            "attestation key is a restricted signing key (it signs only TPM-made quotes)",
            ak.desc)
    if not r.ok:   # never hand the verifier a key that failed its checks
        return 1
    open(out_pem, "wb").write(ak.key.public_bytes(serialization.Encoding.PEM,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo))
    return 0


def cmd_ekcert(cert_path, ek_pub, *ca_paths):
    r, ek = Report(), load_public(ek_pub)
    cert = load_cert(cert_path)
    chain = [load_cert(p) for p in ca_paths]
    # Walk from the EK certificate up to a self-signed root among the given CAs.
    cur, depth, linked = cert, 0, False
    while depth < 5:
        issuer = next((c for c in chain if c.subject == cur.issuer), None)
        if issuer is None or not is_ca(issuer) or not valid_now(issuer):
            break
        try:
            verify_issued_by(cur, issuer)
        except (InvalidSignature, ValueError, TypeError):
            break
        depth += 1
        if issuer.subject == issuer.issuer:
            linked = True
            break
        cur = issuer
    r.check(linked and valid_now(cert), "EK certificate chains to the trusted TPM manufacturer CA",
            "%d signature(s) checked, issuer: %s" % (depth, cert.issuer.rfc4514_string()))
    same = cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) == ek.public_der()
    r.check(same, "EK certificate certifies exactly this TPM's endorsement key", ek.desc)
    r.check(ek.attrs & (RESTRICTED | DECRYPT) == (RESTRICTED | DECRYPT) and ek.attrs & FIXED_TPM,
            "EK is a restricted decryption key bound to its TPM")
    return 0 if r.ok else 1


def cmd_wrongek(ek_pub, out_pub):
    blob = bytearray(open(ek_pub, "rb").read())
    ek = Public(bytes(blob))
    if ek.type != ALG_RSA:
        raise SystemExit("wrongek supports RSA EKs")
    nbytes = ek.key.key_size // 8
    other = rsa.generate_private_key(public_exponent=65537, key_size=ek.key.key_size)
    blob[-nbytes:] = other.public_key().public_numbers().n.to_bytes(nbytes, "big")
    open(out_pub, "wb").write(bytes(blob))
    return 0


def main(argv):
    cmds = {"name": (cmd_name, 1), "ak": (cmd_ak, 2), "ekcert": (cmd_ekcert, None),
            "wrongek": (cmd_wrongek, 2)}
    if len(argv) < 2 or argv[1] not in cmds:
        print(__doc__)
        return 2
    fn, n = cmds[argv[1]]
    args = argv[2:]
    if (n is not None and len(args) != n) or (n is None and len(args) < 3):
        print(__doc__)
        return 2
    try:
        return fn(*args)
    except (OSError, ValueError, UnsupportedAlgorithm) as e:
        print("FAIL  %s" % e)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
