"""COSE_Key (RFC 9052/9053) to cryptography public keys, and signature verification.

Supported algorithms:
    -7   ES256  ECDSA P-256 / SHA-256
    -8   EdDSA  Ed25519
    -257 RS256  RSASSA-PKCS1-v1_5 / SHA-256 (>= 2048-bit modulus)
    -48/-49/-50  ML-DSA-44/65/87, key type AKP (7), public key in label -1
                 (values from draft-ietf-cose-dilithium; not yet final)
"""
from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, padding, rsa

from . import VerificationError

ES256, EDDSA, RS256 = -7, -8, -257
MLDSA44, MLDSA65, MLDSA87 = -48, -49, -50
ALG_NAMES = {ES256: "ES256", EDDSA: "EdDSA", RS256: "RS256",
             MLDSA44: "ML-DSA-44", MLDSA65: "ML-DSA-65", MLDSA87: "ML-DSA-87"}

KTY_OKP, KTY_EC2, KTY_RSA, KTY_AKP = 1, 2, 3, 7

_MLDSA = {MLDSA44: mldsa.MLDSA44PublicKey, MLDSA65: mldsa.MLDSA65PublicKey,
          MLDSA87: mldsa.MLDSA87PublicKey}


def _require(cond, detail):
    if not cond:
        raise VerificationError("bad_cose_key", detail)


def parse_key(cose: dict):
    """Return (alg, public_key). Rejects keys whose type, curve or size do not match alg."""
    _require(isinstance(cose, dict), "COSE_Key is not a map")
    kty, alg = cose.get(1), cose.get(3)
    _require(alg in ALG_NAMES, f"unsupported alg {alg!r}")
    try:
        if alg == ES256:
            _require(kty == KTY_EC2 and cose.get(-1) == 1, "ES256 needs kty EC2, crv P-256")
            x, y = cose.get(-2), cose.get(-3)
            _require(isinstance(x, bytes) and isinstance(y, bytes) and len(x) == len(y) == 32,
                     "P-256 coordinates must be 32 bytes")
            # from_encoded_point checks the point is on the curve.
            return alg, ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + x + y)
        if alg == EDDSA:
            _require(kty == KTY_OKP and cose.get(-1) == 6, "EdDSA needs kty OKP, crv Ed25519")
            x = cose.get(-2)
            _require(isinstance(x, bytes) and len(x) == 32, "Ed25519 key must be 32 bytes")
            return alg, ed25519.Ed25519PublicKey.from_public_bytes(x)
        if alg == RS256:
            _require(kty == KTY_RSA, "RS256 needs kty RSA")
            n, e = cose.get(-1), cose.get(-2)
            _require(isinstance(n, bytes) and isinstance(e, bytes), "RSA n/e must be bytes")
            n_int, e_int = int.from_bytes(n, "big"), int.from_bytes(e, "big")
            _require(n_int.bit_length() >= 2048, "RSA modulus below 2048 bits")
            _require(e_int >= 3 and e_int % 2 == 1, "RSA exponent must be odd and >= 3")
            return alg, rsa.RSAPublicNumbers(e_int, n_int).public_key()
        # ML-DSA
        _require(kty == KTY_AKP, "ML-DSA needs kty AKP")
        pub = cose.get(-1)
        _require(isinstance(pub, bytes), "ML-DSA public key must be bytes")
        return alg, _MLDSA[alg].from_public_bytes(pub)
    except ValueError as e:
        raise VerificationError("bad_cose_key", str(e)) from e


def encode_key(alg: int, public_key) -> dict:
    """Inverse of parse_key, used by the test authenticator."""
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    if alg == ES256:
        raw = public_key.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
        return {1: KTY_EC2, 3: ES256, -1: 1, -2: raw[1:33], -3: raw[33:]}
    if alg == EDDSA:
        return {1: KTY_OKP, 3: EDDSA, -1: 6, -2: public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)}
    if alg == RS256:
        nums = public_key.public_numbers()
        return {1: KTY_RSA, 3: RS256, -1: nums.n.to_bytes((nums.n.bit_length() + 7) // 8, "big"),
                -2: nums.e.to_bytes(3, "big")}
    return {1: KTY_AKP, 3: alg, -1: public_key.public_bytes_raw()}


def verify(alg: int, public_key, signature: bytes, data: bytes) -> None:
    """Raise VerificationError('bad_signature') unless signature is valid for data."""
    try:
        if alg == ES256:
            public_key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
        elif alg == EDDSA:
            public_key.verify(signature, data)
        elif alg == RS256:
            public_key.verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
        elif alg in _MLDSA:
            public_key.verify(signature, data)
        else:
            raise VerificationError("bad_cose_key", f"unsupported alg {alg}")
    except InvalidSignature as e:
        raise VerificationError("bad_signature", ALG_NAMES[alg]) from e
