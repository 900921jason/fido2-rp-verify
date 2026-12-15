"""Attestation statement verification (WebAuthn L3 §8): formats "none" and "packed".

Packed with x5c ("basic" attestation) checks the attestation certificate requirements of §8.2.1
and validates the chain with pqca's RFC 5280 validator against roots registered per AAGUID
(the role FIDO Metadata Service plays in production). Packed without x5c is self attestation.
Other formats (tpm, android-key, apple, fido-u2f) are rejected rather than accepted unchecked.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, rsa
from cryptography.x509.oid import NameOID, ObjectIdentifier

from pqca import validate as pkix

from . import VerificationError, cose
from .authdata import AuthenticatorData

FIDO_AAGUID_OID = ObjectIdentifier("1.3.6.1.4.1.45724.1.1.4")

_KEY_TYPE_FOR_ALG = {
    cose.ES256: ec.EllipticCurvePublicKey, cose.EDDSA: ed25519.Ed25519PublicKey,
    cose.RS256: rsa.RSAPublicKey, cose.MLDSA44: mldsa.MLDSA44PublicKey,
    cose.MLDSA65: mldsa.MLDSA65PublicKey, cose.MLDSA87: mldsa.MLDSA87PublicKey,
}


@dataclass
class Metadata:
    """Trusted attestation roots per authenticator model (AAGUID)."""
    roots: dict[bytes, list[x509.Certificate]] = field(default_factory=dict)

    def add(self, aaguid: bytes, root: x509.Certificate) -> None:
        self.roots.setdefault(aaguid, []).append(root)


@dataclass
class AttestationResult:
    type: str                  # "none", "self" or "basic"
    trusted: bool              # chain validated to a registered root
    trust_path: list = field(default_factory=list)


def _fail(detail):
    raise VerificationError("bad_attestation", detail)


def verify(fmt: str, att_stmt: dict, auth: AuthenticatorData, client_data_hash: bytes,
           cred_alg: int, cred_key, metadata: Metadata) -> AttestationResult:
    if not isinstance(att_stmt, dict):
        _fail("attStmt is not a map")
    if fmt == "none":
        if att_stmt:
            _fail("'none' attestation must have an empty attStmt")
        return AttestationResult("none", False)
    if fmt != "packed":
        _fail(f"unsupported attestation format {fmt!r}")

    alg, sig, x5c = att_stmt.get("alg"), att_stmt.get("sig"), att_stmt.get("x5c")
    if set(att_stmt) - {"alg", "sig", "x5c"}:
        _fail(f"unexpected attStmt fields {sorted(set(att_stmt) - {'alg', 'sig', 'x5c'})}")
    if not isinstance(alg, int) or not isinstance(sig, bytes):
        _fail("packed attStmt needs integer alg and byte-string sig")
    signed = auth.raw + client_data_hash

    if x5c is None:  # self attestation: signed by the credential key itself
        if alg != cred_alg:
            _fail(f"self attestation alg {alg} differs from credential alg {cred_alg}")
        cose.verify(alg, cred_key, sig, signed)
        return AttestationResult("self", False)

    if not isinstance(x5c, list) or not x5c or not all(isinstance(c, bytes) for c in x5c):
        _fail("x5c must be a non-empty array of certificates")
    try:
        chain = [x509.load_der_x509_certificate(c) for c in x5c]
    except ValueError as e:
        _fail(f"x5c certificate does not parse: {e}")
    att_cert = chain[0]
    if alg not in _KEY_TYPE_FOR_ALG or not isinstance(att_cert.public_key(), _KEY_TYPE_FOR_ALG[alg]):
        _fail(f"alg {alg} does not match the attestation certificate key")
    _check_cert_requirements(att_cert, auth.credential.aaguid)
    cose.verify(alg, att_cert.public_key(), sig, signed)

    roots = metadata.roots.get(auth.credential.aaguid, [])
    if not roots:
        return AttestationResult("basic", False, chain)
    r = pkix.validate(att_cert, chain[1:], roots)
    if not r.ok:
        raise VerificationError("untrusted_attestation", f"{r.error}: {r.detail}")
    return AttestationResult("basic", True, r.chain)


def _check_cert_requirements(cert: x509.Certificate, aaguid: bytes) -> None:
    """WebAuthn L3 §8.2.1 packed attestation statement certificate requirements."""
    if cert.version != x509.Version.v3:
        _fail("attestation certificate must be X.509 v3")
    subj = cert.subject
    c = subj.get_attributes_for_oid(NameOID.COUNTRY_NAME)
    if not c or len(c[0].value) != 2:
        _fail("subject C must be a two-letter country code")
    if not subj.get_attributes_for_oid(NameOID.ORGANIZATION_NAME):
        _fail("subject O missing")
    ou = subj.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)
    if not ou or ou[0].value != "Authenticator Attestation":
        _fail("subject OU must be 'Authenticator Attestation'")
    if not subj.get_attributes_for_oid(NameOID.COMMON_NAME):
        _fail("subject CN missing")
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        if bc.ca:
            _fail("attestation certificate must not be a CA")
    except x509.ExtensionNotFound:
        _fail("basicConstraints missing")
    try:
        ext = cert.extensions.get_extension_for_oid(FIDO_AAGUID_OID)
    except x509.ExtensionNotFound:
        return
    if ext.critical:
        _fail("AAGUID extension must not be critical")
    value = ext.value.value
    if value != b"\x04\x10" + aaguid:
        _fail("AAGUID in certificate does not match authenticator data")
