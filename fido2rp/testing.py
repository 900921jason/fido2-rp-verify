"""A software authenticator plus browser glue, for tests and demos only.

It produces the same objects a browser returns from navigator.credentials.create()/get()
(clientDataJSON, attestationObject / authenticatorData, signature, userHandle), with real
signatures, so every server check runs on genuine data. Knobs let tests misbehave on purpose.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
from dataclasses import dataclass

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, padding, rsa

from . import cose
from .authdata import AT, BE, BS, UP, UV


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def generate(alg: int):
    if alg == cose.ES256:
        return ec.generate_private_key(ec.SECP256R1())
    if alg == cose.EDDSA:
        return ed25519.Ed25519PrivateKey.generate()
    if alg == cose.RS256:
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return {cose.MLDSA44: mldsa.MLDSA44PrivateKey, cose.MLDSA65: mldsa.MLDSA65PrivateKey,
            cose.MLDSA87: mldsa.MLDSA87PrivateKey}[alg].generate()


def sign(alg: int, key, data: bytes) -> bytes:
    if alg == cose.ES256:
        return key.sign(data, ec.ECDSA(hashes.SHA256()))
    if alg == cose.RS256:
        return key.sign(data, padding.PKCS1v15(), hashes.SHA256())
    return key.sign(data)  # Ed25519, ML-DSA


def client_data(type_: str, challenge: bytes, origin: str, cross_origin: bool = False,
                top_origin: str | None = None) -> bytes:
    d = {"type": type_, "challenge": b64url(challenge), "origin": origin,
         "crossOrigin": cross_origin}
    if top_origin:
        d["topOrigin"] = top_origin
    return json.dumps(d, separators=(",", ":")).encode()


@dataclass
class _Cred:
    key: object
    alg: int
    rp_id: str
    user_id: bytes
    counter: int


class SoftAuthenticator:
    def __init__(self, alg: int = cose.ES256, *, aaguid: bytes = b"\x00" * 16,
                 attestation: str = "self", att_key=None, att_alg: int = cose.ES256,
                 att_chain: list[bytes] | None = None, counter_step: int = 1,
                 backup_eligible: bool = False, user_verifying: bool = True,
                 fixed_credential_id: bytes | None = None):
        self.alg = alg
        self.aaguid = aaguid
        self.attestation = attestation       # "none", "self" or "basic"
        self.att_key, self.att_alg, self.att_chain = att_key, att_alg, att_chain or []
        self.counter_step = counter_step     # 0 = authenticator without a counter
        self.backup_eligible = backup_eligible
        self.user_verifying = user_verifying
        self.fixed_credential_id = fixed_credential_id
        self.creds: dict[bytes, _Cred] = {}

    def _flags(self, extra=0):
        f = UP | extra
        if self.user_verifying:
            f |= UV
        if self.backup_eligible:
            f |= BE | BS
        return f

    def create(self, options: dict, origin: str, *, rp_id: str | None = None,
               cross_origin: bool = False, flags: int | None = None,
               type_: str = "webauthn.create") -> dict:
        rp_id = rp_id or options["rp"]["id"]
        cdj = client_data(type_, options["challenge"], origin, cross_origin)
        key = generate(self.alg)
        cid = self.fixed_credential_id or os.urandom(32)
        self.creds[cid] = _Cred(key, self.alg, rp_id, options["user"]["id"], 0)
        cose_key = cbor2.dumps(cose.encode_key(self.alg, key.public_key()))
        attested = self.aaguid + struct.pack(">H", len(cid)) + cid + cose_key
        auth = (hashlib.sha256(rp_id.encode()).digest()
                + bytes([self._flags(AT) if flags is None else flags])
                + struct.pack(">I", 0) + attested)
        signed = auth + hashlib.sha256(cdj).digest()
        if self.attestation == "none":
            fmt, stmt = "none", {}
        elif self.attestation == "self":
            fmt, stmt = "packed", {"alg": self.alg, "sig": sign(self.alg, key, signed)}
        else:
            fmt, stmt = "packed", {"alg": self.att_alg, "sig": sign(self.att_alg, self.att_key, signed),
                                   "x5c": list(self.att_chain)}
        att_obj = cbor2.dumps({"fmt": fmt, "attStmt": stmt, "authData": auth})
        return {"id": b64url(cid), "rawId": cid, "type": "public-key",
                "clientDataJSON": cdj, "attestationObject": att_obj}

    def get(self, options: dict, origin: str, *, credential_id: bytes | None = None,
            rp_id: str | None = None, cross_origin: bool = False, flags: int | None = None,
            type_: str = "webauthn.get", user_handle: bytes | None = None) -> dict:
        if credential_id is None:
            allowed = [c["id"] for c in options.get("allowCredentials", [])]
            candidates = [i for i in self.creds if not allowed or i in allowed]
            credential_id = candidates[0]
        c = self.creds[credential_id]
        c.counter += self.counter_step
        cdj = client_data(type_, options["challenge"], origin, cross_origin)
        auth = (hashlib.sha256((rp_id or c.rp_id).encode()).digest()
                + bytes([self._flags() if flags is None else flags])
                + struct.pack(">I", c.counter))
        sig = sign(c.alg, c.key, auth + hashlib.sha256(cdj).digest())
        return {"id": b64url(credential_id), "rawId": credential_id, "type": "public-key",
                "clientDataJSON": cdj, "authenticatorData": auth, "signature": sig,
                "userHandle": c.user_id if user_handle is None else user_handle}
