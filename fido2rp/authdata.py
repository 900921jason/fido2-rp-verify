"""authenticatorData (WebAuthn L3 §6.1) parsing.

    rpIdHash (32) | flags (1) | signCount (4, big-endian)
    [attestedCredentialData: aaguid (16) | credentialIdLength (2) | credentialId | COSE_Key]
    [extensions: CBOR map]
"""
from __future__ import annotations

import io
import struct
from dataclasses import dataclass

import cbor2

from . import VerificationError

UP, UV, BE, BS, AT, ED = 0x01, 0x04, 0x08, 0x10, 0x40, 0x80
MAX_CREDENTIAL_ID = 1023  # WebAuthn L3: credential IDs longer than this must be rejected


@dataclass
class AttestedCredential:
    aaguid: bytes
    credential_id: bytes
    public_key: dict  # COSE_Key map


@dataclass
class AuthenticatorData:
    raw: bytes
    rp_id_hash: bytes
    flags: int
    sign_count: int
    credential: AttestedCredential | None
    extensions: dict | None

    @property
    def user_present(self): return bool(self.flags & UP)
    @property
    def user_verified(self): return bool(self.flags & UV)
    @property
    def backup_eligible(self): return bool(self.flags & BE)
    @property
    def backed_up(self): return bool(self.flags & BS)


def _fail(detail):
    raise VerificationError("bad_authenticator_data", detail)


def _cbor_item(buf: io.BytesIO):
    try:
        return cbor2.CBORDecoder(buf).decode()
    except (cbor2.CBORDecodeError, ValueError, EOFError) as e:
        _fail(f"CBOR: {e}")


def parse(raw: bytes) -> AuthenticatorData:
    if not isinstance(raw, bytes) or len(raw) < 37:
        _fail("shorter than 37 bytes")
    rp_id_hash, flags, count = raw[:32], raw[32], struct.unpack(">I", raw[33:37])[0]
    if flags & BS and not flags & BE:
        _fail("BS (backed up) set without BE (backup eligible)")
    buf = io.BytesIO(raw)
    buf.seek(37)
    cred = None
    if flags & AT:
        head = buf.read(18)
        if len(head) != 18:
            _fail("attested credential data truncated")
        aaguid, (id_len,) = head[:16], struct.unpack(">H", head[16:])
        if not 1 <= id_len <= MAX_CREDENTIAL_ID:
            _fail(f"credential ID length {id_len} not in 1..{MAX_CREDENTIAL_ID}")
        cred_id = buf.read(id_len)
        if len(cred_id) != id_len:
            _fail("credential ID truncated")
        key = _cbor_item(buf)
        if not isinstance(key, dict):
            _fail("credential public key is not a CBOR map")
        cred = AttestedCredential(aaguid, cred_id, key)
    ext = None
    if flags & ED:
        ext = _cbor_item(buf)
        if not isinstance(ext, dict):
            _fail("extensions are not a CBOR map")
    if buf.tell() != len(raw):
        # Also catches AT/ED unset while data is present.
        _fail(f"{len(raw) - buf.tell()} trailing bytes")
    return AuthenticatorData(raw, rp_id_hash, flags, count, cred, ext)
