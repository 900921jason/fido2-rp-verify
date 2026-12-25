"""Relying party: registration (WebAuthn L3 §7.1) and authentication (§7.2) ceremonies.

Responses are the JSON-shaped objects a browser returns from navigator.credentials (bytes
fields already base64url-decoded). Every rejection raises VerificationError with a code naming
the failed step, so the attack tests can assert *why* a response was refused.
"""
from __future__ import annotations

import functools
import hashlib
import hmac
import io
import json
import os
import time
from dataclasses import dataclass, field

import cbor2

from . import VerificationError, attestation, authdata, cose

DEFAULT_ALGS = (cose.MLDSA65, cose.ES256, cose.EDDSA, cose.RS256)


@dataclass
class Credential:
    credential_id: bytes
    user_id: bytes
    alg: int
    public_key: object
    sign_count: int
    aaguid: bytes
    backup_eligible: bool
    backed_up: bool
    attestation: str
    attestation_trusted: bool


@dataclass
class _Challenge:
    value: bytes
    ceremony: str            # "create" or "get"
    user_id: bytes | None
    expires: float
    allow_credentials: list[bytes] = field(default_factory=list)
    user_verification: str = "preferred"


def _malformed_is_rejected(finish):
    """Malformed input makes the parsing libraries raise many kinds of exceptions: wrong types,
    damaged certificates, endless nesting. To the caller all of them mean "rejected"."""
    @functools.wraps(finish)
    def wrapper(*args, **kw):
        try:
            return finish(*args, **kw)
        except VerificationError:
            raise
        except Exception as e:
            raise VerificationError("malformed_response", f"{type(e).__name__}: {e}") from e
    return wrapper


class RelyingParty:
    def __init__(self, rp_id: str, origins: list[str], *, name: str | None = None,
                 algorithms=DEFAULT_ALGS, metadata: attestation.Metadata | None = None,
                 require_trusted_attestation: bool = False, allow_cross_origin: bool = False,
                 challenge_ttl: float = 300.0, reject_counter_regression: bool = True,
                 clock=time.monotonic):
        self.rp_id = rp_id
        self.rp_id_hash = hashlib.sha256(rp_id.encode()).digest()
        self.origins = set(origins)
        self.name = name or rp_id
        self.algorithms = tuple(algorithms)
        self.metadata = metadata or attestation.Metadata()
        self.require_trusted_attestation = require_trusted_attestation
        self.allow_cross_origin = allow_cross_origin
        self.challenge_ttl = challenge_ttl
        self.reject_counter_regression = reject_counter_regression
        self.clock = clock
        self.credentials: dict[bytes, Credential] = {}
        self._challenges: dict[str, _Challenge] = {}   # session id -> pending challenge

    # ------------------------------------------------------------------ options
    def start_registration(self, session: str, user_id: bytes, user_name: str,
                           user_verification: str = "preferred") -> dict:
        ch = self._new_challenge(session, "create", user_id, user_verification=user_verification)
        return {
            "rp": {"id": self.rp_id, "name": self.name},
            "user": {"id": user_id, "name": user_name, "displayName": user_name},
            "challenge": ch.value,
            "pubKeyCredParams": [{"type": "public-key", "alg": a} for a in self.algorithms],
            "excludeCredentials": [{"type": "public-key", "id": c.credential_id}
                                   for c in self.credentials.values() if c.user_id == user_id],
            "authenticatorSelection": {"userVerification": user_verification,
                                       "residentKey": "preferred"},
            "attestation": "direct",
            "timeout": int(self.challenge_ttl * 1000),
        }

    def start_authentication(self, session: str, user_id: bytes | None = None,
                             user_verification: str = "preferred") -> dict:
        allow = [c.credential_id for c in self.credentials.values()
                 if user_id is not None and c.user_id == user_id]
        ch = self._new_challenge(session, "get", user_id, allow, user_verification)
        return {"challenge": ch.value, "rpId": self.rp_id,
                "allowCredentials": [{"type": "public-key", "id": i} for i in allow],
                "userVerification": user_verification,
                "timeout": int(self.challenge_ttl * 1000)}

    def _new_challenge(self, session, ceremony, user_id, allow=None, user_verification="preferred"):
        for s, old in list(self._challenges.items()):   # ceremonies nobody finished
            if self.clock() > old.expires:
                self._challenges.pop(s, None)
        ch = _Challenge(os.urandom(32), ceremony, user_id, self.clock() + self.challenge_ttl,
                        list(allow or []), user_verification)
        self._challenges[session] = ch   # a new ceremony replaces any pending one
        return ch

    def _take_challenge(self, session: str, ceremony: str) -> _Challenge:
        # pop: a challenge can be used exactly once, whether the response passes or fails.
        ch = self._challenges.pop(session, None)
        if ch is None or ch.ceremony != ceremony:
            raise VerificationError("no_pending_challenge", f"no {ceremony} ceremony for session")
        if self.clock() > ch.expires:
            raise VerificationError("challenge_expired")
        return ch

    # ------------------------------------------------------------------ shared steps
    def _client_data(self, raw: bytes, expected_type: str, ch: _Challenge) -> dict:
        try:
            cd = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as e:
            raise VerificationError("bad_client_data", str(e)) from e
        if not isinstance(cd, dict):
            raise VerificationError("bad_client_data", "not a JSON object")
        if cd.get("type") != expected_type:
            raise VerificationError("wrong_type", f"{cd.get('type')!r} != {expected_type!r}")
        got = cd.get("challenge")
        if not isinstance(got, str) or not hmac.compare_digest(got.encode(), _b64url(ch.value).encode()):
            raise VerificationError("challenge_mismatch")
        if cd.get("origin") not in self.origins:
            raise VerificationError("origin_mismatch", repr(cd.get("origin")))
        if cd.get("crossOrigin") is True and not self.allow_cross_origin:
            raise VerificationError("cross_origin", f"topOrigin={cd.get('topOrigin')!r}")
        return cd

    def _check_flags(self, auth: authdata.AuthenticatorData, ch: _Challenge) -> None:
        if auth.rp_id_hash != self.rp_id_hash:
            raise VerificationError("rp_id_mismatch")
        if not auth.user_present:
            raise VerificationError("user_not_present")
        if ch.user_verification == "required" and not auth.user_verified:
            raise VerificationError("user_not_verified")

    # ------------------------------------------------------------------ registration
    @_malformed_is_rejected
    def finish_registration(self, session: str, response: dict) -> Credential:
        ch = self._take_challenge(session, "create")
        client_data_json = response["clientDataJSON"]
        self._client_data(client_data_json, "webauthn.create", ch)
        cdh = hashlib.sha256(client_data_json).digest()
        buf = io.BytesIO(response["attestationObject"])
        try:
            att = cbor2.CBORDecoder(buf).decode()
        except (cbor2.CBORDecodeError, ValueError, EOFError) as e:
            raise VerificationError("bad_attestation_object", str(e)) from e
        if buf.read(1):
            raise VerificationError("bad_attestation_object", "trailing bytes")
        if not isinstance(att, dict) or not {"fmt", "attStmt", "authData"} <= set(att):
            raise VerificationError("bad_attestation_object", "missing fmt/attStmt/authData")
        auth = authdata.parse(att["authData"])
        self._check_flags(auth, ch)
        if auth.credential is None:
            raise VerificationError("bad_authenticator_data", "no attested credential data")
        alg, key = cose.parse_key(auth.credential.public_key)
        if alg not in self.algorithms:
            raise VerificationError("alg_not_allowed", cose.ALG_NAMES.get(alg, str(alg)))
        result = attestation.verify(att["fmt"], att["attStmt"], auth, cdh, alg, key, self.metadata)
        if self.require_trusted_attestation and not result.trusted:
            raise VerificationError("untrusted_attestation", f"{result.type} attestation not trusted")
        cid = auth.credential.credential_id
        if response.get("rawId", cid) != cid:
            raise VerificationError("credential_id_mismatch", "rawId differs from authenticator data")
        if cid in self.credentials:
            # Registering someone else's credential ID would let an attacker hijack logins.
            raise VerificationError("credential_already_registered")
        cred = Credential(cid, ch.user_id, alg, key, auth.sign_count, auth.credential.aaguid,
                          auth.backup_eligible, auth.backed_up, result.type, result.trusted)
        self.credentials[cid] = cred
        return cred

    # ------------------------------------------------------------------ authentication
    @_malformed_is_rejected
    def finish_authentication(self, session: str, response: dict) -> Credential:
        ch = self._take_challenge(session, "get")
        cid = response["rawId"]
        if ch.allow_credentials and cid not in ch.allow_credentials:
            raise VerificationError("credential_not_allowed")
        cred = self.credentials.get(cid)
        if cred is None:
            raise VerificationError("unknown_credential")
        handle = response.get("userHandle")
        if ch.user_id is not None and cred.user_id != ch.user_id:
            raise VerificationError("wrong_user", "credential belongs to another account")
        if handle is not None and handle != cred.user_id:
            raise VerificationError("wrong_user", "userHandle does not own this credential")
        if ch.user_id is None and handle is None:
            raise VerificationError("wrong_user", "discoverable login without userHandle")

        client_data_json = response["clientDataJSON"]
        self._client_data(client_data_json, "webauthn.get", ch)
        auth = authdata.parse(response["authenticatorData"])
        self._check_flags(auth, ch)
        if auth.backup_eligible != cred.backup_eligible:
            raise VerificationError("backup_eligibility_changed")
        cose.verify(cred.alg, cred.public_key, response["signature"],
                    auth.raw + hashlib.sha256(client_data_json).digest())

        # Signature counter (§7.2 step 21): a non-increasing counter means two copies of the
        # private key exist, i.e. the authenticator may have been cloned.
        if (auth.sign_count or cred.sign_count) and auth.sign_count <= cred.sign_count:
            if self.reject_counter_regression:
                raise VerificationError("counter_regression",
                                        f"{auth.sign_count} <= stored {cred.sign_count}")
        cred.sign_count = max(cred.sign_count, auth.sign_count)
        cred.backed_up = auth.backed_up
        return cred


def _b64url(b: bytes) -> str:
    import base64
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
