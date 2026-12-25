"""Each test is an attack or a malformed response; each must be refused with the right code."""
import hashlib
import json
import struct

import cbor2
import pytest

from fido2rp import VerificationError, cose
from fido2rp.server import RelyingParty
from fido2rp.testing import SoftAuthenticator, generate
from pqca.ca import CertificateAuthority
from tests.conftest import AAGUID, ORIGIN, RP_ID, login, register
from cryptography.hazmat.primitives.serialization import Encoding


def rejects(code, fn, *args, **kw):
    with pytest.raises(VerificationError) as e:
        fn(*args, **kw)
    assert e.value.code == code, f"expected {code}, got {e.value}"


def edit_att(resp, **changes):
    """Re-encode the attestation object with some fields replaced."""
    att = cbor2.loads(resp["attestationObject"])
    for k, v in changes.items():
        att[k] = v(att[k]) if callable(v) else v
    resp["attestationObject"] = cbor2.dumps(att)
    return resp


def edit_client_data(resp, **changes):
    data = {**json.loads(resp["clientDataJSON"]), **changes}
    return {**resp, "clientDataJSON": json.dumps(data).encode()}


def flip(b: bytes, i: int, mask: int = 1) -> bytes:
    a = bytearray(b)
    a[i] ^= mask
    return bytes(a)


@pytest.fixture
def none_auth():
    return SoftAuthenticator(cose.ES256, attestation="none")


# ------------------------------------------------------------------ registration
class TestRegistration:
    def test_replayed_response(self, rp, none_auth):
        opts = rp.start_registration("s", b"u", "u")
        resp = none_auth.create(opts, ORIGIN)
        rp.finish_registration("s", resp)
        rejects("no_pending_challenge", rp.finish_registration, "s", resp)

    def test_expired_challenge(self, rp, none_auth, clock):
        opts = rp.start_registration("s", b"u", "u")
        clock.t += 301
        rejects("challenge_expired", rp.finish_registration, "s", none_auth.create(opts, ORIGIN))

    def test_challenge_from_another_session(self, rp, none_auth):
        rp.start_registration("victim", b"v", "v")
        attacker_opts = rp.start_registration("attacker", b"a", "a")
        rejects("challenge_mismatch", rp.finish_registration, "victim",
                none_auth.create(attacker_opts, ORIGIN))

    def test_failed_attempt_burns_the_challenge(self, rp, none_auth):
        opts = rp.start_registration("s", b"u", "u")
        rejects("origin_mismatch", rp.finish_registration, "s",
                none_auth.create(opts, "https://evil.test"))
        rejects("no_pending_challenge", rp.finish_registration, "s", none_auth.create(opts, ORIGIN))

    @pytest.mark.parametrize("origin", ["https://login.example.test.evil.test", "http://login.example.test",
                                        "https://login.example.test:8443", "https://evil.test"])
    def test_phishing_origin(self, rp, none_auth, origin):
        opts = rp.start_registration("s", b"u", "u")
        rejects("origin_mismatch", rp.finish_registration, "s", none_auth.create(opts, origin))

    def test_cross_origin_iframe(self, rp, none_auth):
        opts = rp.start_registration("s", b"u", "u")
        rejects("cross_origin", rp.finish_registration, "s",
                none_auth.create(opts, ORIGIN, cross_origin=True))

    def test_rp_id_of_another_site(self, rp, none_auth):
        opts = rp.start_registration("s", b"u", "u")
        rejects("rp_id_mismatch", rp.finish_registration, "s",
                none_auth.create(opts, ORIGIN, rp_id="evil.test"))

    def test_user_not_present(self, rp, none_auth):
        opts = rp.start_registration("s", b"u", "u")
        rejects("user_not_present", rp.finish_registration, "s",
                none_auth.create(opts, ORIGIN, flags=0x40 | 0x04))

    def test_user_verification_required(self, rp):
        auth = SoftAuthenticator(cose.ES256, attestation="none", user_verifying=False)
        opts = rp.start_registration("s", b"u", "u", user_verification="required")
        rejects("user_not_verified", rp.finish_registration, "s", auth.create(opts, ORIGIN))

    def test_algorithm_not_offered(self, metadata, clock):
        default_rp = RelyingParty(RP_ID, [ORIGIN], metadata=metadata, clock=clock)
        opts = default_rp.start_registration("s", b"u", "u")
        rejects("alg_not_allowed", default_rp.finish_registration, "s",
                SoftAuthenticator(cose.MLDSA87, attestation="none").create(opts, ORIGIN))

    def test_get_response_at_create_endpoint(self, rp, none_auth):
        opts = rp.start_registration("s", b"u", "u")
        rejects("wrong_type", rp.finish_registration, "s",
                none_auth.create(opts, ORIGIN, type_="webauthn.get"))

    def test_tampered_attestation_signature(self, rp, authenticator):
        opts = rp.start_registration("s", b"u", "u")
        resp = edit_att(authenticator.create(opts, ORIGIN),
                        attStmt=lambda st: {**st, "sig": flip(st["sig"], 10)})
        rejects("bad_signature", rp.finish_registration, "s", resp)

    @pytest.mark.parametrize("alg", [cose.ES256, cose.MLDSA65], ids=["ES256", "ML-DSA-65"])
    def test_tampered_self_attestation_signature(self, rp, alg):
        """Found missing by tools/mutation_check.py: no test exercised this check."""
        auth = SoftAuthenticator(alg, attestation="self")
        opts = rp.start_registration("s", b"u", "u")
        resp = edit_att(auth.create(opts, ORIGIN),
                        attStmt=lambda st: {**st, "sig": flip(st["sig"], 10)})
        rejects("bad_signature", rp.finish_registration, "s", resp)

    def test_authdata_changed_after_attestation(self, rp, authenticator):
        opts = rp.start_registration("s", b"u", "u")
        resp = edit_att(authenticator.create(opts, ORIGIN), authData=lambda a: flip(a, 36))
        rejects("bad_signature", rp.finish_registration, "s", resp)

    def test_attestation_from_unknown_vendor(self, rp, tmp_path):
        rogue = CertificateAuthority.create_root(tmp_path / "rogue", "Rogue Root", "p256")
        key = generate(cose.ES256)
        cert = rogue.issue(key.public_key(), "fido-attestation", "Fake", aaguid=AAGUID,
                           org="Rogue", country="TW")
        auth = SoftAuthenticator(cose.ES256, aaguid=AAGUID, attestation="basic", att_key=key,
                                 att_chain=[cert.public_bytes(Encoding.DER)])
        opts = rp.start_registration("s", b"u", "u")
        rejects("untrusted_attestation", rp.finish_registration, "s", auth.create(opts, ORIGIN))

    def test_aaguid_in_cert_differs(self, rp, vendor_pki):
        auth = SoftAuthenticator(cose.ES256, aaguid=b"\x11" * 16, attestation="basic",
                                 att_key=vendor_pki["key"], att_chain=vendor_pki["chain"])
        opts = rp.start_registration("s", b"u", "u")
        rejects("bad_attestation", rp.finish_registration, "s", auth.create(opts, ORIGIN))

    def test_attestation_cert_is_a_ca(self, rp, vendor_pki):
        sub = vendor_pki["sub"]
        auth = SoftAuthenticator(cose.ES256, aaguid=AAGUID, attestation="basic", att_key=sub.key,
                                 att_chain=[sub.cert.public_bytes(Encoding.DER)])
        opts = rp.start_registration("s", b"u", "u")
        rejects("bad_attestation", rp.finish_registration, "s", auth.create(opts, ORIGIN))

    def test_attestation_alg_does_not_match_cert_key(self, rp, authenticator):
        opts = rp.start_registration("s", b"u", "u")
        resp = edit_att(authenticator.create(opts, ORIGIN),
                        attStmt=lambda st: {**st, "alg": cose.EDDSA})
        rejects("bad_attestation", rp.finish_registration, "s", resp)

    def test_self_attestation_alg_mismatch(self, rp):
        auth = SoftAuthenticator(cose.ES256, attestation="self")
        opts = rp.start_registration("s", b"u", "u")
        resp = edit_att(auth.create(opts, ORIGIN), attStmt=lambda st: {**st, "alg": cose.MLDSA65})
        rejects("bad_attestation", rp.finish_registration, "s", resp)

    def test_none_with_statement(self, rp, none_auth):
        opts = rp.start_registration("s", b"u", "u")
        resp = edit_att(none_auth.create(opts, ORIGIN), attStmt={"sig": b"x"})
        rejects("bad_attestation", rp.finish_registration, "s", resp)

    def test_unsupported_format(self, rp, none_auth):
        opts = rp.start_registration("s", b"u", "u")
        rejects("bad_attestation", rp.finish_registration, "s",
                edit_att(none_auth.create(opts, ORIGIN), fmt="tpm"))

    def test_policy_requires_trusted_attestation(self, metadata, clock):
        strict = RelyingParty(RP_ID, [ORIGIN], metadata=metadata, clock=clock,
                              require_trusted_attestation=True)
        opts = strict.start_registration("s", b"u", "u")
        rejects("untrusted_attestation", strict.finish_registration, "s",
                SoftAuthenticator(cose.ES256, attestation="self").create(opts, ORIGIN))

    @pytest.mark.parametrize("change", [
        lambda r: edit_client_data(r, origin=[]),
        lambda r: edit_client_data(r, challenge="\ud800"),
        lambda r: {**r, "clientDataJSON": b"[" * 200_000},
        lambda r: {**r, "clientDataJSON": None},
        lambda r: {k: v for k, v in r.items() if k != "attestationObject"},
        lambda r: edit_att(r, fmt="packed", attStmt={1: 1, "z": 2}),
        lambda r: edit_att(r, authData=lambda a: a[:55 + 32] + cbor2.dumps({1: 2, 3: [-7]})),
    ], ids=["origin is a list", "challenge is not text", "JSON nested too deep",
            "client data missing", "attestation missing", "statement keys of mixed types",
            "algorithm is a list"])
    def test_malformed_response(self, rp, none_auth, change):
        """Input of the wrong shape is a rejection, not an exception the caller does not expect."""
        opts = rp.start_registration("s", b"u", "u")
        rejects("malformed_response", rp.finish_registration, "s", change(none_auth.create(opts, ORIGIN)))

    @pytest.mark.filterwarnings("ignore")   # the library warns about some damaged fields
    @pytest.mark.parametrize("mask", [0x01, 0x20, 0xff])
    def test_damaged_attestation_certificate(self, rp, vendor_pki, mask):
        """Whichever byte of the certificate is damaged, registration ends in a rejection."""
        cert, sub = vendor_pki["chain"]
        auth = SoftAuthenticator(cose.ES256, aaguid=AAGUID, attestation="basic", att_key=vendor_pki["key"])
        # One byte does not matter: the "unused bits" count in front of the signature. It is not
        # covered by the signature, and the cryptography library ignores it (OpenSSL refuses it).
        unused_bits = len(cert) - len(vendor_pki["cert"].signature) - 1
        for i in set(range(len(cert))) - {unused_bits}:
            auth.att_chain = [flip(cert, i, mask), sub]
            with pytest.raises(VerificationError):
                register(rp, auth)

    def test_trailing_bytes_after_attestation_object(self, rp, none_auth):
        opts = rp.start_registration("s", b"u", "u")
        resp = none_auth.create(opts, ORIGIN)
        resp["attestationObject"] += b"\x00"
        rejects("bad_attestation_object", rp.finish_registration, "s", resp)

    def test_empty_credential_id(self, rp, none_auth):
        opts = rp.start_registration("s", b"u", "u")
        resp = edit_att(none_auth.create(opts, ORIGIN),
                        authData=lambda a: a[:53] + b"\x00\x00" + a[55 + 32:])
        rejects("bad_authenticator_data", rp.finish_registration, "s", resp)

    def test_unfinished_ceremonies_do_not_pile_up(self, rp, clock):
        for i in range(100):
            rp.start_registration(f"abandoned-{i}", b"u", "u")
        clock.t += 301
        rp.start_registration("s", b"u", "u")
        assert list(rp._challenges) == ["s"]

    def test_credential_id_hijack(self, rp):
        """An attacker registers the victim's credential ID to their own account."""
        victim = SoftAuthenticator(cose.ES256, attestation="none")
        cred = register(rp, victim, user=b"victim", session="v")
        attacker = SoftAuthenticator(cose.ES256, attestation="none",
                                     fixed_credential_id=cred.credential_id)
        opts = rp.start_registration("a", b"attacker", "attacker")
        rejects("credential_already_registered", rp.finish_registration, "a",
                attacker.create(opts, ORIGIN))
        assert rp.credentials[cred.credential_id].user_id == b"victim"

    def test_attested_data_without_at_flag(self, rp, none_auth):
        opts = rp.start_registration("s", b"u", "u")
        rejects("bad_authenticator_data", rp.finish_registration, "s",
                none_auth.create(opts, ORIGIN, flags=0x01 | 0x04))

    def test_backed_up_without_backup_eligible(self, rp, none_auth):
        opts = rp.start_registration("s", b"u", "u")
        rejects("bad_authenticator_data", rp.finish_registration, "s",
                none_auth.create(opts, ORIGIN, flags=0x40 | 0x01 | 0x10))

    def test_trailing_bytes_after_credential(self, rp, none_auth):
        opts = rp.start_registration("s", b"u", "u")
        resp = edit_att(none_auth.create(opts, ORIGIN), authData=lambda a: a + b"\x00")
        rejects("bad_authenticator_data", rp.finish_registration, "s", resp)

    def test_public_key_not_on_curve(self, rp, none_auth):
        opts = rp.start_registration("s", b"u", "u")
        resp = none_auth.create(opts, ORIGIN)

        def bad_point(a):
            cid_len = struct.unpack(">H", a[53:55])[0]
            key = cbor2.loads(a[55 + cid_len:])
            key[-3] = flip(key[-3], 31)
            return a[:55 + cid_len] + cbor2.dumps(key)
        rejects("bad_cose_key", rp.finish_registration, "s", edit_att(resp, authData=bad_point))

    def test_weak_rsa_key(self, rp):
        from cryptography.hazmat.primitives.asymmetric import rsa
        auth = SoftAuthenticator(cose.RS256, attestation="none")
        import fido2rp.testing as t
        orig = t.generate
        t.generate = lambda alg: rsa.generate_private_key(public_exponent=65537, key_size=1024)
        try:
            opts = rp.start_registration("s", b"u", "u")
            resp = auth.create(opts, ORIGIN)
        finally:
            t.generate = orig
        rejects("bad_cose_key", rp.finish_registration, "s", resp)

    def test_oversized_credential_id(self, rp):
        auth = SoftAuthenticator(cose.ES256, attestation="none", fixed_credential_id=b"\x01" * 1024)
        opts = rp.start_registration("s", b"u", "u")
        rejects("bad_authenticator_data", rp.finish_registration, "s", auth.create(opts, ORIGIN))


# ------------------------------------------------------------------ authentication
class TestAuthentication:
    @pytest.fixture
    def enrolled(self, rp):
        auth = SoftAuthenticator(cose.MLDSA65, attestation="self")
        cred = register(rp, auth)
        return auth, cred

    def test_replayed_assertion(self, rp, enrolled):
        auth, _ = enrolled
        opts = rp.start_authentication("s", b"user-alice")
        resp = auth.get(opts, ORIGIN)
        rp.finish_authentication("s", resp)
        rejects("no_pending_challenge", rp.finish_authentication, "s", resp)

    def test_assertion_for_other_challenge(self, rp, enrolled):
        auth, _ = enrolled
        old = rp.start_authentication("s", b"user-alice")
        rp.start_authentication("s", b"user-alice")     # new ceremony replaces the old one
        rejects("challenge_mismatch", rp.finish_authentication, "s", auth.get(old, ORIGIN))

    def test_tampered_signature(self, rp, enrolled):
        auth, _ = enrolled
        opts = rp.start_authentication("s", b"user-alice")
        resp = auth.get(opts, ORIGIN)
        resp["signature"] = flip(resp["signature"], 100)
        rejects("bad_signature", rp.finish_authentication, "s", resp)

    def test_flags_upgraded_after_signing(self, rp):
        """A man in the middle sets UV to pass a 'verification required' policy."""
        auth = SoftAuthenticator(cose.ES256, attestation="none", user_verifying=False)
        register(rp, auth)
        opts = rp.start_authentication("s", b"user-alice", user_verification="required")
        resp = auth.get(opts, ORIGIN)
        resp["authenticatorData"] = flip(resp["authenticatorData"], 32, 0x04)
        rejects("bad_signature", rp.finish_authentication, "s", resp)

    def test_cloned_authenticator(self, rp, enrolled):
        auth, cred = enrolled
        login(rp, auth)
        login(rp, auth)                          # counter now 2
        auth.creds[cred.credential_id].counter = 0   # the clone starts from an old counter
        rejects("counter_regression", login, rp, auth)

    def test_credential_of_another_account(self, rp, enrolled):
        auth, cred = enrolled
        bob = SoftAuthenticator(cose.ES256, attestation="none")
        register(rp, bob, user=b"user-bob", session="b")
        opts = rp.start_authentication("s", b"user-bob")
        rejects("credential_not_allowed", rp.finish_authentication, "s",
                auth.get(opts, ORIGIN, credential_id=cred.credential_id))

    def test_user_handle_mismatch(self, rp, enrolled):
        auth, _ = enrolled
        opts = rp.start_authentication("s")
        rejects("wrong_user", rp.finish_authentication, "s",
                auth.get(opts, ORIGIN, user_handle=b"user-mallory"))

    def test_unknown_credential(self, rp):
        stranger = SoftAuthenticator(cose.ES256, attestation="none")
        stranger.create(rp.start_registration("x", b"z", "z"), ORIGIN)   # never submitted
        opts = rp.start_authentication("s")
        rejects("unknown_credential", rp.finish_authentication, "s", stranger.get(opts, ORIGIN))

    @pytest.mark.parametrize("field", ["rawId", "clientDataJSON", "authenticatorData", "signature"])
    def test_malformed_response(self, rp, enrolled, field):
        auth, _ = enrolled
        opts = rp.start_authentication("s")
        resp = auth.get(opts, ORIGIN)
        del resp[field]
        rejects("malformed_response", rp.finish_authentication, "s", resp)

    def test_create_response_at_get_endpoint(self, rp, enrolled):
        auth, _ = enrolled
        opts = rp.start_authentication("s", b"user-alice")
        rejects("wrong_type", rp.finish_authentication, "s",
                auth.get(opts, ORIGIN, type_="webauthn.create"))

    def test_phishing_origin(self, rp, enrolled):
        auth, _ = enrolled
        opts = rp.start_authentication("s", b"user-alice")
        rejects("origin_mismatch", rp.finish_authentication, "s",
                auth.get(opts, "https://login-example.test"))

    def test_rp_id_mismatch(self, rp, enrolled):
        auth, _ = enrolled
        opts = rp.start_authentication("s", b"user-alice")
        rejects("rp_id_mismatch", rp.finish_authentication, "s",
                auth.get(opts, ORIGIN, rp_id="example.test"))

    def test_at_flag_in_assertion(self, rp, enrolled):
        auth, _ = enrolled
        opts = rp.start_authentication("s", b"user-alice")
        rejects("bad_authenticator_data", rp.finish_authentication, "s",
                auth.get(opts, ORIGIN, flags=0x01 | 0x04 | 0x40))

    def test_backup_eligibility_cannot_change(self, rp, enrolled):
        auth, _ = enrolled
        opts = rp.start_authentication("s", b"user-alice")
        rejects("backup_eligibility_changed", rp.finish_authentication, "s",
                auth.get(opts, ORIGIN, flags=0x01 | 0x04 | 0x08))
