import pytest

from fido2rp import cose
from fido2rp.testing import SoftAuthenticator
from tests.conftest import AAGUID, login, register

ALGS = [cose.ES256, cose.EDDSA, cose.RS256, cose.MLDSA44, cose.MLDSA65, cose.MLDSA87]


@pytest.mark.parametrize("alg", ALGS, ids=lambda a: cose.ALG_NAMES[a])
@pytest.mark.parametrize("mode", ["none", "self"])
def test_register_and_login(rp, alg, mode):
    auth = SoftAuthenticator(alg, attestation=mode)
    cred = register(rp, auth)
    assert cred.alg == alg and cred.attestation == mode and not cred.attestation_trusted
    for expected in (1, 2, 3):
        assert login(rp, auth).sign_count == expected


@pytest.mark.parametrize("alg", ALGS, ids=lambda a: cose.ALG_NAMES[a])
def test_basic_attestation_trusted_through_pqca_chain(rp, vendor_pki, alg):
    """Credential of any algorithm, attested by a P-256 cert chaining to an ML-DSA-65 root."""
    auth = SoftAuthenticator(alg, aaguid=AAGUID, attestation="basic",
                             att_key=vendor_pki["key"], att_chain=vendor_pki["chain"])
    cred = register(rp, auth)
    assert cred.attestation == "basic" and cred.attestation_trusted
    assert login(rp, auth).sign_count == 1


def test_counterless_authenticator_allowed(rp):
    auth = SoftAuthenticator(cose.ES256, attestation="none", counter_step=0)
    register(rp, auth)
    assert login(rp, auth).sign_count == 0
    assert login(rp, auth).sign_count == 0


def test_discoverable_login_uses_user_handle(rp):
    auth = SoftAuthenticator(cose.MLDSA65, attestation="none")
    register(rp, auth)
    opts = rp.start_authentication("s2")           # no user given: passkey / usernameless
    cred = rp.finish_authentication("s2", auth.get(opts, "https://login.example.test"))
    assert cred.user_id == b"user-alice"
