import pytest
from cryptography.hazmat.primitives.serialization import Encoding

from fido2rp import attestation, cose
from fido2rp.server import RelyingParty
from fido2rp.testing import SoftAuthenticator, generate
from pqca import algs
from pqca.ca import CertificateAuthority

RP_ID = "login.example.test"
ORIGIN = "https://login.example.test"
ALL_ALGS = (cose.MLDSA44, cose.MLDSA65, cose.MLDSA87, cose.ES256, cose.EDDSA, cose.RS256)
AAGUID = bytes.fromhex("9f77e279a6e24d58b70031e5943c6a98")


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


@pytest.fixture(scope="session")
def vendor_pki(tmp_path_factory):
    """An authenticator vendor's attestation PKI, built with pq-mini-ca (project 1):
    ML-DSA-65 root -> P-256 attestation CA -> per-model attestation certificate."""
    d = tmp_path_factory.mktemp("vendor")
    root = CertificateAuthority.create_root(d / "root", "Demo Vendor Attestation Root", "mldsa65")
    sub = root.create_intermediate(d / "sub", "Demo Vendor Attestation CA", "p256")
    att_key = generate(cose.ES256)
    cert = sub.issue(att_key.public_key(), "fido-attestation", "Demo Key Series 1",
                     aaguid=AAGUID, org="Demo Vendor", country="TW", days=365)
    chain = [cert.public_bytes(Encoding.DER), sub.cert.public_bytes(Encoding.DER)]
    return {"root": root, "sub": sub, "key": att_key, "chain": chain, "cert": cert}


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def metadata(vendor_pki):
    m = attestation.Metadata()
    m.add(AAGUID, vendor_pki["root"].cert)
    return m


@pytest.fixture
def rp(metadata, clock):
    return RelyingParty(RP_ID, [ORIGIN], metadata=metadata, clock=clock, algorithms=ALL_ALGS)


@pytest.fixture
def authenticator(vendor_pki):
    return SoftAuthenticator(cose.ES256, aaguid=AAGUID, attestation="basic",
                             att_key=vendor_pki["key"], att_chain=vendor_pki["chain"])


def register(rp, auth, user=b"user-alice", session="s1", **kw):
    opts = rp.start_registration(session, user, "alice")
    return rp.finish_registration(session, auth.create(opts, ORIGIN, **kw))


def login(rp, auth, user=b"user-alice", session="s1", **kw):
    opts = rp.start_authentication(session, user)
    return rp.finish_authentication(session, auth.get(opts, ORIGIN, **kw))
