"""Interop / differential check against Yubico's python-fido2 server (an independent RP library).

The same response bytes, for the same challenge, are verified by fido2rp and by
fido2.server.Fido2Server. Valid responses must pass both; tampered ones must fail both.
Cases where the two libraries deliberately differ are listed separately with the reason.
Usage: python tools/interop.py [--out results/interop.md]
"""
from __future__ import annotations

import argparse
import sys
from importlib.metadata import version
from pathlib import Path

import cbor2
from fido2.attestation import Attestation
from fido2.server import Fido2Server
from fido2.webauthn import (AuthenticationResponse, PublicKeyCredentialRpEntity,
                            PublicKeyCredentialUserEntity, RegistrationResponse)

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from fido2rp import VerificationError, cose  # noqa: E402
from fido2rp.server import RelyingParty  # noqa: E402
from fido2rp.testing import SoftAuthenticator, b64url  # noqa: E402

RP_ID, ORIGIN = "login.example.test", "https://login.example.test"
ALGS = [cose.ES256, cose.EDDSA, cose.RS256, cose.MLDSA44, cose.MLDSA65, cose.MLDSA87]


def reg_json(r):
    return {"id": r["id"], "rawId": b64url(r["rawId"]), "type": "public-key",
            "response": {"clientDataJSON": b64url(r["clientDataJSON"]),
                         "attestationObject": b64url(r["attestationObject"])}}


def auth_json(r):
    return {"id": r["id"], "rawId": b64url(r["rawId"]), "type": "public-key",
            "response": {"clientDataJSON": b64url(r["clientDataJSON"]),
                         "authenticatorData": b64url(r["authenticatorData"]),
                         "signature": b64url(r["signature"]),
                         "userHandle": b64url(r["userHandle"])}}


def flip(b, i, m=1):
    a = bytearray(b)
    a[i] ^= m
    return bytes(a)


def edit_att(r, **ch):
    att = cbor2.loads(r["attestationObject"])
    for k, f in ch.items():
        att[k] = f(att[k])
    return {**r, "attestationObject": cbor2.dumps(att)}


REG_MUTATIONS = {
    "valid": lambda r: r,
    "attestation signature flipped": lambda r: edit_att(r, attStmt=lambda s: {**s, "sig": flip(s["sig"], 5)}) if r["_fmt"] != "none" else None,
    "authData signCount changed": lambda r: edit_att(r, authData=lambda a: flip(a, 36)) if r["_fmt"] != "none" else None,
    "rpIdHash changed": lambda r: edit_att(r, authData=lambda a: flip(a, 0)),
    "UP flag cleared": lambda r: edit_att(r, authData=lambda a: flip(a, 32, 0x01)),
    "challenge changed": lambda r: {**r, "clientDataJSON": r["clientDataJSON"].replace(b'"challenge":"', b'"challenge":"A')},
    "origin changed": lambda r: {**r, "clientDataJSON": r["clientDataJSON"].replace(ORIGIN.encode(), b"https://evil.test")},
    "type is webauthn.get": lambda r: {**r, "clientDataJSON": r["clientDataJSON"].replace(b"webauthn.create", b"webauthn.get")},
}

AUTH_MUTATIONS = {
    "valid": lambda r: r,
    "signature flipped": lambda r: {**r, "signature": flip(r["signature"], 7)},
    "authenticatorData flag flipped": lambda r: {**r, "authenticatorData": flip(r["authenticatorData"], 32, 0x04)},
    "rpIdHash changed": lambda r: {**r, "authenticatorData": flip(r["authenticatorData"], 0)},
    "challenge changed": lambda r: {**r, "clientDataJSON": r["clientDataJSON"].replace(b'"challenge":"', b'"challenge":"A')},
    "origin changed": lambda r: {**r, "clientDataJSON": r["clientDataJSON"].replace(ORIGIN.encode(), b"https://evil.test")},
    "type is webauthn.create": lambda r: {**r, "clientDataJSON": r["clientDataJSON"].replace(b"webauthn.get", b"webauthn.create")},
}


def check_attestation_signature(attestation_object, client_data_hash):
    """python-fido2's own per-format verifier (signature checks; no trust decision)."""
    Attestation.for_type(attestation_object.fmt)().verify(
        attestation_object.att_stmt, attestation_object.auth_data, client_data_hash)


CONFIGS = {
    "defaults": {},
    "attestation checked": {"attestation": "direct",
                            "verify_attestation": check_attestation_signature},
}


def run(config):
    rows, agree, total = [], 0, 0
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        yubico = Fido2Server(PublicKeyCredentialRpEntity(id=RP_ID, name="demo"), **CONFIGS[config])
    user = PublicKeyCredentialUserEntity(id=b"user-alice", name="alice", display_name="alice")
    for alg in ALGS:
        for mode in ("none", "self"):
            label = f"{cose.ALG_NAMES[alg]} / {mode}"
            auth = SoftAuthenticator(alg, attestation=mode)
            mine = RelyingParty(RP_ID, [ORIGIN], algorithms=ALGS)
            # Registration: one genuine response, verified as-is and mutated.
            opts = mine.start_registration("probe", b"user-alice", "alice")
            base = auth.create(opts, ORIGIN)
            base["_fmt"] = mode
            registered = None
            for name, mutate in REG_MUTATIONS.items():
                r = mutate(dict(base))
                if r is None:
                    continue
                r.pop("_fmt", None)
                mine.start_registration("s", b"user-alice", "alice")
                mine._challenges["s"].value = opts["challenge"]
                try:
                    cred = mine.finish_registration("s", r)
                    ours = "accept"
                except VerificationError as e:
                    ours, cred = f"reject ({e.code})", None
                _, state = yubico.register_begin(user, challenge=opts["challenge"])
                try:
                    ydata = yubico.register_complete(state, RegistrationResponse.from_dict(reg_json(r)))
                    theirs = "accept"
                except Exception as e:  # noqa: BLE001
                    theirs, ydata = f"reject ({type(e).__name__})", None
                ok = ours.split()[0] == theirs.split()[0]
                agree += ok
                total += 1
                rows.append((label, "register", name, ours, theirs, ok))
                if name == "valid":
                    registered = (cred, ydata.credential_data if ydata else None)
                    mine.credentials.pop(base["rawId"], None)
            # Authentication with the credential registered above.
            mine.credentials[registered[0].credential_id] = registered[0]
            aopts = mine.start_authentication("probe", b"user-alice")
            abase = auth.get(aopts, ORIGIN)
            for name, mutate in AUTH_MUTATIONS.items():
                r = mutate(dict(abase))
                registered[0].sign_count = 0
                mine.start_authentication("s", b"user-alice")
                mine._challenges["s"].value = aopts["challenge"]
                try:
                    mine.finish_authentication("s", r)
                    ours = "accept"
                except VerificationError as e:
                    ours = f"reject ({e.code})"
                _, state = yubico.authenticate_begin([registered[1]], challenge=aopts["challenge"])
                try:
                    yubico.authenticate_complete(state, [registered[1]],
                                                 AuthenticationResponse.from_dict(auth_json(r)))
                    theirs = "accept"
                except Exception as e:  # noqa: BLE001
                    theirs = f"reject ({type(e).__name__})"
                ok = ours.split()[0] == theirs.split()[0]
                agree += ok
                total += 1
                rows.append((label, "login", name, ours, theirs, ok))
    return rows, agree, total


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="results/interop.md")
    a = ap.parse_args(argv)
    lines = [f"# Interop: fido2rp vs Yubico python-fido2 {version('fido2')} (Fido2Server)", "",
             "The same response bytes, for the same challenge, are given to both servers.", "",
             "python-fido2 verifies the attestation statement only when the application passes an",
             "`attestation` preference and a `verify_attestation` callback; by default it skips it",
             "(`_ignore_attestation` in fido2/server.py). fido2rp always verifies it. Both",
             "configurations are shown.", ""]
    rc = 0
    for config in CONFIGS:
        rows, agree, total = run(config)
        lines += [f"## python-fido2 {config}: {agree}/{total} same verdict", "",
                  "| credential / attestation | ceremony | response | fido2rp | python-fido2 | same |",
                  "|---|---|---|---|---|---|"]
        lines += [f"| {r[0]} | {r[1]} | {r[2]} | {r[3]} | {r[4]} | {'✔' if r[5] else '✘'} |"
                  for r in rows]
        lines.append("")
        print(f"python-fido2 {config}: {agree}/{total} same verdict")
        for r in rows:
            if not r[5]:
                print("  DIFF:", r)
        if config != "defaults" and agree != total:
            rc = 1
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text("\n".join(lines) + "\n")
    return rc


if __name__ == "__main__":
    sys.exit(main())
