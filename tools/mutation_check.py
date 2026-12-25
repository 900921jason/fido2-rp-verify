"""Mutation check: remove one security check at a time and confirm some test fails.
A mutant that survives means the test suite does not cover that check."""
import pathlib
import subprocess
import sys

MUTANTS = [
    ("server.py", 'if cd.get("type") != expected_type:', "if False:"),
    ("server.py", "if not isinstance(got, str) or not hmac.compare_digest(got.encode(), _b64url(ch.value).encode()):", "if False:"),
    ("server.py", 'if cd.get("origin") not in self.origins:', "if False:"),
    ("server.py", 'if cd.get("crossOrigin") is True and not self.allow_cross_origin:', "if False:"),
    ("server.py", "if auth.rp_id_hash != self.rp_id_hash:", "if False:"),
    ("server.py", "if not auth.user_present:", "if False:"),
    ("server.py", 'if ch.user_verification == "required" and not auth.user_verified:', "if False:"),
    ("server.py", "if self.clock() > ch.expires:", "if False:"),
    ("server.py", "if self.clock() > old.expires:", "if False:"),
    ("server.py", "        except Exception as e:", "        except ZeroDivisionError as e:"),
    ("server.py", "        if buf.read(1):", "        if False:"),
    ("server.py", "ch = self._challenges.pop(session, None)", "ch = self._challenges.get(session)"),
    ("server.py", "if alg not in self.algorithms:", "if False:"),
    ("server.py", "if cid in self.credentials:", "if False:"),
    ("server.py", "if self.require_trusted_attestation and not result.trusted:", "if False:"),
    ("server.py", "if ch.allow_credentials and cid not in ch.allow_credentials:", "if False:"),
    ("server.py", "if handle is not None and handle != cred.user_id:", "if False:"),
    ("server.py", "if auth.backup_eligible != cred.backup_eligible:", "if False:"),
    ("server.py", "if (auth.sign_count or cred.sign_count) and auth.sign_count <= cred.sign_count:", "if False:"),
    ("server.py", "        cose.verify(cred.alg, cred.public_key, response[\"signature\"],", "        (lambda *a: None)(cred.alg, cred.public_key, response[\"signature\"],"),
    ("attestation.py", "    cose.verify(alg, att_cert.public_key(), sig, signed)", "    pass"),
    ("attestation.py", "        cose.verify(alg, cred_key, sig, signed)", "        pass"),
    ("attestation.py", "    if not r.ok:", "    if False:"),
    ("attestation.py", "    _check_cert_requirements(att_cert, auth.credential.aaguid)", "    pass"),
    ("attestation.py", "        if alg != cred_alg:", "        if False:"),
    ("attestation.py", "        if att_stmt:", "        if False:"),
    ("authdata.py", "    if flags & BS and not flags & BE:", "    if False:"),
    ("authdata.py", "    if buf.tell() != len(raw):", "    if False:"),
    ("authdata.py", "        if not 1 <= id_len <= MAX_CREDENTIAL_ID:", "        if id_len == 0:"),
    ("authdata.py", "        if not 1 <= id_len <= MAX_CREDENTIAL_ID:", "        if id_len > MAX_CREDENTIAL_ID:"),
    ("cose.py", '_require(n_int.bit_length() >= 2048, "RSA modulus below 2048 bits")', "pass"),
]

root = pathlib.Path(__file__).resolve().parent.parent
killed = 0
for fname, old, new in MUTANTS:
    path = root / "fido2rp" / fname
    src = path.read_text()
    assert src.count(old) == 1, f"mutation target not unique/absent in {fname}: {old}"
    path.write_text(src.replace(old, new))
    try:
        r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider"],
                           cwd=root, capture_output=True, text=True)
    finally:
        path.write_text(src)
    status = "killed" if r.returncode != 0 else "SURVIVED"
    killed += r.returncode != 0
    print(f"{status:8}  {fname}: {old.strip()[:80]}")
print(f"\n{killed}/{len(MUTANTS)} mutants killed")
sys.exit(0 if killed == len(MUTANTS) else 1)
