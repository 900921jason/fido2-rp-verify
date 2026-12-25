# fido2-rp-verify

Server-side (relying party) verification for WebAuthn / FIDO2 passkeys, written from the
WebAuthn Level 3 registration (§7.1) and authentication (§7.2) steps — with post-quantum
ML-DSA credentials, and packed attestation chains validated by the RFC 5280 validator from
the companion project [pq-mini-ca](https://github.com/900921jason/pq-mini-ca).

## Results

| | |
|---|---|
| Tests | **83 passing**: 20 ceremony tests (6 algorithms × none/self/basic attestation) and **63 attack tests**, nearly all asserting the exact reason for rejection |
| Mutation check | **31/31** security checks: removing any one of them makes a test fail — [results/mutation.txt](results/mutation.txt) |
| Interop vs Yubico python-fido2 2.3.0 | **168/168** same verdict on identical responses (valid and tampered, all 6 algorithms) when python-fido2 verifies attestation; 156/168 with its defaults, which skip attestation — [results/interop.md](results/interop.md) |
| Post-quantum | ML-DSA-44/65/87 credentials (COSE alg −48/−49/−50, key type AKP) accepted by python-fido2 as well — an independent check of the key encoding |

## What is verified

**Registration** — challenge is single-use (consumed even when the response fails) and
expires; `clientDataJSON` type, challenge (constant-time compare), exact origin match,
cross-origin iframes refused by default; `rpIdHash`; UP, and UV when required; BE/BS
consistency; credential algorithm in the offered list; COSE key sanity (point on curve, RSA ≥
2048 bits, key type matches algorithm); credential ID of 1 to 1023 bytes and **not already registered
to anyone** (prevents hijacking a victim's credential ID); attestation:

- `none` (statement must be empty), `packed` self attestation (alg must equal the credential's)
- `packed` basic attestation: signature by the attestation certificate, the certificate
  requirements of §8.2.1 (subject C/O/OU="Authenticator Attestation"/CN, not a CA, non-critical
  AAGUID extension equal to the authenticator's AAGUID), then the chain validated with
  `pqca.validate` against roots registered per AAGUID (the role of FIDO Metadata Service)
- any other format is refused instead of accepted unchecked

Malformed input (wrong types, missing fields, damaged certificates, endless nesting) is always a
`VerificationError`, so the caller has a single exception to handle.

**Authentication** — credential in `allowCredentials`, owned by the expected account, and
`userHandle` consistent with it; client data and flags as above; signature over
`authenticatorData ‖ SHA-256(clientDataJSON)`; **signature counter regression rejected**
(cloned authenticator); backup eligibility may not change.

## Attack suite (tests/test_attacks.py)

Replayed registration and assertion · expired challenge · challenge from another session ·
failed attempt burns the challenge · phishing origins (look-alike domain, http, other port,
other site) · cross-origin iframe · rpId of another site · UP cleared · UV required but absent ·
algorithm not offered · `webauthn.get` response at the create endpoint and vice versa ·
attestation signature tampered (basic and self, ES256 and ML-DSA-65) · authData changed after
attestation · attestation from an unknown vendor root · AAGUID mismatch · attestation cert is a
CA · attestation alg ≠ cert key · self attestation alg ≠ credential alg · `none` with a
statement · unsupported format · trusted-attestation policy · credential ID hijack · attested
data without AT flag · BS without BE · trailing bytes · public key not on the curve · 1024-bit
RSA · oversized or empty credential ID · malformed responses · every byte of the attestation
certificate damaged in turn · trailing bytes after the attestation object · abandoned ceremonies · assertion signature tampered · UV flag set by a man in the
middle · cloned authenticator · another account's credential · userHandle mismatch · unknown
credential · rpId mismatch · AT flag in an assertion · backup eligibility changed.

## Findings while building it

- **A gap in my own tests**: the mutation check showed that deleting the self-attestation
  signature check left every test green — no test sent a tampered self attestation. Added
  (`test_tampered_self_attestation_signature`).
- **Dead code**: the server's "AT flag in an assertion" check could never trigger because the
  parser already rejects that input; the mutation check showed it, so it was removed.
- **Library defaults matter**: python-fido2's `Fido2Server` does not verify attestation
  statements unless the application asks for it (`verify_attestation` defaults to
  `_ignore_attestation`), and it accepts cross-origin responses by default (it warns that 3.0
  will deny them). fido2rp verifies attestation and refuses cross-origin by default.

## Limits

Tested with a software authenticator (`fido2rp/testing.py`) that produces real signatures
in the exact browser response format — not yet with a browser and hardware keys. No `tpm`,
`android-key`, `apple` or `fido-u2f` attestation; no FIDO MDS download; storage is in memory.
The ML-DSA COSE identifiers come from draft-ietf-cose-dilithium and may still change.

## Usage

```bash
# pq-mini-ca must be cloned next to this repo: requirements.txt installs it from ../pq-mini-ca
git clone https://github.com/900921jason/pq-mini-ca ../pq-mini-ca
uv venv -p 3.13 .venv && uv pip install -p .venv -r requirements.txt
.venv/bin/python -m pytest -q           # 83 tests
.venv/bin/python tools/mutation_check.py
.venv/bin/python tools/interop.py       # needs python-fido2
```

```python
from fido2rp.server import RelyingParty
rp = RelyingParty("login.example.test", ["https://login.example.test"])
options = rp.start_registration(session_id, user_id, "alice")   # send to navigator.credentials.create
credential = rp.finish_registration(session_id, browser_response)
```
