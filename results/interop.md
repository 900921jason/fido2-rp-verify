# Interop: fido2rp vs Yubico python-fido2 2.3.0 (Fido2Server)

The same response bytes, for the same challenge, are given to both servers.

python-fido2 verifies the attestation statement only when the application passes an
`attestation` preference and a `verify_attestation` callback; by default it skips it
(`_ignore_attestation` in fido2/server.py). fido2rp always verifies it. Both
configurations are shown.

## python-fido2 defaults: 156/168 same verdict

| credential / attestation | ceremony | response | fido2rp | python-fido2 | same |
|---|---|---|---|---|---|
| ES256 / none | register | valid | accept | accept | ✔ |
| ES256 / none | register | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| ES256 / none | register | UP flag cleared | reject (user_not_present) | reject (ValueError) | ✔ |
| ES256 / none | register | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| ES256 / none | register | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| ES256 / none | register | type is webauthn.get | reject (wrong_type) | reject (ValueError) | ✔ |
| ES256 / none | login | valid | accept | accept | ✔ |
| ES256 / none | login | signature flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| ES256 / none | login | authenticatorData flag flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| ES256 / none | login | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| ES256 / none | login | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| ES256 / none | login | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| ES256 / none | login | type is webauthn.create | reject (wrong_type) | reject (ValueError) | ✔ |
| ES256 / self | register | valid | accept | accept | ✔ |
| ES256 / self | register | attestation signature flipped | reject (bad_signature) | accept | ✘ |
| ES256 / self | register | authData signCount changed | reject (bad_signature) | accept | ✘ |
| ES256 / self | register | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| ES256 / self | register | UP flag cleared | reject (user_not_present) | reject (ValueError) | ✔ |
| ES256 / self | register | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| ES256 / self | register | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| ES256 / self | register | type is webauthn.get | reject (wrong_type) | reject (ValueError) | ✔ |
| ES256 / self | login | valid | accept | accept | ✔ |
| ES256 / self | login | signature flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| ES256 / self | login | authenticatorData flag flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| ES256 / self | login | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| ES256 / self | login | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| ES256 / self | login | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| ES256 / self | login | type is webauthn.create | reject (wrong_type) | reject (ValueError) | ✔ |
| EdDSA / none | register | valid | accept | accept | ✔ |
| EdDSA / none | register | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| EdDSA / none | register | UP flag cleared | reject (user_not_present) | reject (ValueError) | ✔ |
| EdDSA / none | register | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| EdDSA / none | register | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| EdDSA / none | register | type is webauthn.get | reject (wrong_type) | reject (ValueError) | ✔ |
| EdDSA / none | login | valid | accept | accept | ✔ |
| EdDSA / none | login | signature flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| EdDSA / none | login | authenticatorData flag flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| EdDSA / none | login | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| EdDSA / none | login | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| EdDSA / none | login | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| EdDSA / none | login | type is webauthn.create | reject (wrong_type) | reject (ValueError) | ✔ |
| EdDSA / self | register | valid | accept | accept | ✔ |
| EdDSA / self | register | attestation signature flipped | reject (bad_signature) | accept | ✘ |
| EdDSA / self | register | authData signCount changed | reject (bad_signature) | accept | ✘ |
| EdDSA / self | register | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| EdDSA / self | register | UP flag cleared | reject (user_not_present) | reject (ValueError) | ✔ |
| EdDSA / self | register | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| EdDSA / self | register | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| EdDSA / self | register | type is webauthn.get | reject (wrong_type) | reject (ValueError) | ✔ |
| EdDSA / self | login | valid | accept | accept | ✔ |
| EdDSA / self | login | signature flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| EdDSA / self | login | authenticatorData flag flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| EdDSA / self | login | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| EdDSA / self | login | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| EdDSA / self | login | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| EdDSA / self | login | type is webauthn.create | reject (wrong_type) | reject (ValueError) | ✔ |
| RS256 / none | register | valid | accept | accept | ✔ |
| RS256 / none | register | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| RS256 / none | register | UP flag cleared | reject (user_not_present) | reject (ValueError) | ✔ |
| RS256 / none | register | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| RS256 / none | register | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| RS256 / none | register | type is webauthn.get | reject (wrong_type) | reject (ValueError) | ✔ |
| RS256 / none | login | valid | accept | accept | ✔ |
| RS256 / none | login | signature flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| RS256 / none | login | authenticatorData flag flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| RS256 / none | login | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| RS256 / none | login | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| RS256 / none | login | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| RS256 / none | login | type is webauthn.create | reject (wrong_type) | reject (ValueError) | ✔ |
| RS256 / self | register | valid | accept | accept | ✔ |
| RS256 / self | register | attestation signature flipped | reject (bad_signature) | accept | ✘ |
| RS256 / self | register | authData signCount changed | reject (bad_signature) | accept | ✘ |
| RS256 / self | register | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| RS256 / self | register | UP flag cleared | reject (user_not_present) | reject (ValueError) | ✔ |
| RS256 / self | register | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| RS256 / self | register | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| RS256 / self | register | type is webauthn.get | reject (wrong_type) | reject (ValueError) | ✔ |
| RS256 / self | login | valid | accept | accept | ✔ |
| RS256 / self | login | signature flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| RS256 / self | login | authenticatorData flag flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| RS256 / self | login | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| RS256 / self | login | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| RS256 / self | login | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| RS256 / self | login | type is webauthn.create | reject (wrong_type) | reject (ValueError) | ✔ |
| ML-DSA-44 / none | register | valid | accept | accept | ✔ |
| ML-DSA-44 / none | register | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-44 / none | register | UP flag cleared | reject (user_not_present) | reject (ValueError) | ✔ |
| ML-DSA-44 / none | register | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-44 / none | register | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-44 / none | register | type is webauthn.get | reject (wrong_type) | reject (ValueError) | ✔ |
| ML-DSA-44 / none | login | valid | accept | accept | ✔ |
| ML-DSA-44 / none | login | signature flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| ML-DSA-44 / none | login | authenticatorData flag flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| ML-DSA-44 / none | login | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-44 / none | login | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-44 / none | login | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-44 / none | login | type is webauthn.create | reject (wrong_type) | reject (ValueError) | ✔ |
| ML-DSA-44 / self | register | valid | accept | accept | ✔ |
| ML-DSA-44 / self | register | attestation signature flipped | reject (bad_signature) | accept | ✘ |
| ML-DSA-44 / self | register | authData signCount changed | reject (bad_signature) | accept | ✘ |
| ML-DSA-44 / self | register | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-44 / self | register | UP flag cleared | reject (user_not_present) | reject (ValueError) | ✔ |
| ML-DSA-44 / self | register | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-44 / self | register | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-44 / self | register | type is webauthn.get | reject (wrong_type) | reject (ValueError) | ✔ |
| ML-DSA-44 / self | login | valid | accept | accept | ✔ |
| ML-DSA-44 / self | login | signature flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| ML-DSA-44 / self | login | authenticatorData flag flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| ML-DSA-44 / self | login | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-44 / self | login | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-44 / self | login | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-44 / self | login | type is webauthn.create | reject (wrong_type) | reject (ValueError) | ✔ |
| ML-DSA-65 / none | register | valid | accept | accept | ✔ |
| ML-DSA-65 / none | register | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-65 / none | register | UP flag cleared | reject (user_not_present) | reject (ValueError) | ✔ |
| ML-DSA-65 / none | register | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-65 / none | register | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-65 / none | register | type is webauthn.get | reject (wrong_type) | reject (ValueError) | ✔ |
| ML-DSA-65 / none | login | valid | accept | accept | ✔ |
| ML-DSA-65 / none | login | signature flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| ML-DSA-65 / none | login | authenticatorData flag flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| ML-DSA-65 / none | login | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-65 / none | login | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-65 / none | login | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-65 / none | login | type is webauthn.create | reject (wrong_type) | reject (ValueError) | ✔ |
| ML-DSA-65 / self | register | valid | accept | accept | ✔ |
| ML-DSA-65 / self | register | attestation signature flipped | reject (bad_signature) | accept | ✘ |
| ML-DSA-65 / self | register | authData signCount changed | reject (bad_signature) | accept | ✘ |
| ML-DSA-65 / self | register | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-65 / self | register | UP flag cleared | reject (user_not_present) | reject (ValueError) | ✔ |
| ML-DSA-65 / self | register | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-65 / self | register | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-65 / self | register | type is webauthn.get | reject (wrong_type) | reject (ValueError) | ✔ |
| ML-DSA-65 / self | login | valid | accept | accept | ✔ |
| ML-DSA-65 / self | login | signature flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| ML-DSA-65 / self | login | authenticatorData flag flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| ML-DSA-65 / self | login | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-65 / self | login | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-65 / self | login | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-65 / self | login | type is webauthn.create | reject (wrong_type) | reject (ValueError) | ✔ |
| ML-DSA-87 / none | register | valid | accept | accept | ✔ |
| ML-DSA-87 / none | register | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-87 / none | register | UP flag cleared | reject (user_not_present) | reject (ValueError) | ✔ |
| ML-DSA-87 / none | register | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-87 / none | register | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-87 / none | register | type is webauthn.get | reject (wrong_type) | reject (ValueError) | ✔ |
| ML-DSA-87 / none | login | valid | accept | accept | ✔ |
| ML-DSA-87 / none | login | signature flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| ML-DSA-87 / none | login | authenticatorData flag flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| ML-DSA-87 / none | login | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-87 / none | login | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-87 / none | login | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-87 / none | login | type is webauthn.create | reject (wrong_type) | reject (ValueError) | ✔ |
| ML-DSA-87 / self | register | valid | accept | accept | ✔ |
| ML-DSA-87 / self | register | attestation signature flipped | reject (bad_signature) | accept | ✘ |
| ML-DSA-87 / self | register | authData signCount changed | reject (bad_signature) | accept | ✘ |
| ML-DSA-87 / self | register | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-87 / self | register | UP flag cleared | reject (user_not_present) | reject (ValueError) | ✔ |
| ML-DSA-87 / self | register | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-87 / self | register | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-87 / self | register | type is webauthn.get | reject (wrong_type) | reject (ValueError) | ✔ |
| ML-DSA-87 / self | login | valid | accept | accept | ✔ |
| ML-DSA-87 / self | login | signature flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| ML-DSA-87 / self | login | authenticatorData flag flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| ML-DSA-87 / self | login | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-87 / self | login | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-87 / self | login | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-87 / self | login | type is webauthn.create | reject (wrong_type) | reject (ValueError) | ✔ |

## python-fido2 attestation checked: 168/168 same verdict

| credential / attestation | ceremony | response | fido2rp | python-fido2 | same |
|---|---|---|---|---|---|
| ES256 / none | register | valid | accept | accept | ✔ |
| ES256 / none | register | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| ES256 / none | register | UP flag cleared | reject (user_not_present) | reject (ValueError) | ✔ |
| ES256 / none | register | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| ES256 / none | register | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| ES256 / none | register | type is webauthn.get | reject (wrong_type) | reject (ValueError) | ✔ |
| ES256 / none | login | valid | accept | accept | ✔ |
| ES256 / none | login | signature flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| ES256 / none | login | authenticatorData flag flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| ES256 / none | login | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| ES256 / none | login | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| ES256 / none | login | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| ES256 / none | login | type is webauthn.create | reject (wrong_type) | reject (ValueError) | ✔ |
| ES256 / self | register | valid | accept | accept | ✔ |
| ES256 / self | register | attestation signature flipped | reject (bad_signature) | reject (InvalidSignature) | ✔ |
| ES256 / self | register | authData signCount changed | reject (bad_signature) | reject (InvalidSignature) | ✔ |
| ES256 / self | register | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| ES256 / self | register | UP flag cleared | reject (user_not_present) | reject (ValueError) | ✔ |
| ES256 / self | register | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| ES256 / self | register | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| ES256 / self | register | type is webauthn.get | reject (wrong_type) | reject (ValueError) | ✔ |
| ES256 / self | login | valid | accept | accept | ✔ |
| ES256 / self | login | signature flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| ES256 / self | login | authenticatorData flag flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| ES256 / self | login | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| ES256 / self | login | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| ES256 / self | login | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| ES256 / self | login | type is webauthn.create | reject (wrong_type) | reject (ValueError) | ✔ |
| EdDSA / none | register | valid | accept | accept | ✔ |
| EdDSA / none | register | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| EdDSA / none | register | UP flag cleared | reject (user_not_present) | reject (ValueError) | ✔ |
| EdDSA / none | register | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| EdDSA / none | register | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| EdDSA / none | register | type is webauthn.get | reject (wrong_type) | reject (ValueError) | ✔ |
| EdDSA / none | login | valid | accept | accept | ✔ |
| EdDSA / none | login | signature flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| EdDSA / none | login | authenticatorData flag flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| EdDSA / none | login | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| EdDSA / none | login | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| EdDSA / none | login | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| EdDSA / none | login | type is webauthn.create | reject (wrong_type) | reject (ValueError) | ✔ |
| EdDSA / self | register | valid | accept | accept | ✔ |
| EdDSA / self | register | attestation signature flipped | reject (bad_signature) | reject (InvalidSignature) | ✔ |
| EdDSA / self | register | authData signCount changed | reject (bad_signature) | reject (InvalidSignature) | ✔ |
| EdDSA / self | register | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| EdDSA / self | register | UP flag cleared | reject (user_not_present) | reject (ValueError) | ✔ |
| EdDSA / self | register | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| EdDSA / self | register | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| EdDSA / self | register | type is webauthn.get | reject (wrong_type) | reject (ValueError) | ✔ |
| EdDSA / self | login | valid | accept | accept | ✔ |
| EdDSA / self | login | signature flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| EdDSA / self | login | authenticatorData flag flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| EdDSA / self | login | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| EdDSA / self | login | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| EdDSA / self | login | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| EdDSA / self | login | type is webauthn.create | reject (wrong_type) | reject (ValueError) | ✔ |
| RS256 / none | register | valid | accept | accept | ✔ |
| RS256 / none | register | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| RS256 / none | register | UP flag cleared | reject (user_not_present) | reject (ValueError) | ✔ |
| RS256 / none | register | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| RS256 / none | register | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| RS256 / none | register | type is webauthn.get | reject (wrong_type) | reject (ValueError) | ✔ |
| RS256 / none | login | valid | accept | accept | ✔ |
| RS256 / none | login | signature flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| RS256 / none | login | authenticatorData flag flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| RS256 / none | login | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| RS256 / none | login | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| RS256 / none | login | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| RS256 / none | login | type is webauthn.create | reject (wrong_type) | reject (ValueError) | ✔ |
| RS256 / self | register | valid | accept | accept | ✔ |
| RS256 / self | register | attestation signature flipped | reject (bad_signature) | reject (InvalidSignature) | ✔ |
| RS256 / self | register | authData signCount changed | reject (bad_signature) | reject (InvalidSignature) | ✔ |
| RS256 / self | register | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| RS256 / self | register | UP flag cleared | reject (user_not_present) | reject (ValueError) | ✔ |
| RS256 / self | register | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| RS256 / self | register | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| RS256 / self | register | type is webauthn.get | reject (wrong_type) | reject (ValueError) | ✔ |
| RS256 / self | login | valid | accept | accept | ✔ |
| RS256 / self | login | signature flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| RS256 / self | login | authenticatorData flag flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| RS256 / self | login | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| RS256 / self | login | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| RS256 / self | login | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| RS256 / self | login | type is webauthn.create | reject (wrong_type) | reject (ValueError) | ✔ |
| ML-DSA-44 / none | register | valid | accept | accept | ✔ |
| ML-DSA-44 / none | register | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-44 / none | register | UP flag cleared | reject (user_not_present) | reject (ValueError) | ✔ |
| ML-DSA-44 / none | register | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-44 / none | register | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-44 / none | register | type is webauthn.get | reject (wrong_type) | reject (ValueError) | ✔ |
| ML-DSA-44 / none | login | valid | accept | accept | ✔ |
| ML-DSA-44 / none | login | signature flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| ML-DSA-44 / none | login | authenticatorData flag flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| ML-DSA-44 / none | login | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-44 / none | login | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-44 / none | login | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-44 / none | login | type is webauthn.create | reject (wrong_type) | reject (ValueError) | ✔ |
| ML-DSA-44 / self | register | valid | accept | accept | ✔ |
| ML-DSA-44 / self | register | attestation signature flipped | reject (bad_signature) | reject (InvalidSignature) | ✔ |
| ML-DSA-44 / self | register | authData signCount changed | reject (bad_signature) | reject (InvalidSignature) | ✔ |
| ML-DSA-44 / self | register | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-44 / self | register | UP flag cleared | reject (user_not_present) | reject (ValueError) | ✔ |
| ML-DSA-44 / self | register | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-44 / self | register | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-44 / self | register | type is webauthn.get | reject (wrong_type) | reject (ValueError) | ✔ |
| ML-DSA-44 / self | login | valid | accept | accept | ✔ |
| ML-DSA-44 / self | login | signature flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| ML-DSA-44 / self | login | authenticatorData flag flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| ML-DSA-44 / self | login | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-44 / self | login | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-44 / self | login | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-44 / self | login | type is webauthn.create | reject (wrong_type) | reject (ValueError) | ✔ |
| ML-DSA-65 / none | register | valid | accept | accept | ✔ |
| ML-DSA-65 / none | register | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-65 / none | register | UP flag cleared | reject (user_not_present) | reject (ValueError) | ✔ |
| ML-DSA-65 / none | register | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-65 / none | register | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-65 / none | register | type is webauthn.get | reject (wrong_type) | reject (ValueError) | ✔ |
| ML-DSA-65 / none | login | valid | accept | accept | ✔ |
| ML-DSA-65 / none | login | signature flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| ML-DSA-65 / none | login | authenticatorData flag flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| ML-DSA-65 / none | login | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-65 / none | login | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-65 / none | login | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-65 / none | login | type is webauthn.create | reject (wrong_type) | reject (ValueError) | ✔ |
| ML-DSA-65 / self | register | valid | accept | accept | ✔ |
| ML-DSA-65 / self | register | attestation signature flipped | reject (bad_signature) | reject (InvalidSignature) | ✔ |
| ML-DSA-65 / self | register | authData signCount changed | reject (bad_signature) | reject (InvalidSignature) | ✔ |
| ML-DSA-65 / self | register | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-65 / self | register | UP flag cleared | reject (user_not_present) | reject (ValueError) | ✔ |
| ML-DSA-65 / self | register | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-65 / self | register | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-65 / self | register | type is webauthn.get | reject (wrong_type) | reject (ValueError) | ✔ |
| ML-DSA-65 / self | login | valid | accept | accept | ✔ |
| ML-DSA-65 / self | login | signature flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| ML-DSA-65 / self | login | authenticatorData flag flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| ML-DSA-65 / self | login | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-65 / self | login | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-65 / self | login | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-65 / self | login | type is webauthn.create | reject (wrong_type) | reject (ValueError) | ✔ |
| ML-DSA-87 / none | register | valid | accept | accept | ✔ |
| ML-DSA-87 / none | register | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-87 / none | register | UP flag cleared | reject (user_not_present) | reject (ValueError) | ✔ |
| ML-DSA-87 / none | register | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-87 / none | register | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-87 / none | register | type is webauthn.get | reject (wrong_type) | reject (ValueError) | ✔ |
| ML-DSA-87 / none | login | valid | accept | accept | ✔ |
| ML-DSA-87 / none | login | signature flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| ML-DSA-87 / none | login | authenticatorData flag flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| ML-DSA-87 / none | login | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-87 / none | login | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-87 / none | login | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-87 / none | login | type is webauthn.create | reject (wrong_type) | reject (ValueError) | ✔ |
| ML-DSA-87 / self | register | valid | accept | accept | ✔ |
| ML-DSA-87 / self | register | attestation signature flipped | reject (bad_signature) | reject (InvalidSignature) | ✔ |
| ML-DSA-87 / self | register | authData signCount changed | reject (bad_signature) | reject (InvalidSignature) | ✔ |
| ML-DSA-87 / self | register | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-87 / self | register | UP flag cleared | reject (user_not_present) | reject (ValueError) | ✔ |
| ML-DSA-87 / self | register | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-87 / self | register | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-87 / self | register | type is webauthn.get | reject (wrong_type) | reject (ValueError) | ✔ |
| ML-DSA-87 / self | login | valid | accept | accept | ✔ |
| ML-DSA-87 / self | login | signature flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| ML-DSA-87 / self | login | authenticatorData flag flipped | reject (bad_signature) | reject (ValueError) | ✔ |
| ML-DSA-87 / self | login | rpIdHash changed | reject (rp_id_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-87 / self | login | challenge changed | reject (challenge_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-87 / self | login | origin changed | reject (origin_mismatch) | reject (ValueError) | ✔ |
| ML-DSA-87 / self | login | type is webauthn.create | reject (wrong_type) | reject (ValueError) | ✔ |

