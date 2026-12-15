"""fido2rp: server-side (relying party) verification for WebAuthn / FIDO2."""
__version__ = "0.1.0"


class VerificationError(Exception):
    """A registration or authentication response was rejected. `code` names the failed check."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail
