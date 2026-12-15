"""
Two-factor authentication (TOTP, RFC 6238) and secret protection.

- TOTP secrets are encrypted at rest with AES-256-GCM. Key: TOTP_ENC_KEY,
  32 random bytes, base64 encoded. Keep it in the host's secret store, never in the database.
- A code is accepted once. The last accepted time step is stored, which blocks replay within the window.
- Symmetric AES-256 is considered adequate against quantum attacks (Grover halves the key strength to 128 bits).
"""

import base64
import os
import time
from typing import Optional

import pyotp
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ISSUER = "Voult Finance"
STEP = 30
_AAD = b"voult-totp-v1"


class MFAConfigError(RuntimeError):
    pass


def _key() -> bytes:
    raw = os.getenv("TOTP_ENC_KEY", "")
    try:
        key = base64.b64decode(raw, validate=True) if raw else b""
    except ValueError:
        key = b""
    if len(key) != 32:
        raise MFAConfigError("TOTP_ENC_KEY must be 32 random bytes, base64 encoded.")
    return key


def encrypt_secret(secret: str) -> str:
    nonce = os.urandom(12)
    ciphertext = AESGCM(_key()).encrypt(nonce, secret.encode("utf-8"), _AAD)
    return base64.b64encode(nonce + ciphertext).decode("ascii")


def decrypt_secret(blob: str) -> str:
    raw = base64.b64decode(blob)
    return AESGCM(_key()).decrypt(raw[:12], raw[12:], _AAD).decode("utf-8")


def new_secret() -> str:
    return pyotp.random_base32()


def provisioning_uri(secret: str, email: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=ISSUER)


def verify_code(secret: str, code: str, last_step: Optional[int]) -> Optional[int]:
    """Return the accepted time step, or None. Rejects codes already used or outside a 1-step window."""
    code = code.strip()
    if not (len(code) == 6 and code.isdigit()):
        return None
    totp = pyotp.TOTP(secret, interval=STEP)
    now_step = int(time.time()) // STEP
    for offset in (0, -1, 1):
        step = now_step + offset
        if last_step is not None and step <= last_step:
            continue
        if totp.at(step * STEP) == code:
            return step
    return None
