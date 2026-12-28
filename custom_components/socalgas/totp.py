"""Time-based one-time passwords (RFC 6238) for SoCal Gas 2FA.

SoCal Gas requires 2-factor authentication for all My Account users.
When the account uses an authenticator app, the 6-digit code is derived
from a shared secret (the "Authenticator Key" shown during setup) and the
current time, so the integration can compute it itself on every login.

Standard library only: HMAC-SHA1, 30-second steps, 6 digits — the
parameters every common authenticator app (Google, Microsoft) uses.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time

TOTP_PERIOD = 30
TOTP_DIGITS = 6


class InvalidTotpSecret(ValueError):
    """Raised when an authenticator key is not valid base32."""


def normalize_secret(secret: str) -> str:
    """Return the key uppercased with spaces/dashes removed.

    Authenticator keys are usually displayed in groups ("abcd efgh ...").
    Raises InvalidTotpSecret if the result is not decodable base32.
    """
    cleaned = "".join(secret.split()).replace("-", "").upper()
    if not cleaned:
        raise InvalidTotpSecret("Authenticator key is empty")
    _decode(cleaned)
    return cleaned


def _decode(secret: str) -> bytes:
    padded = secret + "=" * (-len(secret) % 8)
    try:
        key = base64.b32decode(padded, casefold=True)
    except (ValueError, TypeError) as err:
        raise InvalidTotpSecret("Authenticator key is not valid base32") from err
    if not key:
        raise InvalidTotpSecret("Authenticator key is empty")
    return key


def hotp(key: bytes, counter: int, digits: int = TOTP_DIGITS) -> str:
    """RFC 4226 HOTP value for a raw key and counter."""
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10**digits)).zfill(digits)


def totp_code(secret: str, for_time: float | None = None) -> str:
    """Current 6-digit code for a base32 authenticator key."""
    now = time.time() if for_time is None else for_time
    return hotp(_decode(normalize_secret(secret)), int(now // TOTP_PERIOD))


def totp_code_table(
    secret: str, for_time: float | None = None, steps_ahead: int = 6
) -> dict[str, str]:
    """Codes for the previous step through `steps_ahead` steps from now.

    Keyed by step number (unix time // 30) as a string, so the browser
    script can pick the code that is valid at the moment it reaches the
    verification page — the login itself can take a minute or more.
    """
    now = time.time() if for_time is None else for_time
    key = _decode(normalize_secret(secret))
    current = int(now // TOTP_PERIOD)
    return {
        str(step): hotp(key, step)
        for step in range(current - 1, current + steps_ahead + 1)
    }
