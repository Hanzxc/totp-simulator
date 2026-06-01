"""Time-based one-time passwords (TOTP), the scheme behind authenticator apps.

TOTP is defined in RFC 6238 and builds on the HOTP counter scheme in
RFC 4226. The client and server share a secret key. Both turn the current
time into a counter by dividing by a fixed step (30 seconds by default),
then run an HMAC over that counter and truncate the result down to a short
numeric code. Because both sides derive the same counter from the clock,
they produce the same code without exchanging anything, and the code
changes every step.

This is what Google Authenticator, Authy, and similar apps implement.
"""

from __future__ import annotations

import base64
import hmac
import os
import time
from urllib.parse import quote, urlencode


def hotp(key: bytes, counter: int, digits: int = 6, algorithm: str = "sha1") -> str:
    """HOTP value for a given counter (RFC 4226).

    Runs HMAC over the 8-byte counter, then applies the RFC's dynamic
    truncation: the low nibble of the last byte picks a 4-byte window, the
    high bit is masked off to stay positive, and the result is reduced mod
    10**digits and zero padded.
    """
    if counter < 0:
        raise ValueError("counter cannot be negative")
    counter_bytes = counter.to_bytes(8, "big")
    digest = hmac.new(key, counter_bytes, algorithm).digest()

    offset = digest[-1] & 0x0F
    code = (
        (digest[offset] & 0x7F) << 24
        | (digest[offset + 1] & 0xFF) << 16
        | (digest[offset + 2] & 0xFF) << 8
        | (digest[offset + 3] & 0xFF)
    )
    return str(code % (10 ** digits)).zfill(digits)


def counter_at(when: float, time_step: int = 30, t0: int = 0) -> int:
    """The time counter for a moment in time."""
    return int((when - t0) // time_step)


def totp(
    key: bytes,
    *,
    at: float | None = None,
    time_step: int = 30,
    t0: int = 0,
    digits: int = 6,
    algorithm: str = "sha1",
) -> str:
    """TOTP value for the current time, or for a fixed time if `at` is given."""
    when = time.time() if at is None else at
    return hotp(key, counter_at(when, time_step, t0), digits, algorithm)


def verify(
    key: bytes,
    code: str,
    *,
    at: float | None = None,
    time_step: int = 30,
    t0: int = 0,
    digits: int = 6,
    algorithm: str = "sha1",
    window: int = 1,
) -> bool:
    """Check a code, allowing for `window` steps of clock drift either way.

    A window of 1 accepts the previous, current, and next step, which covers
    small clock differences and a user who typed a code as it rolled over.
    Comparison is constant time.
    """
    when = time.time() if at is None else at
    current = counter_at(when, time_step, t0)
    for step in range(current - window, current + window + 1):
        if step < 0:
            continue
        candidate = hotp(key, step, digits, algorithm)
        if hmac.compare_digest(candidate, code):
            return True
    return False


def seconds_remaining(at: float | None = None, time_step: int = 30) -> int:
    """How many seconds until the current code expires."""
    when = time.time() if at is None else at
    return time_step - int(when) % time_step


# Secret handling. Authenticator apps exchange the key as a base32 string.

def generate_secret(num_bytes: int = 20) -> str:
    """A fresh random secret as an unpadded base32 string."""
    return base64.b32encode(os.urandom(num_bytes)).decode("ascii").rstrip("=")


def decode_secret(secret: str) -> bytes:
    """Decode a base32 secret, tolerating spaces, case, and missing padding."""
    cleaned = secret.strip().replace(" ", "").upper()
    padding = "=" * ((-len(cleaned)) % 8)
    return base64.b32decode(cleaned + padding)


def provisioning_uri(
    secret: str,
    account_name: str,
    issuer: str,
    *,
    digits: int = 6,
    period: int = 30,
    algorithm: str = "sha1",
) -> str:
    """Build an otpauth:// URI that authenticator apps can import via QR code."""
    label = quote(f"{issuer}:{account_name}")
    params = urlencode(
        {
            "secret": secret,
            "issuer": issuer,
            "algorithm": algorithm.upper(),
            "digits": digits,
            "period": period,
        }
    )
    return f"otpauth://totp/{label}?{params}"
