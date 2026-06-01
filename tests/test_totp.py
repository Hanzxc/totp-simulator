"""Tests for the TOTP implementation.

The headline tests check the implementation against the official test
vectors in RFC 6238, Appendix B. Matching those is strong evidence the
HMAC, truncation, and counter maths are all correct.

Run with: python -m unittest -v
"""

from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import totp

# RFC 6238 Appendix B shared secrets, one per hash algorithm.
SEED_SHA1 = b"12345678901234567890"
SEED_SHA256 = b"12345678901234567890123456789012"
SEED_SHA512 = b"1234567890123456789012345678901234567890123456789012345678901234"

# (unix time, sha1 code, sha256 code, sha512 code) with 8 digits.
VECTORS = [
    (59, "94287082", "46119246", "90693936"),
    (1111111109, "07081804", "68084774", "25091201"),
    (1111111111, "14050471", "67062674", "99943326"),
    (1234567890, "89005924", "91819424", "93441116"),
    (2000000000, "69279037", "90698825", "38618901"),
    (20000000000, "65353130", "77737706", "47863826"),
]


class TestRFC6238Vectors(unittest.TestCase):
    def test_vectors(self):
        for when, sha1, sha256, sha512 in VECTORS:
            self.assertEqual(
                totp.totp(SEED_SHA1, at=when, digits=8, algorithm="sha1"), sha1,
                f"sha1 mismatch at t={when}")
            self.assertEqual(
                totp.totp(SEED_SHA256, at=when, digits=8, algorithm="sha256"), sha256,
                f"sha256 mismatch at t={when}")
            self.assertEqual(
                totp.totp(SEED_SHA512, at=when, digits=8, algorithm="sha512"), sha512,
                f"sha512 mismatch at t={when}")


class TestBehaviour(unittest.TestCase):
    def test_code_is_correct_length(self):
        secret = totp.generate_secret()
        key = totp.decode_secret(secret)
        self.assertEqual(len(totp.totp(key, at=0)), 6)
        self.assertEqual(len(totp.totp(key, at=0, digits=8)), 8)

    def test_verify_accepts_current_code(self):
        key = totp.decode_secret(totp.generate_secret())
        code = totp.totp(key, at=1000)
        self.assertTrue(totp.verify(key, code, at=1000))

    def test_verify_window_allows_drift(self):
        key = totp.decode_secret(totp.generate_secret())
        previous = totp.totp(key, at=1000 - 30)
        # accepted one step late with a window
        self.assertTrue(totp.verify(key, previous, at=1000, window=1))
        # rejected once the window is closed
        self.assertFalse(totp.verify(key, previous, at=1000, window=0))

    def test_verify_rejects_wrong_code(self):
        key = totp.decode_secret(totp.generate_secret())
        self.assertFalse(totp.verify(key, "000000", at=1000))

    def test_secret_round_trip(self):
        secret = totp.generate_secret()
        self.assertIsInstance(totp.decode_secret(secret), bytes)
        # spaces and lower case should still decode
        spaced = " ".join(secret[i:i + 4] for i in range(0, len(secret), 4)).lower()
        self.assertEqual(totp.decode_secret(spaced), totp.decode_secret(secret))

    def test_provisioning_uri(self):
        uri = totp.provisioning_uri("JBSWY3DPEHPK3PXP", "alice@example.com", "DemoApp")
        self.assertTrue(uri.startswith("otpauth://totp/"))
        self.assertIn("secret=JBSWY3DPEHPK3PXP", uri)
        self.assertIn("issuer=DemoApp", uri)


if __name__ == "__main__":
    unittest.main()
