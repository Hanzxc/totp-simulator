# TOTP Simulator

A time-based one-time password implementation in standard-library Python, following RFC 6238. This is the scheme behind authenticator apps like Google Authenticator and Authy.

It is verified against the official RFC 6238 test vectors for SHA1, SHA256, and SHA512.

## How it works

TOTP builds on the HOTP counter scheme from RFC 4226. The client and server share a secret key. Instead of a manual counter, TOTP turns the current time into one by dividing by a fixed step, 30 seconds by default:

```
counter = floor(current_time / 30)
code    = truncate(HMAC(secret, counter))
```

The HMAC output is reduced by the RFC's dynamic truncation into a short numeric code, usually six digits. Because both sides derive the same counter from the clock, they compute the same code without exchanging anything, and it changes every step.

Verification allows a small window of steps either side of the current one. That covers clock drift between devices and the common case of a user typing a code just as it rolls over.

## Running it

No dependencies beyond Python 3.8 or newer.

Generate a secret:

```
python main.py secret
```

Show the current code for a secret and how long it lasts:

```
python main.py now JBSWY3DPEHPK3PXP
```

Verify a code, allowing one step of drift:

```
python main.py verify JBSWY3DPEHPK3PXP 123456
```

Build an `otpauth://` URI you can turn into a QR code for a real authenticator app:

```
python main.py uri JBSWY3DPEHPK3PXP --account alice@example.com --issuer DemoApp
```

Watch a short walk-through of two sides agreeing on the code over time:

```
python main.py demo
```

Run the tests, including the RFC vectors:

```
python -m unittest discover -s tests -v
```

## Layout

- `totp.py` contains the scheme: `hotp`, `totp`, `verify`, base32 secret handling, and provisioning URI generation.
- `main.py` is the command line interface.
- `tests/test_totp.py` checks the RFC 6238 vectors plus drift windows, secret round-tripping, and rejection of wrong codes.

## Notes and limits

This demonstrates the algorithm clearly rather than acting as a full authentication backend. Secrets are kept in memory and printed to the terminal for convenience, which a real system would never do. SHA1 is the default because that is what most authenticator apps still use, even though SHA256 and SHA512 are supported and stronger. A production verifier would also need rate limiting and replay tracking within a step, since this code on its own would accept the same valid code twice inside one window.
