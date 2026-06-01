"""Command line interface for the TOTP simulator.

Examples:
    python main.py secret
    python main.py now JBSWY3DPEHPK3PXP
    python main.py verify JBSWY3DPEHPK3PXP 123456
    python main.py uri JBSWY3DPEHPK3PXP --account alice@example.com --issuer DemoApp
    python main.py demo
"""

from __future__ import annotations

import argparse
import sys
import time

import totp


def cmd_secret(args: argparse.Namespace) -> int:
    print(totp.generate_secret())
    return 0


def cmd_now(args: argparse.Namespace) -> int:
    key = totp.decode_secret(args.secret)
    code = totp.totp(key, digits=args.digits)
    print(f"{code}  (expires in {totp.seconds_remaining()}s)")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    key = totp.decode_secret(args.secret)
    ok = totp.verify(key, args.code, digits=args.digits, window=args.window)
    print("accepted" if ok else "rejected")
    return 0 if ok else 1


def cmd_uri(args: argparse.Namespace) -> int:
    print(totp.provisioning_uri(args.secret, args.account, args.issuer, digits=args.digits))
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    """Show two devices sharing a secret and agreeing on the code over time."""
    secret = totp.generate_secret()
    key = totp.decode_secret(secret)
    print(f"Shared secret (base32): {secret}\n")
    print("Both sides derive the same code from the clock, 30s per step:\n")

    base = int(time.time())
    print(f"{'time offset':>12}  {'client code':>12}  {'server check':>12}")
    for offset in (0, 10, 30, 60):
        moment = base + offset
        code = totp.totp(key, at=moment)
        ok = totp.verify(key, code, at=moment)
        print(f"{f'+{offset}s':>12}  {code:>12}  {'accepted' if ok else 'rejected':>12}")

    print("\nStale code: a code from one step ago, checked one step later.")
    old = totp.totp(key, at=base)
    later = base + 30
    print(f"  window=1 -> {'accepted' if totp.verify(key, old, at=later, window=1) else 'rejected'}")
    print(f"  window=0 -> {'accepted' if totp.verify(key, old, at=later, window=0) else 'rejected'}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="TOTP simulator (RFC 6238)")
    subs = parser.add_subparsers(dest="command", required=True)

    p = subs.add_parser("secret", help="generate a new base32 secret")
    p.set_defaults(func=cmd_secret)

    p = subs.add_parser("now", help="print the current code for a secret")
    p.add_argument("secret")
    p.add_argument("--digits", type=int, default=6)
    p.set_defaults(func=cmd_now)

    p = subs.add_parser("verify", help="check a code against a secret")
    p.add_argument("secret")
    p.add_argument("code")
    p.add_argument("--digits", type=int, default=6)
    p.add_argument("--window", type=int, default=1, help="steps of drift to allow")
    p.set_defaults(func=cmd_verify)

    p = subs.add_parser("uri", help="build an otpauth:// provisioning URI")
    p.add_argument("secret")
    p.add_argument("--account", required=True)
    p.add_argument("--issuer", required=True)
    p.add_argument("--digits", type=int, default=6)
    p.set_defaults(func=cmd_uri)

    p = subs.add_parser("demo", help="run a short walk-through")
    p.set_defaults(func=cmd_demo)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except ValueError as exc:  # includes base32 decode errors
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
