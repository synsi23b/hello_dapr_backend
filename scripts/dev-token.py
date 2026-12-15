#!/usr/bin/env python3
"""Generate a local dev HS256 JWT accepted by time-tracker and ledger-checkpoint when AUTH_MODE=local."""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import time
import uuid


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def mint_dev_token(
    *,
    actor: str,
    secret: str,
    audience: str,
    issuer: str,
    ttl_seconds: int,
    roles: list[str] | None = None,
) -> str:
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": actor,
        "preferred_username": actor,
        "name": actor,
        "aud": audience,
        "iss": issuer,
        "iat": now,
        "exp": now + ttl_seconds,
        "jti": str(uuid.uuid4()),
    }
    if roles:
        payload["roles"] = roles
    signing_input = (
        f"{_b64url(json.dumps(header, separators=(',', ':')).encode())}."
        f"{_b64url(json.dumps(payload, separators=(',', ':')).encode())}"
    )
    sig = hmac.new(secret.encode("utf-8"), signing_input.encode("ascii"), hashlib.sha256).digest()
    return f"{signing_input}.{_b64url(sig)}"


def main() -> None:
    parser = argparse.ArgumentParser(description="Mint a local dev JWT for time-tracker and ledger-checkpoint")
    parser.add_argument("--actor", default="alice@example.com", help="Actor identity claim")
    parser.add_argument(
        "--secret",
        default=os.getenv("DEV_JWT_SECRET", "dev-local-secret-change-me-32-bytes!"),
        help="HS256 signing secret",
    )
    parser.add_argument(
        "--aud",
        default=os.getenv("DEV_JWT_AUDIENCE", "hello-dapr-backend"),
        help="JWT audience",
    )
    parser.add_argument(
        "--iss",
        default=os.getenv("DEV_JWT_ISSUER", "https://dev-local-issuer"),
        help="JWT issuer",
    )
    parser.add_argument("--ttl", type=int, default=3600, help="Token lifetime in seconds")
    parser.add_argument(
        "--role",
        action="append",
        default=[],
        dest="roles",
        help="App registration role claim (repeatable)",
    )
    args = parser.parse_args()

    print(
        mint_dev_token(
            actor=args.actor,
            secret=args.secret,
            audience=args.aud,
            issuer=args.iss,
            ttl_seconds=args.ttl,
            roles=args.roles,
        )
    )


if __name__ == "__main__":
    main()
