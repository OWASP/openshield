"""Issue a sign-in token for a deployment that uses shared-secret authentication.

    python -m api.token --name "Ada Lovelace" --role admin

Run it where ``JWT_SECRET`` is already set, such as inside the API container.
Deployments with an identity provider use ``OPENSHIELD_AUTH_MODE=oidc`` and get
their tokens from it, so this command refuses to run there.
"""

import argparse
import os
import sys
import time
from typing import List, Optional

import jwt

from api.auth import KNOWN_ROLES, SHARED_SECRET_MODE, load_auth_mode
from openshield.accounts import account_ref, parse_account_ref

MAX_HOURS = 168
_MIN_SECRET_LENGTH = 32


def issue(name: str, role: str, hours: float, accounts: List[str], secret: str) -> str:
    now = int(time.time())
    claims = {"sub": name, "role": role, "iat": now, "exp": now + int(hours * 3600)}
    if accounts:
        claims["accounts"] = [account_ref(*parse_account_ref(value)) for value in accounts]
    # Chat records the tenant of every question, as identity provider tokens do.
    tenant = os.environ.get("OPENSHIELD_TENANT_ID") or os.environ.get("AZURE_TENANT_ID")
    if tenant:
        claims["tid"] = tenant.strip()
    for claim, variable in (("iss", "JWT_ISSUER"), ("aud", "JWT_AUDIENCE")):
        if os.environ.get(variable, "").strip():
            claims[claim] = os.environ[variable].strip()
    return jwt.encode(claims, secret, algorithm="HS256")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m api.token", description="Issue a sign-in token.")
    parser.add_argument("--name", required=True, help="who will use it; recorded with every decision they make")
    parser.add_argument("--role", required=True, choices=sorted(KNOWN_ROLES))
    parser.add_argument("--hours", type=float, default=8, help=f"lifetime, up to {MAX_HOURS} (default: 8)")
    parser.add_argument("--account", action="append", default=[], help="limit to an account; repeat for more")
    args = parser.parse_args(argv)
    if load_auth_mode() != SHARED_SECRET_MODE:
        parser.error("this deployment gets its tokens from an identity provider")
    secret = os.environ.get("JWT_SECRET", "")
    if len(secret) < _MIN_SECRET_LENGTH:
        parser.error(f"JWT_SECRET must be set to at least {_MIN_SECRET_LENGTH} characters")
    if not args.name.strip():
        parser.error("--name must not be empty")
    if not 0 < args.hours <= MAX_HOURS:
        parser.error(f"--hours must be between 0 and {MAX_HOURS}")
    try:
        token = issue(args.name.strip(), args.role, args.hours, args.account, secret)
    except ValueError as exc:
        parser.error(f"--account is invalid: {exc}")
    print(f"Token for {args.name.strip()} ({args.role}), valid for {args.hours:g} hours:", file=sys.stderr)
    print(token)
    return 0


if __name__ == "__main__":
    sys.exit(main())
