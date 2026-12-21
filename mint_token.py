"""Mint an MCP-N Ed25519 bearer token for the MCP server auth layer.

    python mint_token.py --issuer-key issuer_key.pem --cid cli-demo --scope mcp:tools:invoke --ttl 300

Prints the bearer token to stdout. Use it as: Authorization: Bearer <token>
"""
import argparse
import sys
import uuid
from datetime import datetime, timezone

import crypto


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--issuer-key", required=True, help="issuer Ed25519 private key (PEM path or inline)")
    ap.add_argument("--cid", required=True)
    ap.add_argument("--client", default="cli")
    ap.add_argument("--scope", action="append", default=[])
    ap.add_argument("--ttl", type=int, default=300)
    ap.add_argument("--kid", default=None)
    args = ap.parse_args()

    key = crypto.load_private_key(args.issuer_key)
    now = datetime.now(timezone.utc).timestamp()
    claims = {
        "cid": args.cid,
        "client": args.client,
        "scopes": list(args.scope) or ["mcp:tools:invoke"],
        "nonce": str(uuid.uuid4()),
        "nbf": now,
        "exp": now + args.ttl,
    }
    if args.kid:
        claims["kid"] = args.kid
    token = crypto.sign_token(claims, key)
    print(token)


if __name__ == "__main__":
    main()
