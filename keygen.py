"""Generate MCP-N Ed25519 keys and register clients.

Examples:
    python keygen.py server --key-out server_key.pem --pub-out server_pub.pem
    python keygen.py issuer --key-out issuer_key.pem --pub-out issuer_pub.pem
    python keygen.py client --cid cli-demo --key-out client_key.pem --clients clients.json

Issuer keypair: keep issuer_key.pem secret; give issuer_pub.pem to an MCP server
via --auth-key. Mint bearer tokens with mint_token.py.
"""
import argparse
import json
import os

from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization


def write_private(path, key):
    # Create owner-only where the platform supports it, so a fresh
    # private key is never briefly world-readable under a loose umask.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ))
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass  # non-POSIX platform; file ACLs are the operator's job


def write_public(path, key):
    with open(path, "wb") as f:
        f.write(key.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ))


def public_pem(key) -> str:
    return key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    srv = sub.add_parser("server")
    srv.add_argument("--key-out", required=True)
    srv.add_argument("--pub-out", required=True)

    iss = sub.add_parser("issuer")
    iss.add_argument("--key-out", required=True)
    iss.add_argument("--pub-out", required=True)

    cli = sub.add_parser("client")
    cli.add_argument("--cid", required=True)
    cli.add_argument("--key-out", required=True)
    cli.add_argument("--clients", default="clients.json")
    cli.add_argument("--scopes", nargs="*", default=["mcp:tools:invoke", "mcp:tools:list"])
    cli.add_argument("--kid", default=None, help="register under this key id (rotation list)")
    cli.add_argument("--status", choices=["active", "retiring", "revoked"], default="active")

    args = ap.parse_args()

    if args.cmd in ("server", "issuer"):
        key = ed25519.Ed25519PrivateKey.generate()
        write_private(args.key_out, key)
        write_public(args.pub_out, key.public_key())
        print("wrote " + args.cmd + " private key: " + args.key_out)
        print("wrote " + args.cmd + " public key:  " + args.pub_out)
    else:
        key = ed25519.Ed25519PrivateKey.generate()
        write_private(args.key_out, key)
        data = {"clients": {}}
        if os.path.exists(args.clients):
            with open(args.clients, "r", encoding="utf-8") as f:
                data = json.load(f)
        clients = data.setdefault("clients", {})
        if args.kid:
            entry = clients.get(args.cid, {})
            keys = entry.get("keys")
            if not keys and entry.get("public_key"):
                keys = [{"kid": entry.get("kid"), "public_key": entry["public_key"],
                         "status": "active"}]
            keys = [k for k in (keys or []) if k.get("kid") != args.kid]
            keys.append({"kid": args.kid, "public_key": public_pem(key.public_key()),
                         "status": args.status})
            clients[args.cid] = {"keys": keys, "scopes": list(args.scopes)}
        else:
            clients[args.cid] = {
                "public_key": public_pem(key.public_key()),
                "scopes": list(args.scopes),
            }
        with open(args.clients, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        print("wrote client private key: " + args.key_out)
        print("registered " + args.cid + " in " + args.clients)


if __name__ == "__main__":
    main()
