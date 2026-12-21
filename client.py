"""MCP-N (Nexus Protocol) v2 - reference CLI client.

Flow: connect -> HELLO -> AUTH (client-signed credential with nonce)
      -> capability token -> CAPS (index) -> TOOL_DEF (schema) / TOOL_CALL.

Security:
  - Client proves its cid with its own Ed25519 private key.
  - Client verifies the server's capability token with the server's public key.
  - No shared secret.

Run:
    python keygen.py server --key-out server_key.pem --pub-out server_pub.pem
    python keygen.py client --cid cli-demo --key-out client_key.pem --clients clients.json
    python client.py --client-key client_key.pem --server-pubkey server_pub.pem --tool echo --arg msg=hello
"""
import argparse
import json
import os
import socket
import sys
import uuid
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import crypto  # noqa: E402
from protocol import (  # noqa: E402
    AUTH, AUTH_RESULT, CAPS, CAPS_RESULT, HELLO, PROTOCOL_VERSION, TOOL_CALL,
    TOOL_DEF, TOOL_DEF_RESULT, TOOL_RESULT, decode_message, encode_message,
)


def parse_value(v):
    """Best-effort JSON parse so --arg a=3 yields an int; fall back to str."""
    try:
        return json.loads(v)
    except (json.JSONDecodeError, ValueError):
        return v


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--cid", default="cli-demo")
    ap.add_argument("--client", default="mcp-n-demo-client")
    ap.add_argument("--scope", action="append", default=["mcp:tools:invoke", "mcp:tools:list"])
    ap.add_argument("--kid", default=None, help="client key id for rotation registries")
    ap.add_argument("--caps-query", default=None)
    ap.add_argument("--caps-tag", action="append", default=[])
    ap.add_argument("--caps-limit", type=int, default=None)
    ap.add_argument("--client-key", default=None)
    ap.add_argument("--server-pubkey", default=None)
    ap.add_argument("--tool", default=None, help="tool id to call")
    ap.add_argument("--tool-def", default=None, help="fetch a tool's schema and exit")
    ap.add_argument("--arg", action="append", default=[], help="key=value pair, repeatable")
    args = ap.parse_args()

    client_key_src = args.client_key or os.environ.get("MCP_N_CLIENT_KEY")
    server_pub_src = args.server_pubkey or os.environ.get("MCP_N_SERVER_PUBKEY")
    if not client_key_src:
        print("error: MCP_N_CLIENT_KEY (or --client-key) required", file=sys.stderr)
        return 1
    if not server_pub_src:
        print("error: MCP_N_SERVER_PUBKEY (or --server-pubkey) required", file=sys.stderr)
        return 1
    try:
        client_key = crypto.load_private_key(client_key_src)
        server_pub = crypto.load_public_key(server_pub_src)
    except Exception as e:
        print(f"error loading keys: {e}", file=sys.stderr)
        return 1

    srv = socket.create_connection((args.host, args.port), timeout=10)
    rfile = srv.makefile("rb")
    try:
        srv.sendall(encode_message(HELLO, {"protocol": PROTOCOL_VERSION, "features": ["auth_result", "correlation_id", "srv_nonce"], "identity": {"cid": args.cid, "client": args.client}}))
        srv_nonce = None
        srv.settimeout(1.0)
        try:
            challenge = decode_message(rfile)
            if challenge["type"] == HELLO:
                srv_nonce = challenge["payload"].get("srv_nonce")
        except (TimeoutError, OSError):
            srv_nonce = None
        finally:
            srv.settimeout(10)
        now = datetime.now(timezone.utc).timestamp()
        claims = {
            "cid": args.cid,
            "client": args.client,
            "scopes": list(args.scope),
            "nonce": str(uuid.uuid4()),
            "nbf": now,
            "exp": now + 60,
        }
        if args.kid:
            claims["kid"] = args.kid
        if srv_nonce:
            claims["srv_nonce"] = srv_nonce
        credential = crypto.sign_token(claims, client_key)
        srv.sendall(encode_message(AUTH, {"credential": credential}))

        resp = decode_message(rfile)
        if resp["type"] not in (AUTH, AUTH_RESULT) or not resp["payload"].get("ok"):
            print("auth failed:", resp["payload"].get("error"))
            return 1
        token = resp["payload"]["token"]
        if crypto.verify_token(token, server_pub) is None:
            print("error: capability token failed verification")
            return 1

        caps_payload = {"token": token, "id": "caps-1"}
        if args.caps_query:
            caps_payload["query"] = args.caps_query
        if args.caps_tag:
            caps_payload["tags"] = args.caps_tag
        if args.caps_limit:
            caps_payload["limit"] = args.caps_limit
        srv.sendall(encode_message(CAPS, caps_payload))
        caps = decode_message(rfile)
        if caps["type"] != CAPS_RESULT or not caps["payload"].get("ok"):
            print("caps failed:", caps["payload"].get("error"))
            return 1
        tools = caps["payload"].get("tools", {})

        if args.tool_def:
            srv.sendall(encode_message(TOOL_DEF, {"token": token, "tool_id": args.tool_def, "id": "def-1"}))
            resp = decode_message(rfile)
            if resp["type"] != TOOL_DEF_RESULT or not resp["payload"].get("ok"):
                print("tool_def failed:", resp["payload"].get("error"))
                return 1
            print(json.dumps(resp["payload"], indent=2))
            return 0

        if not args.tool:
            print("Available tools (progressive disclosure):")
            for name, info in sorted(tools.items()):
                print(f"  - {name}: {info['desc']}")
            return 0

        if args.tool not in tools:
            print(f"unknown tool: {args.tool}")
            return 1

        args_dict = {}
        for pair in args.arg:
            if "=" not in pair:
                print(f"error: malformed --arg '{pair}', expected key=value", file=sys.stderr)
                return 1
            k, v = pair.split("=", 1)
            args_dict[k] = parse_value(v)

        srv.sendall(encode_message(TOOL_CALL, {"token": token, "tool_id": args.tool, "args": args_dict, "id": "call-1"}))
        resp = decode_message(rfile)
        if resp["type"] != TOOL_RESULT:
            print(f"error: expected TOOL_RESULT, got {resp['type']}")
            return 1
        if resp["payload"].get("ok"):
            print("result:", json.dumps(resp["payload"]["result"], indent=2))
            return 0
        print("tool error:", resp["payload"].get("error"))
        return 1
    finally:
        try:
            srv.close()
        except Exception:
            pass


if __name__ == "__main__":
    sys.exit(main())
