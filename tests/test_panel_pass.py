"""Panel-pass suite: canonical JSON, srv_nonce, kid rotation/revocation,
custom-scope policy, CAPS filtering/pagination, rate limits, bounded
nonce cache, connection/handshake limits.

Run: python tests/test_panel_pass.py   (from repo root)
"""
import asyncio
import json
import os
import sys
import tempfile
import uuid
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: E402

import crypto  # noqa: E402
import protocol as proto  # noqa: E402
import server as srv  # noqa: E402

PASS = FAIL = 0
LIST, INVOKE = "mcp:tools:list", "mcp:tools:invoke"
CUSTOM = "tool:vault:open"


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  PASS  {name}")
    else:
        FAIL += 1
        print(f"  FAIL  {name}   {detail}")


def credential(key, cid="cli", scopes=(LIST, INVOKE), ttl=60, **extra):
    now = datetime.now(timezone.utc).timestamp()
    claims = {"cid": cid, "client": "panel", "scopes": list(scopes),
              "nonce": str(uuid.uuid4()), "nbf": now, "exp": now + ttl}
    claims.update(extra)
    return crypto.sign_token(claims, key)


async def open_session(port, features=None):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    hello = {"protocol": proto.PROTOCOL_VERSION,
             "identity": {"cid": "cli", "client": "panel"}}
    if features is not None:
        hello["features"] = features
    writer.write(proto.encode_message(proto.HELLO, hello))
    await writer.drain()
    return reader, writer


async def auth(port, key, features=None, scopes=(LIST, INVOKE), ttl=60, **extra):
    reader, writer = await open_session(port, features)
    srv_nonce = None
    if features and "srv_nonce" in features:
        challenge = await proto.async_decode_message(reader)
        srv_nonce = challenge["payload"].get("srv_nonce")
        if "srv_nonce" not in extra:
            extra["srv_nonce"] = srv_nonce
    writer.write(proto.encode_message(
        proto.AUTH, {"credential": credential(key, scopes=scopes, ttl=ttl, **extra)}))
    await writer.drain()
    resp = await proto.async_decode_message(reader)
    return reader, writer, resp, srv_nonce


async def rpc(reader, writer, msg_type, payload, expect):
    writer.write(proto.encode_message(msg_type, payload))
    await writer.drain()
    resp = await proto.async_decode_message(reader)
    assert resp["type"] == expect, f"expected {expect}, got {resp['type']}"
    return resp["payload"]


async def start(server):
    handle = await asyncio.start_server(server.handle, "127.0.0.1", 0)
    return handle, handle.sockets[0].getsockname()[1]


def pub_pem(key):
    return key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo).decode()


async def main_async():
    # Canonical golden vector (must match TypeScript byte for byte).
    golden = {"z": "é\n", "a": {"b": [1.5, 2.0, 0.1, 1e21], "a": "x"}, "float": 1.0}
    check("canonical JSON golden vector",
          proto.canonical_json(golden).decode("utf-8") ==
          '{"a":{"a":"x","b":[1.5,2,0.1,1e+21]},"float":1,"z":"é\\n\\u0001"}',
          proto.canonical_json(golden))
    check("canonical float spellings match ECMAScript",
          [proto.canonical_json(v).decode() for v in (1e16, 1e-6, 1e-7, -0.0)] ==
          ["10000000000000000", "0.000001", "1e-7", "0"])
    check("scope grammar rejects wildcards and junk",
          srv.is_valid_scope(CUSTOM) and srv.is_valid_scope("mcp:tools:list")
          and not srv.is_valid_scope("tool:*:open")
          and not srv.is_valid_scope("acme:vault:open")
          and not srv.is_valid_scope("mcp:tools"))

    server_key = ed25519.Ed25519PrivateKey.generate()
    old_key = ed25519.Ed25519PrivateKey.generate()
    new_key = ed25519.Ed25519PrivateKey.generate()
    revoked_key = ed25519.Ed25519PrivateKey.generate()
    clients = {"cli": {
        "keys": [
            {"kid": "2026-01", "public_key": old_key.public_key(), "status": "retiring"},
            {"kid": "2026-02", "public_key": new_key.public_key(), "status": "active"},
            {"kid": "2025-12", "public_key": revoked_key.public_key(), "status": "revoked"},
        ],
        "scopes": [LIST, INVOKE, CUSTOM, "mcp:resources:list"],
    }}
    s = srv.MCPServer(signing_key=server_key, clients=clients, signing_kid="srv-1")
    s.register_tool("echo", lambda msg: {"echo": msg}, "Echo text", tags=("demo", "text"),
                    schema={"type": "object", "properties": {"msg": {"type": "string"}},
                            "required": ["msg"]})
    s.register_tool("add", lambda a, b: {"sum": a + b}, "Add numbers", tags=("demo", "math"),
                    schema={"type": "object",
                            "properties": {"a": {"type": "number"}, "b": {"type": "number"}},
                            "required": ["a", "b"]})
    s.register_tool("vault", lambda msg: {"echo": msg}, "Vault tool", tags=("secure",),
                    actions=(INVOKE, CUSTOM),
                    schema={"type": "object", "properties": {"msg": {"type": "string"}},
                            "required": ["msg"]})
    handle, port = await start(s)
    try:
        # srv_nonce challenge: wrong answer rejected, right answer accepted.
        _, w, resp, nonce = await auth(port, new_key, features=["auth_result", "srv_nonce"],
                                       kid="2026-02", srv_nonce="wrong")
        check("srv_nonce challenge issued and wrong answer rejected",
              bool(nonce) and resp["payload"].get("code") == 401, str(resp))
        w.close()
        r, w, resp, _ = await auth(port, new_key, features=["auth_result", "srv_nonce"],
                                   kid="2026-02",
                                   scopes=(LIST, INVOKE, CUSTOM, "tool:*:open",
                                           "mcp:resources:list"))
        granted = resp["payload"].get("scopes", [])
        check("srv_nonce correct answer accepted, active kid accepted",
              resp["payload"].get("ok") is True, str(resp))
        check("custom scope granted via registry+policy; wildcard and reserved denied",
              CUSTOM in granted and "tool:*:open" not in granted
              and "mcp:resources:list" not in granted, str(granted))
        token = resp["payload"]["token"]
        check("capability token carries signing kid",
              crypto.peek_payload(token).get("kid") == "srv-1")

        caps = await rpc(r, w, proto.CAPS, {"token": token}, proto.CAPS_RESULT)
        check("CAPS shows vault to custom-scope holder, with schema_digest",
              "vault" in caps.get("tools", {})
              and len(caps["tools"]["echo"].get("schema_digest", "")) == 12, str(caps))
        page = await rpc(r, w, proto.CAPS,
                         {"token": token, "tags": ["demo"], "limit": 1}, proto.CAPS_RESULT)
        check("CAPS tags+limit page with cursor and total",
              list(page.get("tools", {})) == ["add"] and page.get("total") == 2
              and bool(page.get("next_cursor")), str(page))
        page2 = await rpc(r, w, proto.CAPS,
                          {"token": token, "tags": ["demo"], "limit": 1,
                           "cursor": page["next_cursor"]}, proto.CAPS_RESULT)
        check("CAPS cursor returns next page",
              list(page2.get("tools", {})) == ["echo"] and page2.get("next_cursor") is None,
              str(page2))
        found = await rpc(r, w, proto.CAPS, {"token": token, "query": "vault"},
                          proto.CAPS_RESULT)
        check("CAPS query filters by name", list(found.get("tools", {})) == ["vault"], str(found))
        bad = await rpc(r, w, proto.CAPS, {"token": token, "limit": 0}, proto.CAPS_RESULT)
        check("CAPS bad limit is 400", bad.get("code") == 400, str(bad))
        call = await rpc(r, w, proto.TOOL_CALL,
                         {"token": token, "tool_id": "vault", "args": {"msg": "open"}},
                         proto.TOOL_RESULT)
        check("custom-scope token calls vault through AUTH grant (no out-of-band mint)",
              call.get("result") == {"echo": "open"}, str(call))
        w.close()

        # Without the custom scope: vault hidden in CAPS and TOOL_DEF.
        r, w, resp, _ = await auth(port, old_key, kid="2026-01")
        check("retiring kid still accepted during overlap",
              resp["payload"].get("ok") is True, str(resp))
        token2 = resp["payload"]["token"]
        caps = await rpc(r, w, proto.CAPS, {"token": token2}, proto.CAPS_RESULT)
        check("CAPS hides vault without visibility action",
              "vault" not in caps.get("tools", {}), str(caps))
        hidden = await rpc(r, w, proto.TOOL_DEF, {"token": token2, "tool_id": "vault"},
                           proto.TOOL_DEF_RESULT)
        check("TOOL_DEF hidden tool is 404, same rule as CAPS",
              hidden.get("code") == 404 and hidden.get("error") == "schema_not_found", str(hidden))
        w.close()

        _, w, resp, _ = await auth(port, revoked_key, kid="2025-12")
        check("revoked kid rejected", resp["payload"].get("code") == 401, str(resp))
        w.close()
        _, w, resp, _ = await auth(port, new_key, kid="nope")
        check("unknown kid rejected", resp["payload"].get("code") == 401, str(resp))
        w.close()
        _, w, resp, _ = await auth(port, new_key, kid="2026-02", ttl=120)
        check("credential exp-nbf over 60s rejected",
              resp["payload"].get("code") == 401, str(resp))
        w.close()

        # Revoked jti: token stops working immediately.
        r, w, resp, _ = await auth(port, new_key, kid="2026-02")
        token3 = resp["payload"]["token"]
        s.revoked_jtis.add(crypto.peek_payload(token3)["jti"])
        denied = await rpc(r, w, proto.CAPS, {"token": token3}, proto.CAPS_RESULT)
        check("revoked jti denied on next request", denied.get("code") == 401, str(denied))
        w.close()
    finally:
        handle.close()
        await handle.wait_closed()

    # load_clients rotation format + legacy format.
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "clients.json")
        with open(path, "w") as f:
            json.dump({"clients": {
                "rot": {"keys": [{"kid": "k1", "public_key": pub_pem(old_key),
                                  "status": "retiring"},
                                 {"kid": "k2", "public_key": pub_pem(new_key),
                                  "status": "active"}],
                        "scopes": [LIST]},
                "legacy": {"public_key": pub_pem(old_key), "scopes": [LIST]},
            }}, f)
        loaded = srv.load_clients(path)
        check("load_clients parses rotation and legacy entries",
              len(loaded["rot"]["keys"]) == 2 and len(loaded["legacy"]["keys"]) == 1)

    # Previous signing key verifies during server-key rotation.
    prev_key = ed25519.Ed25519PrivateKey.generate()
    s2 = srv.MCPServer(signing_key=server_key, clients=clients, signing_kid="srv-2",
                       previous_signing_keys={"srv-1": prev_key.public_key()})
    now = datetime.now(timezone.utc).timestamp()
    old_token = crypto.sign_token({"cid": "cli", "scopes": [LIST], "kid": "srv-1",
                                   "jti": "old-1", "nbf": now, "exp": now + 300}, prev_key)
    check("previous signing kid verifies during rotation",
          s2._verify_capability({"token": old_token}) is not None)
    unknown = crypto.sign_token({"cid": "cli", "scopes": [LIST], "kid": "srv-9",
                                 "jti": "x", "nbf": now, "exp": now + 300}, prev_key)
    check("unknown signing kid rejected",
          s2._verify_capability({"token": unknown}) is None)
    no_exp = crypto.sign_token({"cid": "cli", "scopes": [LIST]}, server_key)
    check("token without exp rejected", crypto.verify_token(no_exp, server_key.public_key()) is None)

    # Bounded nonce cache; unverified credentials never insert.
    s3 = srv.MCPServer(signing_key=server_key, clients=clients, nonce_cache_max=3)
    for i in range(5):
        s3._record_nonce(f"n{i}")
    check("nonce cache bounded at configured max", len(s3._nonce_cache) == 3)
    evil = ed25519.Ed25519PrivateKey.generate()
    before = len(s3._nonce_cache)
    s3._authenticate(credential(evil, kid="2026-02", nonce="evil-nonce"))
    check("unverified credential does not insert nonce",
          len(s3._nonce_cache) == before
          and not any("evil-nonce" in k for k in s3._nonce_cache))

    # Rate limits: auth bucket and request bucket return 429 rate_limited.
    s4 = srv.build_echo_server(clients={"cli": {"public_key": new_key.public_key(),
                                                "scopes": [LIST, INVOKE]}},
                               signing_key=server_key)
    s4.auth_rate_capacity, s4.auth_rate_refill = 2, 0
    handle, port = await start(s4)
    try:
        codes = []
        for _ in range(3):
            _, w, resp, _ = await auth(port, new_key)
            codes.append(resp["payload"].get("code") or 200)
            w.close()
        check("auth rate limit returns 429 rate_limited",
              codes[:2] == [200, 200] and codes[2] == 429, str(codes))
    finally:
        handle.close()
        await handle.wait_closed()

    s5 = srv.build_echo_server(clients={"cli": {"public_key": new_key.public_key(),
                                                "scopes": [LIST, INVOKE]}},
                               signing_key=server_key)
    s5.rate_capacity, s5.rate_refill = 2, 0
    handle, port = await start(s5)
    try:
        r, w, resp, _ = await auth(port, new_key)
        token = resp["payload"]["token"]
        results = []
        for _ in range(3):
            p = await rpc(r, w, proto.CAPS, {"token": token}, proto.CAPS_RESULT)
            results.append(p.get("code") or 200)
        check("request rate limit returns 429 rate_limited",
              results == [200, 200, 429], str(results))
        w.close()
    finally:
        handle.close()
        await handle.wait_closed()

    # Connection cap and handshake timeout.
    s6 = srv.build_echo_server(clients={}, signing_key=server_key)
    s6.max_connections = 1
    s6.handshake_timeout = 0.3
    handle, port = await start(s6)
    try:
        _, w1 = await open_session(port)
        r2, w2 = await asyncio.open_connection("127.0.0.1", port)
        data = await asyncio.wait_for(r2.read(10), timeout=3)
        check("connection cap rejects beyond max_connections", data == b"", repr(data))
        w2.close()
        await asyncio.sleep(0.5)
        check("handshake timeout closes idle pre-HELLO connection",
              s6._active_connections == 0, str(s6._active_connections))
        w1.close()
    finally:
        handle.close()
        await handle.wait_closed()


def main():
    asyncio.run(main_async())
    print(f"{PASS} passed, {FAIL} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    raise SystemExit(main())
