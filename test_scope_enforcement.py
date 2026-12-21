"""MCP-N v2 scope-enforcement tests (Pair C): CAPS / TOOL_DEF gating + per-tool actions.

In-process protocol tests against the real MCPServer.handle + crypto, in the
style of test_roundtrip.py. Tokens are minted in-process exactly the way the
existing suite does (client-signed credentials via crypto.sign_token; one
capability token signed directly with the server key for the custom-action
case, which the AUTH grant filter can never mint because ALLOWED_SCOPES
contains only the two tool scopes).

Run:  python test_scope_enforcement.py
"""
import asyncio
import os
import sys
import uuid
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cryptography.hazmat.primitives.asymmetric import ed25519

import crypto
import protocol as proto
import server as srv

PASS = 0
FAIL = 0

INVOKE = "mcp:tools:invoke"
LIST = "mcp:tools:list"
CUSTOM_ACTION = "acme:vault:open"


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  PASS  {name}")
    else:
        FAIL += 1
        print(f"  FAIL  {name}   {detail}")


def make_credential(key, cid, scopes):
    now = datetime.now(timezone.utc).timestamp()
    return crypto.sign_token({
        "cid": cid, "client": "test", "scopes": list(scopes),
        "nonce": str(uuid.uuid4()), "nbf": now, "exp": now + 60,
    }, key)


async def do_auth(port, credential, cid):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(proto.encode_message(proto.HELLO, {"identity": {"cid": cid, "client": "test"}}))
    await writer.drain()
    writer.write(proto.encode_message(proto.AUTH, {"credential": credential}))
    await writer.drain()
    resp = await proto.async_decode_message(reader)
    return reader, writer, resp


async def rpc(reader, writer, msg_type, payload, expect_type):
    writer.write(proto.encode_message(msg_type, payload))
    await writer.drain()
    resp = await proto.async_decode_message(reader)
    assert resp["type"] == expect_type, f"expected type {expect_type}, got {resp['type']}"
    return resp["payload"]


async def main():
    server_key = ed25519.Ed25519PrivateKey.generate()
    full_key = ed25519.Ed25519PrivateKey.generate()
    invoke_key = ed25519.Ed25519PrivateKey.generate()
    list_key = ed25519.Ed25519PrivateKey.generate()

    clients = {
        "full": {"public_key": full_key.public_key(), "scopes": [INVOKE, LIST]},
        "invokeonly": {"public_key": invoke_key.public_key(), "scopes": [INVOKE]},
        "listonly": {"public_key": list_key.public_key(), "scopes": [LIST]},
    }
    s = srv.MCPServer(host="127.0.0.1", port=0, signing_key=server_key, clients=clients)
    s.register_tool("echo", lambda msg: {"echo": msg}, "echo",
                    schema={"type": "object", "properties": {"msg": {"type": "string"}}, "required": ["msg"]})
    s.register_tool("add", lambda a, b: {"sum": a + b}, "add",
                    schema={"type": "object", "properties": {"a": {"type": "number"}, "b": {"type": "number"}}, "required": ["a", "b"]})
    # A tool whose advertised actions require BOTH scopes.
    s.register_tool("guarded", lambda msg: {"echo": msg}, "needs invoke+list",
                    actions=(INVOKE, LIST),
                    schema={"type": "object", "properties": {"msg": {"type": "string"}}, "required": ["msg"]})
    # A tool whose advertised actions include a custom action no AUTH grant can mint.
    s.register_tool("vault", lambda msg: {"echo": msg}, "needs a custom action",
                    actions=(INVOKE, CUSTOM_ACTION),
                    schema={"type": "object", "properties": {"msg": {"type": "string"}}, "required": ["msg"]})
    server = await asyncio.start_server(s.handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]

    # ---- connections, one per client class ----
    ri, wi, respi = await do_auth(port, make_credential(invoke_key, "invokeonly", (INVOKE,)), "invokeonly")
    check("invoke-only client AUTH ok", respi["payload"].get("ok") is True, str(respi))
    tok_i = respi["payload"].get("token")

    rl, wl, respl = await do_auth(port, make_credential(list_key, "listonly", (LIST,)), "listonly")
    check("list-only client AUTH ok", respl["payload"].get("ok") is True, str(respl))
    tok_l = respl["payload"].get("token")

    rf, wf, respf = await do_auth(port, make_credential(full_key, "full", (INVOKE, LIST)), "full")
    check("full-scope client AUTH ok", respf["payload"].get("ok") is True, str(respf))
    tok_f = respf["payload"].get("token")

    # ---- CAPS gating ----
    p = await rpc(ri, wi, proto.CAPS, {"token": tok_i}, proto.CAPS_RESULT)
    check("CAPS refused without list scope (missing_list_scope 403)",
          p.get("ok") is False and p.get("error") == "missing_list_scope" and p.get("code") == 403, str(p))

    p = await rpc(rl, wl, proto.CAPS, {"token": tok_l}, proto.CAPS_RESULT)
    check("CAPS ok with list-only token",
          p.get("ok") is True and {"echo", "add"} <= set(p.get("tools", {})), str(p))

    p = await rpc(rf, wf, proto.CAPS, {"token": tok_f}, proto.CAPS_RESULT)
    check("CAPS filtered by visibility actions: vault hidden without custom action",
          p.get("ok") is True and set(p.get("tools", {})) == {"echo", "add", "guarded"}, str(p))

    p = await rpc(rf, wf, proto.CAPS, {"token": tok_f + "x"}, proto.CAPS_RESULT)
    check("CAPS with tampered token still unauthorized 401",
          p.get("ok") is False and p.get("error") == "unauthorized" and p.get("code") == 401, str(p))

    # ---- TOOL_DEF gating ----
    p = await rpc(ri, wi, proto.TOOL_DEF, {"token": tok_i, "tool_id": "echo"}, proto.TOOL_DEF_RESULT)
    check("TOOL_DEF refused without list scope (missing_list_scope 403)",
          p.get("ok") is False and p.get("error") == "missing_list_scope" and p.get("code") == 403, str(p))

    p = await rpc(rl, wl, proto.TOOL_DEF, {"token": tok_l, "tool_id": "add"}, proto.TOOL_DEF_RESULT)
    check("TOOL_DEF ok with list-only token",
          p.get("ok") is True and p.get("schema", {}).get("type") == "object", str(p))

    p = await rpc(ri, wi, proto.TOOL_DEF, {"token": tok_i, "tool_id": "nope"}, proto.TOOL_DEF_RESULT)
    check("TOOL_DEF scope checked before existence (no enumeration)",
          p.get("ok") is False and p.get("error") == "missing_list_scope" and p.get("code") == 403, str(p))

    p = await rpc(rf, wf, proto.TOOL_DEF, {"token": tok_f, "tool_id": "nope"}, proto.TOOL_DEF_RESULT)
    check("TOOL_DEF unknown tool with full token still schema_not_found 404",
          p.get("ok") is False and p.get("error") == "schema_not_found" and p.get("code") == 404, str(p))

    # ---- TOOL_CALL: pre-existing global invoke gate unchanged ----
    p = await rpc(rl, wl, proto.TOOL_CALL, {"token": tok_l, "tool_id": "echo", "args": {"msg": "x"}}, proto.TOOL_RESULT)
    check("list-only token can browse but TOOL_CALL still refused (missing_invoke_scope 403)",
          p.get("ok") is False and p.get("error") == "missing_invoke_scope" and p.get("code") == 403, str(p))

    # ---- TOOL_CALL: per-tool actions ----
    p = await rpc(ri, wi, proto.TOOL_CALL, {"token": tok_i, "tool_id": "guarded", "args": {"msg": "x"}}, proto.TOOL_RESULT)
    check("per-tool actions enforced: invoke-only token refused on invoke+list tool (missing_action_scope 403)",
          p.get("ok") is False and p.get("error") == "missing_action_scope" and p.get("code") == 403, str(p))

    p = await rpc(rf, wf, proto.TOOL_CALL, {"token": tok_f, "tool_id": "guarded", "args": {"msg": "hi"}}, proto.TOOL_RESULT)
    check("per-tool actions satisfied: full token calls invoke+list tool",
          p.get("ok") is True and p.get("result") == {"echo": "hi"}, str(p))

    p = await rpc(rf, wf, proto.TOOL_CALL, {"token": tok_f, "tool_id": "vault", "args": {"msg": "x"}}, proto.TOOL_RESULT)
    check("per-tool actions enforced: custom action not covered by token (missing_action_scope 403)",
          p.get("ok") is False and p.get("error") == "missing_action_scope" and p.get("code") == 403, str(p))

    # A capability token minted out-of-band (signed directly with the server
    # key, as mint_token.py does with an issuer key) carrying the custom
    # action IS honored - enforcement compares against the presented token.
    now = datetime.now(timezone.utc).timestamp()
    direct = crypto.sign_token({
        "cid": "full", "client": "test", "scopes": [INVOKE, LIST, CUSTOM_ACTION],
        "nbf": now, "exp": now + 60,
    }, server_key)
    p = await rpc(rf, wf, proto.TOOL_CALL, {"token": direct, "tool_id": "vault", "args": {"msg": "open"}}, proto.TOOL_RESULT)
    check("token carrying the custom action can call the vault tool",
          p.get("ok") is True and p.get("result") == {"echo": "open"}, str(p))

    # ---- full-scope end-to-end flow unchanged ----
    p = await rpc(rf, wf, proto.TOOL_DEF, {"token": tok_f, "tool_id": "echo"}, proto.TOOL_DEF_RESULT)
    ok_def = p.get("ok") is True
    p = await rpc(rf, wf, proto.TOOL_CALL, {"token": tok_f, "tool_id": "echo", "args": {"msg": "hello"}}, proto.TOOL_RESULT)
    ok_echo = p.get("ok") is True and p.get("result") == {"echo": "hello"}
    p = await rpc(rf, wf, proto.TOOL_CALL, {"token": tok_f, "tool_id": "add", "args": {"a": "3", "b": "5"}}, proto.TOOL_RESULT)
    ok_add = p.get("ok") is True and p.get("result") == {"sum": 8}
    check("full-scope flow unchanged: TOOL_DEF + echo + add('3','5') coerced to 8",
          ok_def and ok_echo and ok_add, f"def={ok_def} echo={ok_echo} add={ok_add}")

    for w in (wi, wl, wf):
        w.close()
        await w.wait_closed()
    server.close()
    await server.wait_closed()

    print(f"{PASS} passed, {FAIL} failed")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    asyncio.run(main())
