"""MCP-N v2 end-to-end and security test suite (no external test framework).

Part A: in-process protocol tests against the real MCPServer.handle + crypto.
Part B: subprocess roundtrip proving server.py + client.py actually run via CLI.

Run:  python test_roundtrip.py
"""
import asyncio
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cryptography.hazmat.primitives.asymmetric import ed25519

import crypto
import protocol as proto
import server as srv

HERE = os.path.dirname(os.path.abspath(__file__))
PASS = 0
FAIL = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  PASS  {name}")
    else:
        FAIL += 1
        print(f"  FAIL  {name}   {detail}")


def make_credential(key, cid="cli-demo", scopes=("mcp:tools:invoke",), nonce=None):
    now = datetime.now(timezone.utc).timestamp()
    return crypto.sign_token({
        "cid": cid, "client": "test", "scopes": list(scopes),
        "nonce": nonce or str(uuid.uuid4()), "nbf": now, "exp": now + 120,
    }, key)


async def do_auth(port, credential, cid="cli-demo"):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(proto.encode_message(proto.HELLO, {"identity": {"cid": cid, "client": "test"}}))
    await writer.drain()
    writer.write(proto.encode_message(proto.AUTH, {"credential": credential}))
    await writer.drain()
    resp = await proto.async_decode_message(reader)
    return reader, writer, resp


async def part_a():
    global PASS, FAIL
    server_key = ed25519.Ed25519PrivateKey.generate()
    good_client = ed25519.Ed25519PrivateKey.generate()
    listonly_client = ed25519.Ed25519PrivateKey.generate()
    evil_client = ed25519.Ed25519PrivateKey.generate()

    clients = {
        "cli-demo": {"public_key": good_client.public_key(), "scopes": ["mcp:tools:invoke", "mcp:tools:list"]},
        "listonly": {"public_key": listonly_client.public_key(), "scopes": ["mcp:tools:list"]},
    }
    s = srv.MCPServer(host="127.0.0.1", port=0, signing_key=server_key, clients=clients)
    s.register_tool("echo", lambda msg: {"echo": msg}, "echo",
                    schema={"type": "object", "properties": {"msg": {"type": "string"}}, "required": ["msg"]})
    s.register_tool("add", lambda a, b: {"sum": a + b}, "add",
                    schema={"type": "object", "properties": {"a": {"type": "number"}, "b": {"type": "number"}}, "required": ["a", "b"]})
    server = await asyncio.start_server(s.handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]

    # 1. good client: AUTH -> CAPS -> echo -> add (string args) -> add (int args) -> TOOL_DEF
    r, w, resp = await do_auth(port, make_credential(good_client, scopes=("mcp:tools:invoke", "mcp:tools:list")))
    ok = resp["type"] == proto.AUTH and resp["payload"].get("ok")
    check("good client AUTH ok", ok, str(resp))
    token = resp["payload"].get("token")

    w.write(proto.encode_message(proto.CAPS, {"token": token})); await w.drain()
    caps = await proto.async_decode_message(r)
    check("CAPS lists echo+add",
          caps["payload"].get("ok") and set(caps["payload"].get("tools", {})) == {"echo", "add"},
          str(caps))

    w.write(proto.encode_message(proto.TOOL_CALL, {"token": token, "tool_id": "echo", "args": {"msg": "hello"}})); await w.drain()
    er = await proto.async_decode_message(r)
    check("echo returns hello", er["payload"].get("ok") and er["payload"]["result"] == {"echo": "hello"}, str(er))

    # the original bug: '3'+'5' == '35'. Server must coerce string args by schema -> 8.
    w.write(proto.encode_message(proto.TOOL_CALL, {"token": token, "tool_id": "add", "args": {"a": "3", "b": "5"}})); await w.drain()
    ar = await proto.async_decode_message(r)
    check("add('3','5') coerced to 8", ar["payload"].get("ok") and ar["payload"]["result"] == {"sum": 8}, str(ar))

    w.write(proto.encode_message(proto.TOOL_CALL, {"token": token, "tool_id": "add", "args": {"a": 3, "b": 5}})); await w.drain()
    ar2 = await proto.async_decode_message(r)
    check("add(3,5) == 8", ar2["payload"].get("ok") and ar2["payload"]["result"] == {"sum": 8}, str(ar2))

    # the capability token must be REUSABLE across calls (not one-time)
    w.write(proto.encode_message(proto.TOOL_CALL, {"token": token, "tool_id": "echo", "args": {"msg": "again"}})); await w.drain()
    er2 = await proto.async_decode_message(r)
    check("token reusable across calls", er2["payload"].get("ok") and er2["payload"]["result"] == {"echo": "again"}, str(er2))

    w.write(proto.encode_message(proto.TOOL_DEF, {"token": token, "tool_id": "add"})); await w.drain()
    td = await proto.async_decode_message(r)
    check("TOOL_DEF returns add schema", td["type"] == proto.TOOL_DEF_RESULT and td["payload"].get("ok") and td["payload"]["schema"]["type"] == "object", str(td))

    w.close(); await w.wait_closed()

    # 2. credential nonce replay: same credential twice -> second rejected
    cred = make_credential(good_client, nonce="replay-nonce-1")
    _, w1, resp1 = await do_auth(port, cred)
    check("first use of credential ok", resp1["payload"].get("ok"), str(resp1))
    w1.close(); await w1.wait_closed()
    _, w2, resp2 = await do_auth(port, cred)
    check("credential replay rejected", resp2["payload"].get("ok") is False and resp2["payload"].get("error") == "bad_or_expired_credential", str(resp2))
    w2.close(); await w2.wait_closed()

    # 3. unregistered key -> AUTH rejected
    _, w3, resp3 = await do_auth(port, make_credential(evil_client))
    check("unknown client key rejected", resp3["payload"].get("ok") is False, str(resp3))
    w3.close(); await w3.wait_closed()

    # 4. list-only client: AUTH ok, but TOOL_CALL denied (missing invoke scope)
    r4, w4, resp4 = await do_auth(port, make_credential(listonly_client, cid="listonly", scopes=("mcp:tools:list",)))
    check("list-only client AUTH ok", resp4["payload"].get("ok"), str(resp4))
    if resp4["payload"].get("ok"):
        tok4 = resp4["payload"]["token"]
        w4.write(proto.encode_message(proto.TOOL_CALL, {"token": tok4, "tool_id": "echo", "args": {"msg": "x"}})); await w4.drain()
        tr4 = await proto.async_decode_message(r4)
        check("list-only client denied invoke", tr4["payload"].get("ok") is False and tr4["payload"].get("error") == "missing_invoke_scope", str(tr4))
    w4.close(); await w4.wait_closed()

    # 5. scope escalation: request a scope the server does not mint
    _, w5, resp5 = await do_auth(port, make_credential(good_client, scopes=("mcp:admin:all",)))
    check("unknown scope not granted", resp5["payload"].get("ok") is False and resp5["payload"].get("error") == "no authorized scopes", str(resp5))
    w5.close(); await w5.wait_closed()

    # 6. tampered capability token -> unauthorized
    if ok:
        r6, w6, _ = await do_auth(port, make_credential(good_client))
        tampered = token + "x"
        w6.write(proto.encode_message(proto.TOOL_CALL, {"token": tampered, "tool_id": "echo", "args": {"msg": "x"}})); await w6.drain()
        tr6 = await proto.async_decode_message(r6)
        check("tampered token rejected", tr6["payload"].get("ok") is False and tr6["payload"].get("error") == "unauthorized", str(tr6))
        w6.close(); await w6.wait_closed()

    # 7. oversized message -> framing rejected (connection closed, no OOM)
    raw_r, raw_w = await asyncio.open_connection("127.0.0.1", port)
    raw_w.write(struct.pack("<I", proto.MAX_MESSAGE_SIZE + 1) + b""); await raw_w.drain()
    data = await asyncio.wait_for(raw_r.read(100), timeout=3)
    check("oversized header rejected", data == b"", repr(data))
    raw_w.close(); await raw_w.wait_closed()

    server.close(); await server.wait_closed()


def wait_port(host, port, timeout=20.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def part_b():
    py = sys.executable
    with tempfile.TemporaryDirectory() as td:
        sk = os.path.join(td, "server_key.pem")
        sp = os.path.join(td, "server_pub.pem")
        ck = os.path.join(td, "client_key.pem")
        cj = os.path.join(td, "clients.json")
        subprocess.run([py, "keygen.py", "server", "--key-out", sk, "--pub-out", sp], cwd=HERE, check=True, capture_output=True, text=True)
        subprocess.run([py, "keygen.py", "client", "--cid", "cli-demo", "--key-out", ck, "--clients", cj], cwd=HERE, check=True, capture_output=True, text=True)

        proc = None
        ready = False
        for _attempt in range(3):
            s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
            proc = subprocess.Popen(
                [py, "server.py", "--host", "127.0.0.1", "--port", str(port), "--clients", cj, "--signing-key", sk],
                cwd=HERE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            if wait_port("127.0.0.1", port, timeout=20.0):
                ready = True
                break
            proc.terminate()
            try:
                proc.communicate(timeout=5)
            except Exception:
                proc.kill()
        check("CLI server started", ready)

        try:
            base = [py, "client.py", "--port", str(port), "--client-key", ck, "--server-pubkey", sp]

            out = subprocess.run(base + ["--tool", "echo", "--arg", "msg=hello"], cwd=HERE, capture_output=True, text=True, timeout=30)
            check("CLI echo -> hello", out.returncode == 0 and '"echo": "hello"' in out.stdout, out.stdout + out.stderr)

            out2 = subprocess.run(base + ["--tool", "add", "--arg", "a=3", "--arg", "b=5"], cwd=HERE, capture_output=True, text=True, timeout=30)
            check("CLI add(3,5) -> 8", out2.returncode == 0 and '"sum": 8' in out2.stdout, out2.stdout + out2.stderr)

            out3 = subprocess.run(base + ["--tool-def", "add"], cwd=HERE, capture_output=True, text=True, timeout=30)
            check("CLI TOOL_DEF add", out3.returncode == 0 and '"schema"' in out3.stdout and '"type": "object"' in out3.stdout, out3.stdout + out3.stderr)

            out4 = subprocess.run(base + [], cwd=HERE, capture_output=True, text=True, timeout=30)
            check("CLI lists tools", out4.returncode == 0 and "echo" in out4.stdout and "add" in out4.stdout, out4.stdout + out4.stderr)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()


async def amain():
    print("== Part A: in-process security tests ==")
    await part_a()
    print("== Part B: subprocess CLI roundtrip ==")
    part_b()
    print(f"{PASS} passed, {FAIL} failed")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    asyncio.run(amain())
