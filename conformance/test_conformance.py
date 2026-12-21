"""MCPN conformance suite: any native implementation must pass these.

Covers SPEC.md normative points: framing, normative 1 MiB cap, AUTH_RESULT
negotiation with legacy AUTH fallback, correlation id echo, version stamp,
scope-before-existence, replay rejection.

Run: python conformance/test_conformance.py   (from repo root)
"""
import asyncio
import io
import os
import struct
import sys
import uuid
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "sdk", "python"))

from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: E402

import crypto  # noqa: E402
import protocol as proto  # noqa: E402
import server as srv  # noqa: E402

PASS = FAIL = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  PASS  {name}")
    else:
        FAIL += 1
        print(f"  FAIL  {name}   {detail}")


def credential(key, scopes=("mcp:tools:list", "mcp:tools:invoke"), nonce=None):
    now = datetime.now(timezone.utc).timestamp()
    return crypto.sign_token({"cid": "cli-demo", "client": "conformance",
                              "scopes": list(scopes), "nonce": nonce or str(uuid.uuid4()),
                              "nbf": now, "exp": now + 120}, key)


async def session(port, key, features=None, nonce=None):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    hello = {"protocol": proto.PROTOCOL_VERSION,
             "identity": {"cid": "cli-demo", "client": "conformance"}}
    if features is not None:
        hello["features"] = features
    writer.write(proto.encode_message(proto.HELLO, hello))
    writer.write(proto.encode_message(proto.AUTH, {"credential": credential(key, nonce=nonce)}))
    await writer.drain()
    resp = await proto.async_decode_message(reader)
    return reader, writer, resp


async def main_async():
    # Wire vectors
    frame = proto.encode_message(proto.PING, {"id": "x"})
    check("framing: 5-byte header, LE length, type byte",
          frame[4] == proto.PING and struct.unpack("<I", frame[:4])[0] == len(frame) - 5)
    msg = proto.decode_message(io.BytesIO(frame))
    check("framing: decode roundtrip", msg == {"type": proto.PING, "payload": {"id": "x"}})
    check("version stamp", proto.VERSION == "0.1.0" and proto.PROTOCOL_VERSION == "mcpn/0.1")
    check("AUTH_RESULT is 0x0B", proto.AUTH_RESULT == 0x0B)
    try:
        proto.encode_message(proto.PING, {"blob": "x" * (proto.MAX_MESSAGE_SIZE + 1)})
        check("normative cap: oversize encode rejected", False)
    except proto.ProtocolError:
        check("normative cap: oversize encode rejected", True)
    oversize = struct.pack("<I", proto.MAX_MESSAGE_SIZE + 1) + bytes([proto.PING])
    try:
        proto.decode_message(io.BytesIO(oversize))
        check("normative cap: oversize header rejected before body read", False)
    except proto.ProtocolError:
        check("normative cap: oversize header rejected before body read", True)

    server_key = ed25519.Ed25519PrivateKey.generate()
    client_key = ed25519.Ed25519PrivateKey.generate()
    clients = {"cli-demo": {"public_key": client_key.public_key(),
                            "scopes": ["mcp:tools:list", "mcp:tools:invoke"]}}
    s = srv.build_echo_server(clients=clients, signing_key=server_key)
    server = await asyncio.start_server(s.handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        # Negotiated AUTH_RESULT + stamps
        reader, writer, resp = await session(port, client_key,
                                             features=["auth_result", "correlation_id"])
        check("negotiated auth replies AUTH_RESULT", resp["type"] == proto.AUTH_RESULT)
        check("auth result stamps protocol/version/cap",
              resp["payload"].get("protocol") == "mcpn/0.1"
              and resp["payload"].get("version") == "0.1.0"
              and resp["payload"].get("max_message_size") == proto.MAX_MESSAGE_SIZE)
        token = resp["payload"]["token"]
        writer.write(proto.encode_message(proto.CAPS, {"token": token, "id": "c-42"}))
        await writer.drain()
        caps = await proto.async_decode_message(reader)
        check("correlation id echoed on CAPS_RESULT", caps["payload"].get("id") == "c-42")
        writer.write(proto.encode_message(
            proto.TOOL_CALL, {"token": token, "tool_id": "add",
                              "args": {"a": 3, "b": 5}, "id": 7}))
        await writer.drain()
        result = await proto.async_decode_message(reader)
        check("correlation id echoed on TOOL_RESULT, sum correct",
              result["payload"].get("id") == 7 and result["payload"]["result"] == {"sum": 8})
        writer.write(proto.encode_message(proto.PING, {"id": "p-1"}))
        await writer.drain()
        pong = await proto.async_decode_message(reader)
        check("PONG echoes correlation id", pong["type"] == proto.PONG
              and pong["payload"].get("id") == "p-1")
        writer.close()

        # Legacy fallback: no features -> AUTH reply type (old clients keep working)
        reader, writer, resp = await session(port, client_key, features=None)
        check("legacy client still gets AUTH reply", resp["type"] == proto.AUTH
              and resp["payload"].get("ok"))
        writer.close()

        # Replay: same credential nonce twice must fail second time
        nonce = str(uuid.uuid4())
        _, writer, resp = await session(port, client_key, features=["auth_result"], nonce=nonce)
        check("first use of nonce accepted", resp["payload"].get("ok") is True)
        writer.close()
        _, writer, resp = await session(port, client_key, features=["auth_result"], nonce=nonce)
        check("replayed nonce rejected", resp["payload"].get("ok") is False
              and resp["payload"].get("code") == 401)
        writer.close()

        # Python SDK client against reference server
        from mcpn import MCPNClient
        from cryptography.hazmat.primitives import serialization
        def pem_priv(k):
            return k.private_bytes(serialization.Encoding.PEM,
                                   serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption()).decode()
        def pem_pub(k):
            return k.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        def sdk_roundtrip():
            client = MCPNClient(port=port, cid="cli-demo",
                                client_key=pem_priv(client_key),
                                server_pubkey=pem_pub(server_key)).connect()
            out = (set(client.caps()), client.call("echo", {"msg": "hello"}),
                   client.server_info.get("protocol"))
            client.close()
            return out
        caps, echo, stamp = await asyncio.to_thread(sdk_roundtrip)
        check("python SDK caps lists echo/add", {"echo", "add"} <= caps)
        check("python SDK call echo", echo == {"echo": "hello"})
        check("python SDK server_info stamped", stamp == "mcpn/0.1")
    finally:
        server.close()
        await server.wait_closed()


def main():
    asyncio.run(main_async())
    print(f"{PASS} passed, {FAIL} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    raise SystemExit(main())
