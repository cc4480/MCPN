"""MCP-N (Nexus Protocol) v2 - reference server.

Authentication model (asymmetric, no per-session state):
  - Each client holds an Ed25519 PRIVATE key and proves its cid by signing a
    short-lived credential. The server holds the client's PUBLIC key in a static
    registry (clients.json), so possession of the private key = proof of identity.
  - The server issues a short-lived, server-signed capability token carrying the
    client's GRANTED scopes. Scopes are server-filtered: the client may request,
    but the server grants only what policy allows for that cid.
  - The AUTH credential carries a one-time nonce; the server records it so a
    captured credential cannot be replayed to mint a second token. The capability
    token itself is REUSABLE for its TTL - that is its whole purpose, so it is
    not one-time.

Run:
    python keygen.py server --key-out server_key.pem --pub-out server_pub.pem
    python keygen.py client --cid cli-demo --key-out client_key.pem --clients clients.json
    python server.py --host 127.0.0.1 --port 8080 --clients clients.json --signing-key server_key.pem
"""
import argparse
import asyncio
import inspect
import json
import os
import ssl
import sys
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional

import jsonschema

from . import crypto  # noqa: E402
from .protocol import (  # noqa: E402
    AUTH, AUTH_RESULT, CAPS, CAPS_RESULT, HELLO, MAX_MESSAGE_SIZE, PING, PONG,
    PROTOCOL_VERSION, ProtocolError, TOOL_CALL, TOOL_DEF, TOOL_DEF_RESULT,
    TOOL_RESULT, VERSION, async_decode_message, encode_message,
)
from .crypto import peek_payload, sign_token, verify_token  # noqa: E402

# Scopes this server is willing to mint at all.
ALLOWED_SCOPES = {"mcp:tools:invoke", "mcp:tools:list"}


def load_clients(path: Optional[str]) -> Dict[str, Dict[str, Any]]:
    """Parse clients.json into {cid: {"public_key": key, "scopes": [...]}}."""
    if not path:
        return {}
    with open(path, "r", encoding="utf-8") as f:
        raw = json.load(f)
    out: Dict[str, Dict[str, Any]] = {}
    for cid, cfg in raw.get("clients", {}).items():
        pem = cfg.get("public_key")
        if not pem:
            raise ValueError(f"client {cid!r} has no public_key")
        out[cid] = {
            "public_key": crypto.load_public_key(pem),
            "scopes": list(cfg.get("scopes", [])),
        }
    return out


def _coerce_value(value, js_type):
    if value is None or not isinstance(value, str):
        return value
    if js_type == "number":
        try:
            return float(value) if ("." in value or "e" in value.lower()) else int(value)
        except ValueError:
            return value
    if js_type == "integer":
        try:
            return int(value)
        except ValueError:
            return value
    if js_type == "boolean":
        if value.lower() == "true":
            return True
        if value.lower() == "false":
            return False
        return value
    if js_type in ("object", "array"):
        try:
            return json.loads(value)
        except (json.JSONDecodeError, ValueError):
            return value
    return value


def coerce_by_schema(args, schema):
    """Coerce string args to the types declared in the tool's JSON schema."""
    if not isinstance(args, dict) or not isinstance(schema, dict):
        return args
    props = schema.get("properties") or {}
    out = dict(args)
    for key, subschema in props.items():
        if key not in out or not isinstance(subschema, dict):
            continue
        js_type = subschema.get("type")
        if isinstance(js_type, list):
            js_type = next((t for t in js_type if t != "string"), js_type[0])
        out[key] = _coerce_value(out[key], js_type)
    return out


class MCPServer:
    """Native MCPN server. Register tools, then serve. No adapter needed."""
    def __init__(self, host: str = "127.0.0.1", port: int = 8080,
                 signing_key=None, clients: Optional[dict] = None,
                 max_connections: int = 100, idle_timeout: float = 300.0,
                 token_ttl: float = 900.0):
        self.host = host
        self.port = port
        self.signing_key = signing_key or _load_or_generate_signing_key(None)
        self.public_key = self.signing_key.public_key()
        self.clients: Dict[str, Dict[str, Any]] = clients or {}
        self.token_ttl = token_ttl
        self.tools: Dict[str, Dict[str, Any]] = {}
        self._capability_cache: Optional[Dict[str, Any]] = None
        self._connection_semaphore = asyncio.Semaphore(max_connections)
        self.idle_timeout = idle_timeout
        self._nonce_cache: Dict[str, float] = {}
        self._nonce_ttl = 300.0

    # ---- tool registry ----

    def register_tool(self, name, func, desc, actions=("mcp:tools:invoke",), schema=None):
        if schema is None:
            sig = inspect.signature(func)
            properties = {}
            required = []
            for param_name, param in sig.parameters.items():
                if param.annotation != inspect.Parameter.empty:
                    json_type = "string"
                    if param.annotation in (int, float):
                        json_type = "number"
                    elif param.annotation is bool:
                        json_type = "boolean"
                    elif param.annotation in (list, tuple):
                        json_type = "array"
                    elif param.annotation is dict:
                        json_type = "object"
                    properties[param_name] = {"type": json_type}
                if param.default is inspect.Parameter.empty:
                    required.append(param_name)
            schema = {"type": "object", "properties": properties, "required": required}
        self.tools[name] = {"desc": desc, "actions": list(actions), "func": func, "schema": schema}
        self._capability_cache = None

    def capability_index(self):
        if self._capability_cache is None:
            self._capability_cache = {
                name: {"desc": t["desc"], "actions": t["actions"]}
                for name, t in self.tools.items()
            }
        return self._capability_cache

    # ---- credential nonce replay cache (single-instance) ----

    def _cleanup_nonces(self):
        now = datetime.now(timezone.utc).timestamp()
        expired = [n for n, exp in self._nonce_cache.items() if exp < now]
        for n in expired:
            del self._nonce_cache[n]

    def _nonce_seen(self, nonce):
        self._cleanup_nonces()
        return nonce in self._nonce_cache

    def _record_nonce(self, nonce, ttl=None):
        if not nonce:
            return
        self._nonce_cache[nonce] = datetime.now(timezone.utc).timestamp() + (ttl or self._nonce_ttl)

    # ---- auth ----

    def _authenticate(self, credential):
        """Verify a client-signed credential against the registry, exactly once."""
        peek = peek_payload(credential)
        if not peek:
            return None
        cid = peek.get("cid")
        entry = self.clients.get(cid)
        if not entry:
            return None
        payload = verify_token(credential, entry["public_key"])
        if not payload or payload.get("cid") != cid:
            return None
        nonce = payload.get("nonce")
        if not nonce or self._nonce_seen(nonce):
            return None
        remaining = max(0.0, float(payload.get("exp", 0)) - datetime.now(timezone.utc).timestamp())
        self._record_nonce(nonce, ttl=min(remaining, self._nonce_ttl))
        return payload

    def _issue_token(self, creds):
        cid = creds.get("cid")
        entry = self.clients.get(cid, {})
        requested = creds.get("scopes") or []
        granted = [s for s in requested if s in ALLOWED_SCOPES and s in entry.get("scopes", [])]
        now = datetime.now(timezone.utc).timestamp()
        token = sign_token({
            "jti": str(uuid.uuid4()),
            "cid": cid,
            "client": creds.get("client"),
            "scopes": granted,
            "nbf": now,
            "exp": now + self.token_ttl,
        }, self.signing_key)
        return token, granted

    def _verify_capability(self, payload):
        token = payload.get("token")
        if not token:
            return None
        return verify_token(token, self.public_key)

    # ---- connection handling ----

    async def handle(self, reader, writer):
        addr = writer.get_extra_info("peername")
        try:
            await self._run(reader, writer, addr)
        except (ProtocolError, EOFError, ConnectionError) as e:
            print(f"[{addr}] protocol error: {e}", file=sys.stderr)
        except Exception:
            print(f"[{addr}] unexpected error", file=sys.stderr)
            import traceback
            traceback.print_exc()
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _run(self, reader, writer, addr):
        async with self._connection_semaphore:
            hello = await asyncio.wait_for(async_decode_message(reader), timeout=self.idle_timeout)
            if hello["type"] != HELLO:
                raise ProtocolError(f"expected HELLO, got {hello['type']}")
            features = hello["payload"].get("features") or []
            auth_reply_type = AUTH_RESULT if "auth_result" in features else AUTH

            auth = await asyncio.wait_for(async_decode_message(reader), timeout=self.idle_timeout)
            if auth["type"] != AUTH:
                raise ProtocolError("expected AUTH")
            credential = auth["payload"].get("credential")
            if not credential:
                raise ProtocolError("AUTH without credential")

            creds = self._authenticate(credential)
            if creds is None:
                await self._send(auth_reply_type, {"ok": False, "error": "bad_or_expired_credential", "code": 401, "protocol": PROTOCOL_VERSION, "version": VERSION}, writer)
                return
            token, granted = self._issue_token(creds)
            if not granted:
                await self._send(auth_reply_type, {"ok": False, "error": "no authorized scopes", "code": 403, "protocol": PROTOCOL_VERSION, "version": VERSION}, writer)
                return
            await self._send(auth_reply_type, {"ok": True, "token": token, "scopes": granted, "protocol": PROTOCOL_VERSION, "version": VERSION, "max_message_size": MAX_MESSAGE_SIZE, "features": ["auth_result", "correlation_id"]}, writer)

            while True:
                try:
                    msg = await asyncio.wait_for(async_decode_message(reader), timeout=self.idle_timeout)
                except asyncio.TimeoutError:
                    await self._send(PONG, {}, writer)
                    continue
                t = msg["type"]
                if t == PING:
                    await self._send(PONG, {}, writer, req_id=msg["payload"].get("id"))
                elif t == CAPS:
                    caps_creds = self._verify_capability(msg["payload"])
                    if not caps_creds:
                        await self._send(CAPS_RESULT, {"ok": False, "error": "unauthorized", "code": 401}, writer, req_id=msg["payload"].get("id"))
                        continue
                    if "mcp:tools:list" not in caps_creds.get("scopes", []):
                        await self._send(CAPS_RESULT, {"ok": False, "error": "missing_list_scope", "code": 403}, writer, req_id=msg["payload"].get("id"))
                        continue
                    await self._send(CAPS_RESULT, {"ok": True, "tools": self.capability_index()}, writer, req_id=msg["payload"].get("id"))
                elif t == TOOL_DEF:
                    await self._handle_tool_def(msg["payload"], writer)
                elif t == TOOL_CALL:
                    await self._handle_tool_call(msg["payload"], writer)
                else:
                    raise ProtocolError(f"unexpected {t} after auth")

    async def _send(self, t, payload, writer, req_id=None):
        if req_id is not None:
            payload = {**payload, "id": req_id}
        writer.write(encode_message(t, payload))
        await writer.drain()

    async def _handle_tool_def(self, payload, writer):
        req_id = payload.get("id")
        token = payload.get("token")
        tool_id = payload.get("tool_id")
        if not token or not tool_id:
            await self._send(TOOL_DEF_RESULT, {"ok": False, "error": "missing token or tool_id", "code": 401}, writer, req_id=req_id)
            return
        creds = verify_token(token, self.public_key)
        if not creds:
            await self._send(TOOL_DEF_RESULT, {"ok": False, "error": "unauthorized", "code": 401}, writer, req_id=req_id)
            return
        if "mcp:tools:list" not in creds.get("scopes", []):
            await self._send(TOOL_DEF_RESULT, {"ok": False, "error": "missing_list_scope", "code": 403}, writer, req_id=req_id)
            return
        tool = self.tools.get(tool_id)
        if not tool:
            await self._send(TOOL_DEF_RESULT, {"ok": False, "error": "schema_not_found", "code": 404}, writer, req_id=req_id)
            return
        await self._send(TOOL_DEF_RESULT, {"ok": True, "tool_id": tool_id, "schema": tool["schema"], "actions": tool["actions"]}, writer, req_id=req_id)

    async def _handle_tool_call(self, payload, writer):
        req_id = payload.get("id")
        token = payload.get("token")
        tool_id = payload.get("tool_id")
        args = payload.get("args") or {}
        if not token or not tool_id:
            await self._send(TOOL_RESULT, {"ok": False, "error": "missing token or tool_id", "code": 401}, writer, req_id=req_id)
            return
        creds = verify_token(token, self.public_key)
        if not creds:
            await self._send(TOOL_RESULT, {"ok": False, "error": "unauthorized", "code": 401}, writer, req_id=req_id)
            return
        if "mcp:tools:invoke" not in creds.get("scopes", []):
            await self._send(TOOL_RESULT, {"ok": False, "error": "missing_invoke_scope", "code": 403}, writer, req_id=req_id)
            return
        tool = self.tools.get(tool_id)
        if not tool:
            await self._send(TOOL_RESULT, {"ok": False, "error": "tool_not_found", "code": 404}, writer, req_id=req_id)
            return
        missing_actions = [a for a in tool.get("actions", []) if a not in creds.get("scopes", [])]
        if missing_actions:
            await self._send(TOOL_RESULT, {"ok": False, "error": "missing_action_scope", "code": 403}, writer, req_id=req_id)
            return
        schema = tool.get("schema")
        if schema is not None:
            args = coerce_by_schema(args, schema)
            try:
                jsonschema.validate(instance=args, schema=schema)
            except jsonschema.ValidationError as e:
                await self._send(TOOL_RESULT, {"ok": False, "error": f"invalid arguments: {e.message}", "code": 400}, writer, req_id=req_id)
                return
        try:
            result = await asyncio.wait_for(asyncio.to_thread(tool["func"], **args), timeout=30)
            await self._send(TOOL_RESULT, {"ok": True, "result": result}, writer, req_id=req_id)
        except asyncio.TimeoutError:
            await self._send(TOOL_RESULT, {"ok": False, "error": "tool execution timed out", "code": 504}, writer, req_id=req_id)
        except Exception as e:
            await self._send(TOOL_RESULT, {"ok": False, "error": f"internal_error: {e}", "code": 500}, writer, req_id=req_id)


def _load_or_generate_signing_key(src):
    if src:
        try:
            return crypto.load_private_key(src)
        except Exception as e:
            print(f"failed to load signing key: {e}", file=sys.stderr)
            sys.exit(1)
    from cryptography.hazmat.primitives.asymmetric import ed25519
    key = ed25519.Ed25519PrivateKey.generate()
    print("[WARN] no signing key; generated an ephemeral one", file=sys.stderr)
    print("[WARN] public key:", file=sys.stderr)
    print(crypto.public_pem(key.public_key()), file=sys.stderr)
    return key


def build_echo_server(clients=None, signing_key=None):
    srv = MCPServer(clients=clients or {}, signing_key=signing_key)
    srv.register_tool(
        "echo", lambda msg: {"echo": msg}, "Echo back the input message",
        schema={"type": "object", "properties": {"msg": {"type": "string"}}, "required": ["msg"]},
    )
    srv.register_tool(
        "add", lambda a, b: {"sum": a + b}, "Add two numbers a and b",
        schema={"type": "object", "properties": {"a": {"type": "number"}, "b": {"type": "number"}}, "required": ["a", "b"]},
    )
    srv.register_tool(
        "process_0", lambda input, mode=0: {"output": input.upper() if mode == 0 else input.lower(), "mode": mode}, "Process data variant 0",
        schema={"type": "object", "properties": {"input": {"type": "string"}, "mode": {"type": "integer"}}, "required": ["input"]}
    )
    srv.register_tool(
        "process_1", lambda input, mode=0: {"output": input.upper() if mode == 0 else input.lower(), "mode": mode}, "Process data variant 1",
        schema={"type": "object", "properties": {"input": {"type": "string"}, "mode": {"type": "integer"}}, "required": ["input"]}
    )
    srv.register_tool(
        "process_2", lambda input, mode=0: {"output": input.upper() if mode == 0 else input.lower(), "mode": mode}, "Process data variant 2",
        schema={"type": "object", "properties": {"input": {"type": "string"}, "mode": {"type": "integer"}}, "required": ["input"]}
    )
    srv.register_tool(
        "process_3", lambda input, mode=0: {"output": input.upper() if mode == 0 else input.lower(), "mode": mode}, "Process data variant 3",
        schema={"type": "object", "properties": {"input": {"type": "string"}, "mode": {"type": "integer"}}, "required": ["input"]}
    )
    srv.register_tool(
        "process_4", lambda input, mode=0: {"output": input.upper() if mode == 0 else input.lower(), "mode": mode}, "Process data variant 4",
        schema={"type": "object", "properties": {"input": {"type": "string"}, "mode": {"type": "integer"}}, "required": ["input"]}
    )
    srv.register_tool(
        "process_5", lambda input, mode=0: {"output": input.upper() if mode == 0 else input.lower(), "mode": mode}, "Process data variant 5",
        schema={"type": "object", "properties": {"input": {"type": "string"}, "mode": {"type": "integer"}}, "required": ["input"]}
    )
    srv.register_tool(
        "process_6", lambda input, mode=0: {"output": input.upper() if mode == 0 else input.lower(), "mode": mode}, "Process data variant 6",
        schema={"type": "object", "properties": {"input": {"type": "string"}, "mode": {"type": "integer"}}, "required": ["input"]}
    )
    srv.register_tool(
        "process_7", lambda input, mode=0: {"output": input.upper() if mode == 0 else input.lower(), "mode": mode}, "Process data variant 7",
        schema={"type": "object", "properties": {"input": {"type": "string"}, "mode": {"type": "integer"}}, "required": ["input"]}
    )
    srv.register_tool(
        "process_8", lambda input, mode=0: {"output": input.upper() if mode == 0 else input.lower(), "mode": mode}, "Process data variant 8",
        schema={"type": "object", "properties": {"input": {"type": "string"}, "mode": {"type": "integer"}}, "required": ["input"]}
    )
    srv.register_tool(
        "process_9", lambda input, mode=0: {"output": input.upper() if mode == 0 else input.lower(), "mode": mode}, "Process data variant 9",
        schema={"type": "object", "properties": {"input": {"type": "string"}, "mode": {"type": "integer"}}, "required": ["input"]}
    )
    srv.register_tool(
        "process_10", lambda input, mode=0: {"output": input.upper() if mode == 0 else input.lower(), "mode": mode}, "Process data variant 10",
        schema={"type": "object", "properties": {"input": {"type": "string"}, "mode": {"type": "integer"}}, "required": ["input"]}
    )
    srv.register_tool(
        "process_11", lambda input, mode=0: {"output": input.upper() if mode == 0 else input.lower(), "mode": mode}, "Process data variant 11",
        schema={"type": "object", "properties": {"input": {"type": "string"}, "mode": {"type": "integer"}}, "required": ["input"]}
    )
    srv.register_tool(
        "process_12", lambda input, mode=0: {"output": input.upper() if mode == 0 else input.lower(), "mode": mode}, "Process data variant 12",
        schema={"type": "object", "properties": {"input": {"type": "string"}, "mode": {"type": "integer"}}, "required": ["input"]}
    )
    srv.register_tool(
        "process_13", lambda input, mode=0: {"output": input.upper() if mode == 0 else input.lower(), "mode": mode}, "Process data variant 13",
        schema={"type": "object", "properties": {"input": {"type": "string"}, "mode": {"type": "integer"}}, "required": ["input"]}
    )
    srv.register_tool(
        "process_14", lambda input, mode=0: {"output": input.upper() if mode == 0 else input.lower(), "mode": mode}, "Process data variant 14",
        schema={"type": "object", "properties": {"input": {"type": "string"}, "mode": {"type": "integer"}}, "required": ["input"]}
    )
    srv.register_tool(
        "process_15", lambda input, mode=0: {"output": input.upper() if mode == 0 else input.lower(), "mode": mode}, "Process data variant 15",
        schema={"type": "object", "properties": {"input": {"type": "string"}, "mode": {"type": "integer"}}, "required": ["input"]}
    )
    srv.register_tool(
        "process_16", lambda input, mode=0: {"output": input.upper() if mode == 0 else input.lower(), "mode": mode}, "Process data variant 16",
        schema={"type": "object", "properties": {"input": {"type": "string"}, "mode": {"type": "integer"}}, "required": ["input"]}
    )
    srv.register_tool(
        "process_17", lambda input, mode=0: {"output": input.upper() if mode == 0 else input.lower(), "mode": mode}, "Process data variant 17",
        schema={"type": "object", "properties": {"input": {"type": "string"}, "mode": {"type": "integer"}}, "required": ["input"]}
    )
    return srv


async def make_server(host, port, srv, tls_cert=None, tls_key=None):
    ssl_ctx = None
    if tls_cert and tls_key:
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ssl_ctx.load_cert_chain(tls_cert, tls_key)
    server = await asyncio.start_server(srv.handle, host, port, ssl=ssl_ctx)
    async with server:
        print(f"Serving MCP-N on {host}:{port}" + (" (TLS)" if ssl_ctx else ""))
        print("Registered tools:", list(srv.tools))
        await server.serve_forever()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--clients", default=None, help="path to clients.json")
    ap.add_argument("--signing-key", default=None, help="server Ed25519 private key (PEM path or inline)")
    ap.add_argument("--tls-cert", default=None)
    ap.add_argument("--tls-key", default=None)
    ap.add_argument("--print-pubkey", action="store_true", help="print server public key and exit")
    args = ap.parse_args()

    signing_src = args.signing_key or os.environ.get("MCP_N_SIGNING_KEY")
    signing_key = _load_or_generate_signing_key(signing_src)

    if args.print_pubkey:
        print(crypto.public_pem(signing_key.public_key()))
        return

    clients = load_clients(args.clients)
    srv = build_echo_server(clients=clients, signing_key=signing_key)
    asyncio.run(make_server(args.host, args.port, srv, args.tls_cert, args.tls_key))


if __name__ == "__main__":
    main()


# SDK name
MCPNServer = MCPServer
