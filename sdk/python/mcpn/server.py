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
import base64
import hashlib
import re
import secrets
import time
from collections import OrderedDict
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
    TOOL_RESULT, VERSION, async_decode_message, canonical_json, encode_message,
)
from .crypto import peek_payload, sign_token, verify_token  # noqa: E402

# Default scopes. Custom scopes use the same grammar and are grantable
# only when registered for the client and allowed by server policy.
ALLOWED_SCOPES = {"mcp:tools:invoke", "mcp:tools:list"}
RESERVED_SCOPES = {"mcp:resources:list", "mcp:resources:read",
                   "mcp:prompts:list", "mcp:prompts:get"}
SCOPE_RE = re.compile(r"^(?:mcp|tool):[a-z0-9][a-z0-9._-]*:[a-z0-9][a-z0-9._-]*$")
SERVER_FEATURES = ["auth_result", "correlation_id", "srv_nonce",
                   "caps_filter", "custom_scopes", "kid_rotation"]


def is_valid_scope(scope) -> bool:
    """Explicit mcp:<surface>:<action> / tool:<name>:<action>; no wildcards."""
    return isinstance(scope, str) and "*" not in scope and bool(SCOPE_RE.match(scope))


def schema_digest(schema) -> str:
    return hashlib.sha256(canonical_json(schema)).hexdigest()[:12]


def visibility_actions(tool):
    """Actions beyond the base list/invoke pair gate CAPS and TOOL_DEF.

    The exact same rule filters CAPS entries and TOOL_DEF, so a hidden
    tool cannot be enumerated through schema errors.
    """
    return [a for a in tool.get("actions", [])
            if a not in ("mcp:tools:list", "mcp:tools:invoke")]


class _TokenBucket:
    def __init__(self, capacity, refill_per_second):
        self.capacity = float(capacity)
        self.refill = float(refill_per_second)
        self.tokens = float(capacity)
        self.updated = time.monotonic()

    def allow(self):
        now = time.monotonic()
        self.tokens = min(self.capacity, self.tokens + (now - self.updated) * self.refill)
        self.updated = now
        if self.tokens < 1:
            return False
        self.tokens -= 1
        return True


def load_clients(path: Optional[str]) -> Dict[str, Dict[str, Any]]:
    """Parse clients.json.

    Legacy entry: {"public_key": pem, "scopes": [...]}
    Rotation entry: {"keys": [{"kid": "...", "public_key": pem,
    "status": "active|retiring|revoked", "not_after": epoch}],
    "scopes": [...], "revoked": false}
    """
    if not path:
        return {}
    with open(path, "r", encoding="utf-8") as f:
        raw = json.load(f)
    out: Dict[str, Dict[str, Any]] = {}
    for cid, cfg in raw.get("clients", {}).items():
        keys = []
        if cfg.get("keys"):
            for item in cfg["keys"]:
                status = item.get("status", "active")
                if status not in ("active", "retiring", "revoked"):
                    raise ValueError(f"client {cid!r} key has bad status {status!r}")
                if not item.get("public_key"):
                    raise ValueError(f"client {cid!r} key has no public_key")
                keys.append({"kid": item.get("kid"),
                             "public_key": crypto.load_public_key(item["public_key"]),
                             "status": status,
                             "not_after": item.get("not_after")})
        elif cfg.get("public_key"):
            keys.append({"kid": cfg.get("kid"),
                         "public_key": crypto.load_public_key(cfg["public_key"]),
                         "status": "revoked" if cfg.get("revoked") else "active",
                         "not_after": cfg.get("not_after")})
        else:
            raise ValueError(f"client {cid!r} has no public_key or keys")
        usable = [k for k in keys if k["status"] != "revoked"]
        out[cid] = {
            "public_key": usable[0]["public_key"] if usable else keys[0]["public_key"],
            "keys": keys,
            "scopes": list(cfg.get("scopes", [])),
            "revoked": bool(cfg.get("revoked")),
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
                 token_ttl: float = 900.0, allowed_scopes=None,
                 signing_kid: Optional[str] = None,
                 previous_signing_keys: Optional[dict] = None,
                 revoked_jtis=(), revoked_cids=(),
                 handshake_timeout: float = 10.0,
                 nonce_cache_max: int = 10000,
                 auth_rate_capacity: float = 10,
                 auth_rate_refill: float = 1.0,
                 rate_capacity: float = 120,
                 rate_refill: float = 60.0,
                 max_credential_ttl: float = 60.0):
        self.host = host
        self.port = port
        self.signing_key = signing_key or _load_or_generate_signing_key(None)
        self.public_key = self.signing_key.public_key()
        self.signing_kid = signing_kid
        self.previous_signing_keys = dict(previous_signing_keys or {})
        self.revoked_jtis = set(revoked_jtis or ())
        self.revoked_cids = set(revoked_cids or ())
        self.clients: Dict[str, Dict[str, Any]] = clients or {}
        self.token_ttl = token_ttl
        # None: any grammar-valid, non-reserved scope registered for the
        # client is policy-allowed. A set/list narrows policy further.
        self.allowed_scopes = None if allowed_scopes is None else set(allowed_scopes)
        self.tools: Dict[str, Dict[str, Any]] = {}
        self.max_connections = max_connections
        self._active_connections = 0
        self.handshake_timeout = handshake_timeout
        self.idle_timeout = idle_timeout
        self._nonce_cache: "OrderedDict[str, float]" = OrderedDict()
        self._nonce_ttl = 300.0
        self.nonce_cache_max = max(1, int(nonce_cache_max))
        self.auth_rate_capacity = auth_rate_capacity
        self.auth_rate_refill = auth_rate_refill
        self.rate_capacity = rate_capacity
        self.rate_refill = rate_refill
        self.max_credential_ttl = max_credential_ttl
        self._buckets: Dict[str, _TokenBucket] = {}

    # ---- tool registry ----

    def register_tool(self, name, func, desc, actions=("mcp:tools:invoke",), schema=None, tags=()):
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
        self.tools[name] = {"desc": desc, "actions": list(actions), "func": func,
                            "schema": schema, "tags": list(tags or ())}

    def capability_index(self, scopes=None, query=None, tags=None, limit=None, cursor=None):
        """Filtered CAPS page: (tools, next_cursor, total_matching).

        With scopes given, entries whose visibility actions are not all
        held are omitted entirely. Query matches name/description/tags;
        tags require every requested tag; cursor is the opaque value
        from a previous page; limit caps page size.
        """
        scope_set = set(scopes or ())
        wanted_tags = [str(t).lower() for t in (tags or [])]
        q = str(query).lower() if query else None
        after = None
        if cursor:
            try:
                after = base64.urlsafe_b64decode(
                    str(cursor) + "=" * (-len(str(cursor)) % 4)).decode("utf-8")
            except Exception:
                raise ValueError("bad cursor")
        matched = []
        for name in sorted(self.tools):
            tool = self.tools[name]
            if scopes is not None and not set(visibility_actions(tool)) <= scope_set:
                continue
            tool_tags = [str(t).lower() for t in tool.get("tags", [])]
            if wanted_tags and not set(wanted_tags) <= set(tool_tags):
                continue
            if q and q not in name.lower() and q not in tool["desc"].lower() \
                    and not any(q in t for t in tool_tags):
                continue
            matched.append(name)
        total = len(matched)
        if after is not None:
            matched = [n for n in matched if n > after]
        page = matched[:limit] if limit else matched
        next_cursor = None
        if limit and len(matched) > limit and page:
            next_cursor = base64.urlsafe_b64encode(page[-1].encode("utf-8")).rstrip(b"=").decode("ascii")
        tools = {}
        for name in page:
            tool = self.tools[name]
            entry = {"desc": tool["desc"], "actions": tool["actions"],
                     "schema_digest": schema_digest(tool["schema"])}
            if tool.get("tags"):
                entry["tags"] = tool["tags"]
            tools[name] = entry
        return tools, next_cursor, total

    # ---- credential nonce replay cache (single-instance, bounded) ----

    def _cleanup_nonces(self):
        now = datetime.now(timezone.utc).timestamp()
        for nonce in [n for n, exp in self._nonce_cache.items() if exp < now]:
            del self._nonce_cache[nonce]

    def _nonce_seen(self, nonce):
        self._cleanup_nonces()
        return nonce in self._nonce_cache

    def _record_nonce(self, nonce, ttl=None):
        # Called only after signature and all credential checks pass, so
        # unverified traffic cannot fill the cache. Bounded LRU: expired
        # entries go first, then oldest.
        if not nonce:
            return
        self._cleanup_nonces()
        self._nonce_cache[nonce] = datetime.now(timezone.utc).timestamp() + (ttl or self._nonce_ttl)
        self._nonce_cache.move_to_end(nonce)
        while len(self._nonce_cache) > self.nonce_cache_max:
            self._nonce_cache.popitem(last=False)

    def _rate_allow(self, key, capacity, refill):
        if capacity is None or capacity <= 0:
            return True
        bucket = self._buckets.get(key)
        if bucket is None:
            if len(self._buckets) > 10000:
                self._buckets.clear()
            bucket = self._buckets[key] = _TokenBucket(capacity, refill)
        return bucket.allow()

    # ---- auth ----

    def _usable_client_keys(self, entry, kid=None):
        if entry.get("revoked"):
            return []
        now = datetime.now(timezone.utc).timestamp()
        keys = entry.get("keys")
        if not keys:  # in-process legacy entry: {"public_key": key, ...}
            keys = [{"kid": entry.get("kid"), "public_key": entry["public_key"],
                     "status": "active", "not_after": None}]
        out = []
        for item in keys:
            if item.get("status", "active") == "revoked":
                continue
            if item.get("not_after") is not None and float(item["not_after"]) < now:
                continue
            if kid is not None and item.get("kid") != kid:
                continue
            out.append(item)
        return out

    def _authenticate(self, credential, srv_nonce=None, require_srv_nonce=False):
        """Verify a client-signed credential against the registry, exactly once."""
        peek = peek_payload(credential)
        if not peek:
            return None
        cid = peek.get("cid")
        entry = self.clients.get(cid)
        if not entry or cid in self.revoked_cids:
            return None
        payload = None
        for item in self._usable_client_keys(entry, peek.get("kid")):
            payload = verify_token(credential, item["public_key"])
            if payload:
                payload = {**payload, "_auth_kid": item.get("kid")}
                break
        if not payload or payload.get("cid") != cid:
            return None
        if peek.get("kid") is not None and payload.get("kid") != peek.get("kid"):
            return None
        nbf, exp = payload.get("nbf"), payload.get("exp")
        if not isinstance(nbf, (int, float)) or isinstance(nbf, bool):
            return None
        if not isinstance(exp, (int, float)) or isinstance(exp, bool):
            return None
        if exp - nbf <= 0 or exp - nbf > self.max_credential_ttl:
            return None
        if require_srv_nonce and payload.get("srv_nonce") != srv_nonce:
            return None
        if payload.get("srv_nonce") is not None and srv_nonce is not None \
                and payload.get("srv_nonce") != srv_nonce:
            return None
        nonce = payload.get("nonce")
        if not isinstance(nonce, str) or not nonce:
            return None
        cache_key = f"{cid}\x00{nonce}"
        if self._nonce_seen(cache_key):
            return None
        remaining = max(0.0, float(exp) - datetime.now(timezone.utc).timestamp())
        self._record_nonce(cache_key, ttl=min(remaining, self._nonce_ttl))
        return payload

    def _issue_token(self, creds):
        cid = creds.get("cid")
        entry = self.clients.get(cid, {})
        requested = creds.get("scopes") or []
        granted = []
        for scope in requested:
            if scope in granted:
                continue
            if not is_valid_scope(scope) or scope in RESERVED_SCOPES:
                continue
            if scope not in entry.get("scopes", []):
                continue
            if self.allowed_scopes is not None and scope not in self.allowed_scopes:
                continue
            granted.append(scope)
        now = datetime.now(timezone.utc).timestamp()
        claims = {
            "jti": str(uuid.uuid4()),
            "cid": cid,
            "client": creds.get("client"),
            "scopes": granted,
            "nbf": now,
            "exp": now + self.token_ttl,
        }
        if self.signing_kid:
            claims["kid"] = self.signing_kid
        return sign_token(claims, self.signing_key), granted

    def _verify_capability(self, payload):
        token = payload.get("token")
        if not token or not isinstance(token, str):
            return None
        peek = peek_payload(token) or {}
        kid = peek.get("kid")
        candidates = []
        if kid is None or kid == self.signing_kid:
            candidates.append(self.public_key)
        elif kid in self.previous_signing_keys:
            candidates.append(self.previous_signing_keys[kid])
        else:
            return None
        creds = None
        for key in candidates:
            creds = verify_token(token, key)
            if creds:
                break
        if not creds:
            return None
        if creds.get("jti") in self.revoked_jtis or creds.get("cid") in self.revoked_cids:
            return None
        if not isinstance(creds.get("scopes", []), list):
            return None
        return creds

    # ---- connection handling ----

    async def handle(self, reader, writer):
        addr = writer.get_extra_info("peername")
        if self._active_connections >= self.max_connections:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            return
        self._active_connections += 1
        try:
            await self._run(reader, writer, addr)
        except (ProtocolError, EOFError, ConnectionError, asyncio.TimeoutError) as e:
            print(f"[{addr}] protocol error: {e}", file=sys.stderr)
        except Exception:
            print(f"[{addr}] unexpected error", file=sys.stderr)
            import traceback
            traceback.print_exc()
        finally:
            self._active_connections -= 1
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _run(self, reader, writer, addr):
        peer = addr[0] if isinstance(addr, tuple) and addr else str(addr)
        hello = await asyncio.wait_for(async_decode_message(reader),
                                       timeout=self.handshake_timeout)
        if hello["type"] != HELLO:
            raise ProtocolError(f"expected HELLO, got {hello['type']}")
        features = hello["payload"].get("features") or []
        if not isinstance(features, list):
            features = []
        auth_reply_type = AUTH_RESULT if "auth_result" in features else AUTH
        srv_nonce = None
        if "srv_nonce" in features:
            # Negotiated challenge: only clients that asked get a HELLO
            # reply, so legacy clients see the exact old byte flow.
            srv_nonce = secrets.token_urlsafe(24)
            await self._send(HELLO, {"ok": True, "srv_nonce": srv_nonce,
                                     "protocol": PROTOCOL_VERSION,
                                     "version": VERSION,
                                     "max_message_size": MAX_MESSAGE_SIZE,
                                     "features": SERVER_FEATURES}, writer)

        auth = await asyncio.wait_for(async_decode_message(reader),
                                      timeout=self.handshake_timeout)
        if auth["type"] != AUTH:
            raise ProtocolError("expected AUTH")
        credential = auth["payload"].get("credential")
        if not credential:
            raise ProtocolError("AUTH without credential")
        peek = peek_payload(credential) or {}
        if not self._rate_allow(f"auth:{peer}:{peek.get('cid')}",
                                self.auth_rate_capacity, self.auth_rate_refill):
            await self._send(auth_reply_type,
                             {"ok": False, "error": "rate_limited", "code": 429,
                              "protocol": PROTOCOL_VERSION, "version": VERSION}, writer)
            return

        creds = self._authenticate(credential, srv_nonce=srv_nonce,
                                   require_srv_nonce=srv_nonce is not None)
        if creds is None:
            await self._send(auth_reply_type, {"ok": False, "error": "bad_or_expired_credential", "code": 401, "protocol": PROTOCOL_VERSION, "version": VERSION}, writer)
            return
        token, granted = self._issue_token(creds)
        if not granted:
            await self._send(auth_reply_type, {"ok": False, "error": "no authorized scopes", "code": 403, "protocol": PROTOCOL_VERSION, "version": VERSION}, writer)
            return
        await self._send(auth_reply_type, {"ok": True, "token": token, "scopes": granted, "protocol": PROTOCOL_VERSION, "version": VERSION, "max_message_size": MAX_MESSAGE_SIZE, "features": SERVER_FEATURES}, writer)

        result_types = {CAPS: CAPS_RESULT, TOOL_DEF: TOOL_DEF_RESULT,
                        TOOL_CALL: TOOL_RESULT, PING: PONG}
        while True:
            try:
                msg = await asyncio.wait_for(async_decode_message(reader), timeout=self.idle_timeout)
            except asyncio.TimeoutError:
                await self._send(PONG, {}, writer)
                continue
            t = msg["type"]
            payload = msg["payload"] if isinstance(msg["payload"], dict) else {}
            bucket_cid = (peek_payload(payload.get("token") or "") or {}).get("cid") \
                if isinstance(payload.get("token"), str) else creds.get("cid")
            if t in result_types and not self._rate_allow(
                    f"req:{peer}:{bucket_cid}", self.rate_capacity, self.rate_refill):
                await self._send(result_types[t],
                                 {"ok": False, "error": "rate_limited", "code": 429},
                                 writer, req_id=payload.get("id"))
                continue
            if t == PING:
                await self._send(PONG, {}, writer, req_id=payload.get("id"))
            elif t == CAPS:
                await self._handle_caps(payload, writer)
            elif t == TOOL_DEF:
                await self._handle_tool_def(payload, writer)
            elif t == TOOL_CALL:
                await self._handle_tool_call(payload, writer)
            else:
                raise ProtocolError(f"unexpected {t} after auth")

    async def _handle_caps(self, payload, writer):
        req_id = payload.get("id")
        creds = self._verify_capability(payload)
        if not creds:
            await self._send(CAPS_RESULT, {"ok": False, "error": "unauthorized", "code": 401}, writer, req_id=req_id)
            return
        if "mcp:tools:list" not in creds.get("scopes", []):
            await self._send(CAPS_RESULT, {"ok": False, "error": "missing_list_scope", "code": 403}, writer, req_id=req_id)
            return
        query, tags, limit, cursor = (payload.get("query"), payload.get("tags"),
                                      payload.get("limit"), payload.get("cursor"))
        if query is not None and not isinstance(query, str):
            await self._send(CAPS_RESULT, {"ok": False, "error": "bad query", "code": 400}, writer, req_id=req_id)
            return
        if tags is not None and (not isinstance(tags, list)
                                 or not all(isinstance(x, str) for x in tags)):
            await self._send(CAPS_RESULT, {"ok": False, "error": "bad tags", "code": 400}, writer, req_id=req_id)
            return
        if limit is not None and (not isinstance(limit, int) or isinstance(limit, bool)
                                  or not 1 <= limit <= 1000):
            await self._send(CAPS_RESULT, {"ok": False, "error": "bad limit", "code": 400}, writer, req_id=req_id)
            return
        if cursor is not None and not isinstance(cursor, str):
            await self._send(CAPS_RESULT, {"ok": False, "error": "bad cursor", "code": 400}, writer, req_id=req_id)
            return
        try:
            tools, next_cursor, total = self.capability_index(
                scopes=creds.get("scopes", []), query=query, tags=tags,
                limit=limit, cursor=cursor)
        except ValueError:
            await self._send(CAPS_RESULT, {"ok": False, "error": "bad cursor", "code": 400}, writer, req_id=req_id)
            return
        await self._send(CAPS_RESULT, {"ok": True, "tools": tools,
                                       "next_cursor": next_cursor, "total": total},
                         writer, req_id=req_id)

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
        creds = self._verify_capability(payload)
        if not creds:
            await self._send(TOOL_DEF_RESULT, {"ok": False, "error": "unauthorized", "code": 401}, writer, req_id=req_id)
            return
        if "mcp:tools:list" not in creds.get("scopes", []):
            await self._send(TOOL_DEF_RESULT, {"ok": False, "error": "missing_list_scope", "code": 403}, writer, req_id=req_id)
            return
        tool = self.tools.get(tool_id)
        # Same visibility rule as CAPS filtering: hidden == not found.
        if not tool or not set(visibility_actions(tool)) <= set(creds.get("scopes", [])):
            await self._send(TOOL_DEF_RESULT, {"ok": False, "error": "schema_not_found", "code": 404}, writer, req_id=req_id)
            return
        await self._send(TOOL_DEF_RESULT, {"ok": True, "tool_id": tool_id, "schema": tool["schema"], "actions": tool["actions"], "schema_digest": schema_digest(tool["schema"]), "tags": tool.get("tags", [])}, writer, req_id=req_id)

    async def _handle_tool_call(self, payload, writer):
        req_id = payload.get("id")
        token = payload.get("token")
        tool_id = payload.get("tool_id")
        args = payload.get("args") or {}
        if not token or not tool_id:
            await self._send(TOOL_RESULT, {"ok": False, "error": "missing token or tool_id", "code": 401}, writer, req_id=req_id)
            return
        creds = self._verify_capability(payload)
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
        "echo", lambda msg: {"echo": msg}, "Echo back the input message", tags=("demo", "text"),
        schema={"type": "object", "properties": {"msg": {"type": "string"}}, "required": ["msg"]},
    )
    srv.register_tool(
        "add", lambda a, b: {"sum": a + b}, "Add two numbers a and b", tags=("demo", "math"),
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
    ap.add_argument("--allowed-scope", action="append", default=None,
                    help="narrow grantable scopes (repeatable); default: grammar-valid registered scopes")
    ap.add_argument("--signing-kid", default=None)
    ap.add_argument("--max-connections", type=int, default=100)
    ap.add_argument("--handshake-timeout", type=float, default=10.0)
    ap.add_argument("--nonce-cache-max", type=int, default=10000)
    args = ap.parse_args()

    signing_src = args.signing_key or os.environ.get("MCP_N_SIGNING_KEY")
    signing_key = _load_or_generate_signing_key(signing_src)

    if args.print_pubkey:
        print(crypto.public_pem(signing_key.public_key()))
        return

    clients = load_clients(args.clients)
    srv = build_echo_server(clients=clients, signing_key=signing_key)
    srv.allowed_scopes = set(args.allowed_scope) if args.allowed_scope else None
    srv.signing_kid = args.signing_kid
    srv.max_connections = args.max_connections
    srv.handshake_timeout = args.handshake_timeout
    srv.nonce_cache_max = max(1, args.nonce_cache_max)
    asyncio.run(make_server(args.host, args.port, srv, args.tls_cert, args.tls_key))


if __name__ == "__main__":
    main()


# SDK name
MCPNServer = MCPServer
