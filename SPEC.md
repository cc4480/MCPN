# MCPN Specification

MCP Nexus. Version 0.1.0. Wire protocol `mcpn/0.1`. Status: draft.
Author: Carlos Alejandro Cuellar. License: Apache-2.0.

MCPN is a native protocol. Implement it directly from this document.
No adapter is required. The adapter in this repo exists only to migrate
legacy MCP servers; it is not part of the protocol.

Keywords MUST, MUST NOT, SHOULD, and MAY are normative.

## 1. Purpose

A model gets tool discovery and tool invocation with less context than a
full tool listing. Progressive disclosure: compact index first, one schema
on demand, call last. Authorization is scoped, asymmetric, and decided by
deterministic code below the model, never by the model.

## 2. Transport and framing

MCPN runs over a reliable ordered byte stream. TCP is the reference
transport; TLS SHOULD wrap it outside loopback.

Each message: 5-byte header plus UTF-8 JSON payload.

- Bytes 0-3: payload length in bytes, uint32 little-endian.
- Byte 4: message type.
- Payload: one JSON object.

Receivers MUST reassemble fragmented reads; a stream read may return any
prefix of a message. Senders MUST NOT pipeline requests that depend on a
previous response. Correlation IDs (section 6) exist for implementations
that do pipeline.

Message types:

| Type | Name | Direction | Meaning |
|---|---|---|---|
| 0x01 | HELLO | client to server | identity, protocol, features |
| 0x02 | AUTH | client to server | signed credential; legacy auth reply |
| 0x03 | CAPS | client to server | request capability index |
| 0x04 | CAPS_RESULT | server to client | capability index or error |
| 0x05 | TOOL_CALL | client to server | execute a tool |
| 0x06 | TOOL_RESULT | server to client | tool result or error |
| 0x07 | PING | either | keepalive |
| 0x08 | PONG | either | keepalive reply |
| 0x09 | TOOL_DEF | client to server | fetch one tool schema |
| 0x0A | TOOL_DEF_RESULT | server to client | tool schema or error |
| 0x0B | AUTH_RESULT | server to client | auth outcome, negotiated only |
| 0x0C-0x13 | reserved | - | resources and prompts roadmap, section 9 |

Unknown or reserved types MUST be treated as a protocol error. The
receiver MAY close the connection.

## 3. Normative payload cap

Decision (2026-12-21): the cap is normative, not implementation detail.

- A payload MUST NOT exceed 1,048,576 bytes (1 MiB).
- A sender MUST NOT emit a larger message.
- A receiver MUST reject a header claiming more than the cap before
  reading the body.
- A server MAY enforce a lower cap and MUST advertise it as
  `max_message_size` in the auth reply. Clients MUST respect the lower
  advertised value.

Breaking-change label: a peer that previously sent messages over 1 MiB
worked only by accident against lenient receivers. It is non-conformant
now. The reference implementation always enforced 1 MiB, so conforming
traffic is unchanged.

## 4. Handshake and version stamp

The client MUST send HELLO first:

    {"protocol": "mcpn/0.1",
     "features": ["auth_result", "correlation_id"],
     "identity": {"cid": "cli-demo", "client": "my-client"}}

`protocol` and `features` are optional for legacy clients; a server MUST
accept a HELLO without them. Feature names are strings; unknown features
MUST be ignored, never fatal.

The auth reply stamps the server side: `protocol`, `version` (release
version, for example `0.1.0`), `max_message_size`, and the server
`features` list. Versioning rule: the wire protocol string changes only
on incompatible wire changes; the release version follows semver.

## 5. Authentication and AUTH_RESULT

Decision (2026-12-21): AUTH_RESULT exists, negotiated, backward compatible.

- Each client holds an Ed25519 private key. The server holds the client's
  public key in a registry keyed by `cid`, with the scopes that client may
  be granted. No shared secret exists anywhere in MCPN.
- The client sends AUTH with `credential`: a token (section 7) signed by
  its own key carrying `cid`, `client`, requested `scopes`, a one-time
  `nonce`, `nbf`, and `exp`. Credential lifetime SHOULD be 120 seconds or
  less.
- The server MUST verify the signature against the registered public key,
  MUST reject a replayed nonce, and MUST grant only requested scopes that
  are both allowed by the server and registered for that `cid`.
- On success the server returns a server-signed capability token with the
  granted scopes. On failure it returns `ok: false`, an `error` string,
  and a numeric `code` (401 bad credential, 403 no authorized scopes).
- If the client listed `auth_result` in HELLO features, the reply type
  MUST be AUTH_RESULT (0x0B). Otherwise the reply MUST use the legacy
  AUTH type (0x02), so pre-0.1 clients keep working unchanged.

Breaking-change label: none. AUTH_RESULT is opt-in by negotiation; a
server that always sent AUTH_RESULT would break legacy clients and is
non-conformant.

## 6. Correlation IDs

Decision (2026-12-21): optional correlation IDs, backward compatible.

- Any request payload MAY carry `id`: a string or number chosen by the
  sender.
- A responder MUST echo the same `id` value in the response payload when
  the request carried one, including error responses and PONG.
- A responder MUST NOT invent an `id` for a request that carried none.
- Receivers that do not pipeline MAY ignore `id`.

Breaking-change label: none. Old peers ignore the extra field.

## 7. Tokens

Token format: `base64url(payload) "." base64url(signature)`, where payload
is compact JSON and the signature is Ed25519 over the payload segment
bytes. Verifiers MUST check signature, `exp`, and `nbf` (60 seconds of
clock skew allowance on `nbf`). Reading a payload without verification is
permitted only to select which public key to verify against, never for an
authorization decision.

The capability token is reusable until its `exp`; that is its purpose.
Only the AUTH credential nonce is one-time.

## 8. Scopes and tool flow

Exactly two scopes exist in 0.1:

- `mcp:tools:list`: browse the index and schemas.
- `mcp:tools:invoke`: call tools.

A tool MAY declare extra per-tool actions; a call MUST carry every action
the tool declares, in addition to `mcp:tools:invoke`.

Flow after auth, each request carrying `token`:

1. CAPS returns the compact index: tool name to description and actions.
   Requires list scope. Scope MUST be checked before any tool existence
   is revealed.
2. TOOL_DEF with `tool_id` returns one schema and its actions. Requires
   list scope, checked before existence, so an under-scoped token cannot
   enumerate names through error differences. Unknown tool: 404
   `schema_not_found`.
3. TOOL_CALL with `tool_id` and `args` executes. Requires invoke scope
   plus per-tool actions. Arguments MUST be validated against the tool
   schema; invalid arguments return 400. Unknown tool: 404
   `tool_not_found`. Missing scope or action: 403. Bad token: 401.

Error payloads are `{"ok": false, "error": "...", "code": N}` plus the
echoed `id` when present. Success payloads carry `ok: true`.

## 9. Resources and prompts roadmap

Decision (2026-12-21): reserved now, implemented later, tools only today.

Reserved message types 0x0C-0x13: RESOURCES, RESOURCES_RESULT,
RESOURCE_READ, RESOURCE_RESULT, PROMPTS, PROMPTS_RESULT, PROMPT_GET,
PROMPT_RESULT. Reserved scopes: `mcp:resources:list`, `mcp:resources:read`,
`mcp:prompts:list`, `mcp:prompts:get`. The same rules will apply:
progressive disclosure (index first, content on demand), scope checked
before existence, per-item actions allowed.

Until a later spec version defines them, servers MUST NOT grant the
reserved scopes and MUST treat the reserved types as protocol errors.
Implementations MUST NOT claim resources or prompts support for `mcpn/0.1`.

Breaking-change label: none today. Defining these types later is additive
because the numbers and scope names are already reserved.

## 10. Conformance

An implementation is MCPN 0.1 conformant when it passes
`conformance/test_conformance.py` behaviors: framing, cap enforcement,
AUTH_RESULT negotiation with legacy fallback, correlation echo, version
stamp, replay rejection, and scope-before-existence (also covered by
`test_scope_enforcement.py`). Cross-language wire compatibility is proven
by `tests/test_interop.py`: Python client to TypeScript server and
TypeScript client to Python server, same keys, same wire.

Reference SDKs, implement directly, no adapter:

- Python: `sdk/python` (package `mcpn`, server and client).
- TypeScript: `sdk/typescript` (package `mcpn`, zero runtime
  dependencies, server and client). Argument validation there covers
  required fields and primitive types; full JSON Schema is roadmap. The
  Python SDK validates full JSON Schema today.

## 11. Security notes

- Client private keys never leave the client. Registries hold public keys
  and scopes only. Generated key files MUST be owner-only (0600) and MUST
  never be committed.
- Nonce replay caches are per server instance in the reference code;
  multi-instance deployments need a shared cache or sticky routing.
- MCPN authorizes; it does not sandbox tool execution. Run tools with
  least privilege.
- MCP3, the hardened successor, is separate and private. Nothing from
  MCP3 is specified or implied here.
