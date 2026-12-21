# MCPN Architecture

Status: early public draft, version 0.1.0, wire mcpn/0.1. Tools only.
Normative spec: SPEC.md. Decision record: DECISIONS.md.
Public name MCPN, full name MCP Nexus. Early version before MCP3.
MCP3 is a separate private hardened successor and is not in this folder.

## Problem

A plain tool listing sends every tool definition to the model.
Context cost grows with tool count. MCPN cuts that cost with
progressive disclosure and adds scoped authorization below the model.

## Flow

1. HELLO: client identifies itself with cid and client name. Clients
   negotiating srv_nonce get a HELLO challenge reply first; legacy
   clients see the old flow unchanged.
2. AUTH: client sends a short-lived credential signed with its own
   Ed25519 private key. Credential carries cid, client, requested
   scopes, nonce, not-before, expiry (window at most 60 seconds),
   optional kid, and the srv_nonce answer when challenged.
3. Server checks the cid against clients.json, verifies the signature
   with a registered active or retiring key, rejects replayed nonces
   through a bounded post-verify cache, and grants only requested
   scopes that are grammar-valid, registered, and policy-allowed.
4. Server returns a server-signed capability token. Clients that
   negotiate the auth_result feature get an AUTH_RESULT reply; legacy
   clients get the AUTH reply, unchanged. The reply stamps protocol,
   version, max_message_size, and server features.
5. CAPS: requires mcp:tools:list. Returns the compact index, name to
   description and actions. Refused without list scope, before any
   tool existence is revealed.
6. TOOL_DEF: requires mcp:tools:list. Returns one tool schema and its
   actions. Scope is checked before existence, so an under-scoped
   token cannot enumerate tool names through error differences.
7. TOOL_CALL: requires mcp:tools:invoke plus every per-tool action the
   tool declares. Arguments are validated against the tool schema.

## Scopes

Base scopes:

- mcp:tools:list: browse index and schemas.
- mcp:tools:invoke: call tools.

Custom scopes follow the grammar mcp:<surface>:<action> or
tool:<name>:<action>, no wildcards. Grant rule: requested, registered
for the client, and allowed by server policy. Reserved resources and
prompts scopes are never granted in 0.1. Per-tool actions beyond the
base pair are visibility actions: CAPS omits tools the token cannot
see, and TOOL_DEF answers not found for them, same rule both places.
CAPS supports query, tags, limit, cursor, and carries schema_digest.

## Wire format

5-byte binary header plus UTF-8 JSON payload. Message types include
HELLO, AUTH, AUTH_RESULT, CAPS, CAPS_RESULT, TOOL_DEF, TOOL_DEF_RESULT,
TOOL_CALL, and TOOL_RESULT. Types 0x0C-0x13 are reserved for resources
and prompts. The async decoder reassembles fragmented TCP reads.
Normative cap: 1 MiB maximum payload, enforced on encode and on both
decode paths; servers may advertise a lower max_message_size.
Optional correlation id on any request, echoed by responders.

## Trust model

- No shared secret. Client private keys never leave the client.
- clients.json holds public keys and registered scopes only.
- Capability tokens are signed by the server key and verified by the
  client against the server public key before use.
- Credential nonces are cached for replay rejection, bounded, and
  inserted only after verification. Post-AUTH token verification is
  stateless. Handshake timeout, connection cap, and per-IP/per-cid
  rate buckets bound abuse by default.
- Scope decisions are deterministic code. No model decides allow or deny.

## Components

- protocol.py: framing, encode, sync decode, async decode.
- crypto.py: Ed25519 sign, verify, peek payload, key loading.
- server.py: MCPServer dispatch, scope gates, demo registry.
- client.py: reference CLI, progressive disclosure flow.
- keygen.py: server, issuer, client keys. Private keys written 0600.
- mint_token.py: issuer-signed bearer tokens for the auth layer.
- adapter.py: dual-era MCP adapter, legacy migration only. Nobody
  needs it to implement MCPN.
- sdk/python: native Python SDK, server and client.
- sdk/typescript: native TypeScript SDK, zero runtime dependencies.
- examples/: runnable native server and client in both languages.
- conformance/: normative conformance suite. tests/: cross-language
  interop suite.

## Economics

Revised reference figures, re-derived from the shipped format:
about 110 bytes per index entry, 40 tools about 4.3 KB, 200 tools
about 22 KB, reduction about 83 to 88 percent at the document inputs.
The original draft figures, 1.5 KB index and 99 percent, were wrong
and are retracted in the revised reference. Publish revised only.

## Not in this release

- MCP3 hardened gate, receipts, delegation, budgets: private.
- Resources and prompts: planned.
- Rust proxy: separate tree, binary not included.
- License: Apache License, Version 2.0. See LICENSE and NOTICE.
