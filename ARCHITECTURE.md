# MCPN Architecture

Status: draft. Tools only. Private review candidate.
Public name MCPN, full name MCP Nexus. Early version before MCP3.
MCP3 is a separate private hardened successor and is not in this folder.

## Problem

A plain tool listing sends every tool definition to the model.
Context cost grows with tool count. MCPN cuts that cost with
progressive disclosure and adds scoped authorization below the model.

## Flow

1. HELLO: client identifies itself with cid and client name.
2. AUTH: client sends a short-lived credential signed with its own
   Ed25519 private key. Credential carries cid, client, requested
   scopes, nonce, not-before, and expiry.
3. Server checks the cid against clients.json, verifies the signature
   with the registered public key, rejects replayed nonces, and grants
   only requested scopes that are both allowed and registered.
4. Server returns a server-signed capability token. Auth replies travel
   on the AUTH message type today. A dedicated AUTH_RESULT type is a
   pending author decision.
5. CAPS: requires mcp:tools:list. Returns the compact index, name to
   description and actions. Refused without list scope, before any
   tool existence is revealed.
6. TOOL_DEF: requires mcp:tools:list. Returns one tool schema and its
   actions. Scope is checked before existence, so an under-scoped
   token cannot enumerate tool names through error differences.
7. TOOL_CALL: requires mcp:tools:invoke plus every per-tool action the
   tool declares. Arguments are validated against the tool schema.

## Scopes

Allowed scopes today, exactly two:

- mcp:tools:list: browse index and schemas.
- mcp:tools:invoke: call tools.

Resources and prompts scopes are planned, not implemented.
Per-tool actions can name extra requirements. A token carrying a
custom action can only be minted out of band today, because the AUTH
grant filter only grants the two allowed scopes.

## Wire format

5-byte binary header plus UTF-8 JSON payload. Message types include
HELLO, AUTH, CAPS, CAPS_RESULT, TOOL_DEF, TOOL_DEF_RESULT, TOOL_CALL,
and TOOL_RESULT. The async decoder reassembles fragmented TCP reads.
Implementation cap: 1 MiB maximum message, enforced on encode and on
both decode paths. A normative spec-level cap is a pending author
decision. No request-correlation ID is specified today; that is also
a pending author decision.

## Trust model

- No shared secret. Client private keys never leave the client.
- clients.json holds public keys and registered scopes only.
- Capability tokens are signed by the server key and verified by the
  client against the server public key before use.
- Credential nonces are cached for replay rejection.
- Scope decisions are deterministic code. No model decides allow or deny.

## Components

- protocol.py: framing, encode, sync decode, async decode.
- crypto.py: Ed25519 sign, verify, peek payload, key loading.
- server.py: MCPServer dispatch, scope gates, demo registry.
- client.py: reference CLI, progressive disclosure flow.
- keygen.py: server, issuer, client keys. Private keys written 0600.
- mint_token.py: issuer-signed bearer tokens for the auth layer.
- adapter.py: dual-era MCP adapter. The MCP 1.x unpack bug is fixed
  and regression-tested. Session id recovery works for bare 3-tuples.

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
