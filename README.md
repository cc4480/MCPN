# MCPN

Independent, unofficial experiment — not affiliated with or a successor
to the Model Context Protocol.

MCP Nexus. Early protocol by Carlos Alejandro Cuellar, before MCP3.

Status: early public draft, version 0.1.0, wire protocol mcpn/0.1. Tools only.
License: Apache License, Version 2.0. See LICENSE and NOTICE.
Copyright 2026 Carlos Alejandro Cuellar.

## What it is

MCPN gives a model tool discovery and tool invocation with less context.
The client first receives a compact capability index. The client then
fetches one tool schema only when needed. The client then calls the tool.

Design points:

- Progressive disclosure: index first, schema on demand, call last.
- Scoped capability tokens: list scope and invoke scope are separate.
- Per-tool actions: a tool can require more than the global invoke scope.
- Ed25519 keys: client keypairs, a public-key client registry, and
  server-signed capability tokens. No shared secret.
- Stateless verification: post-AUTH token verification is stateless;
  AUTH keeps a bounded replay-rejection nonce cache.
- Small wire format: 5-byte binary header plus UTF-8 JSON payload.
- Honest economics: about 83 to 88 percent reduction at the reference
  document inputs, rising when tool definitions are larger.

Tools only today. Resources and prompts are reserved in the spec
(message types and scopes), not implemented.

## Native SDKs, no adapter required

MCPN is implementable directly. Spec: SPEC.md. Decisions: DECISIONS.md.

- Python SDK: sdk/python (package mcpn, server and client).
- TypeScript SDK: sdk/typescript (package mcpn, zero runtime
  dependencies, server and client).
- Examples: examples/python and examples/typescript.
- Conformance: conformance/test_conformance.py.
- Cross-language interop: tests/test_interop.py (Python client to
  TypeScript server and back, same keys, same wire).

adapter.py is legacy-MCP migration only. Nobody needs it to implement
or use MCPN.

## Architecture

See ARCHITECTURE.md for the full layout. Short form:

    client.py --HELLO/AUTH--> server.py
    client.py <--capability token-- server.py
    client.py --CAPS (list scope)--> compact index
    client.py --TOOL_DEF (list scope)--> one schema
    client.py --TOOL_CALL (invoke scope + per-tool actions)--> result

Files:

- protocol.py: wire framing, message types, normative 1 MiB cap,
  canonical JSON.
- crypto.py: Ed25519 token sign, verify, and key loading.
- server.py: reference server, scope gates, demo tools echo and add.
- client.py: reference command line client.
- keygen.py: server, issuer, and client key generation.
- mint_token.py: out-of-band bearer token minting for the auth layer.
- adapter.py: dual-era MCP client adapter helpers.
- docs/MCPN_REFERENCE_revised.html: revised technical reference,
  reconciled to the shipped Ed25519 implementation on 2026-11-02.

## Install

Python 3.10 or newer.

    python3 -m venv .venv
    . .venv/bin/activate
    pip install -r requirements.txt

Optional adapter dependency, only for the streamable HTTP adapter path:

    pip install -r requirements-adapter.txt

## Example

Generate keys. Generated key files and clients.json are secrets or
registries. Never commit them. The .gitignore already excludes them.

    python keygen.py server --key-out server_key.pem --pub-out server_pub.pem
    python keygen.py client --cid cli-demo --key-out client_key.pem --clients clients.json

Start the server in one terminal:

    python server.py --host 127.0.0.1 --port 8080 --clients clients.json --signing-key server_key.pem

Call a tool from a second terminal:

    python client.py --client-key client_key.pem --server-pubkey server_pub.pem --tool echo --arg msg=hello

Expected result shape:

    result: {
      "echo": "hello"
    }

List tools, or fetch one schema:

    python client.py --client-key client_key.pem --server-pubkey server_pub.pem
    python client.py --client-key client_key.pem --server-pubkey server_pub.pem --tool-def add

## Tests

    python run_tests.py

Suites: fragmentation regression 6 checks, adapter regression 6 checks,
scope enforcement 17 checks, roundtrip 20 checks, conformance 17 checks,
cross-language interop 25 checks, panel pass 30 checks. Total 121 checks.
Interop needs node. CI (.github/workflows/ci.yml) runs every suite on
Python 3.10 and 3.12 with Node 22, plus the TypeScript build.

Known test limits: older auth, mint, and conformance suites from the
working tree are not in this release candidate. They failed on the
build machine for environment and SDK reasons that also reproduced on
the original tree. Rust proxy suites need the mcpn-proxy binary and
self-skip without it. Neither limit is hidden. See UPGRADES.md.

## Decisions

Decided 2026-12-21, full record in DECISIONS.md, normative text in
SPEC.md:

1. AUTH_RESULT (0x0B) exists, negotiated via HELLO features; legacy
   clients still receive the AUTH reply. Backward compatible.
2. Correlation IDs: optional id field, echoed by responders.
   Backward compatible.
3. Payload cap 1 MiB is normative. Breaking only for oversize peers.
4. Resources and prompts types and scopes reserved, not implemented.
5. Version stamp 0.1.0 / mcpn/0.1 in HELLO and the auth reply.
6. Public name is MCPN. Full name MCP Nexus.
7. Panel pass (2026-12-21): canonical JSON with golden vectors,
   negotiated srv_nonce challenge, kid rotation and revocation,
   custom-scope policy grammar (no wildcards), CAPS visibility
   filtering with query/tags/limit/cursor and schema_digest, rate
   limit and connection defaults, bounded post-verify nonce cache,
   credential window at most 60 seconds, TypeScript strict schema
   subset with validator hook, CI. PyPI/npm publishing held.

## Security

See SECURITY.md. Report issues privately to the author until a public
security contact is decided.

## License

Licensed under the Apache License, Version 2.0. See LICENSE for the
full text and NOTICE for attribution.
Copyright 2026 Carlos Alejandro Cuellar.
