# Security Policy

Independent, unofficial experiment — not affiliated with or a successor
to the Model Context Protocol.

Status: early public draft, version 0.1.0, wire protocol mcpn/0.1.
Public security contact not decided yet. Until the author publishes a
contact, report issues privately to the author. Do not open a public
issue with exploit detail before a contact and disclosure process exist.
Registry publishing (PyPI/npm) is held until a contact exists.

## Scope

In scope: protocol.py, crypto.py, server.py, client.py, keygen.py,
mint_token.py, adapter.py, sdk/python, sdk/typescript, conformance/,
tests/test_interop.py, tests/test_panel_pass.py, and the revised
reference document.

Out of scope: MCP3 and other private successors, generated keys,
local clients.json registries, and demo tools echo and add.

## Rules for operators

- Never commit private keys, clients.json, tokens, or logs.
  The .gitignore excludes them. Check git status before every push.
- Generate fresh keys per deployment. Private keys are written with
  0600 permissions where the platform supports it.
- Keep the server signing key secret. Anyone with it can mint
  capability tokens. Rotate with signing kid plus previous-key overlap;
  revoke compromised client keys by status and capability tokens by jti.
- Register only the scopes each client needs. List and invoke are
  separate on purpose. Custom scopes must match the scope grammar,
  be registered for the client, and pass server policy; wildcards and
  reserved resources/prompts scopes are never granted in 0.1.
- The demo server binds 127.0.0.1 by default. Put TLS or a trusted
  network boundary in front of any wider exposure. server.py accepts
  --tls-cert and --tls-key. The TypeScript SDK has no TLS listener yet;
  terminate TLS in front of it outside loopback.
- The 1 MiB message cap is normative: senders must not exceed it and
  receivers reject an oversize header before reading the body.
- AUTH_RESULT (0x0B) and correlation IDs are decided and shipped in
  0.1.0. AUTH_RESULT is negotiated; legacy clients keep the AUTH reply.
- Post-AUTH token verification is stateless; AUTH keeps a bounded
  replay-rejection nonce cache, inserted only after signature
  verification. Multi-instance deployments need a shared cache or
  sticky routing.
- Defaults that bound abuse: 10s handshake timeout, 100 max concurrent
  connections, credential exp-nbf at most 60s, nonce cache capped at
  10,000 entries, per-IP/per-cid auth and request token buckets
  returning 429 rate_limited. Tune them per deployment.

## Known limits, stated plainly

- Tools only. Resources and prompts are reserved, not implemented,
  and their scopes are not grantable in 0.1.
- CAPS is filtered by visibility actions and supports query, tags,
  limit, and cursor. TOOL_DEF uses the same visibility rule, so a
  hidden tool reads as not found.
- Key rotation is registry-based (kid, active/retiring/revoked,
  not_after). There is no online rotation protocol or revocation
  distribution; operators edit the registry and restart or reload.
- Rate limits are per server instance, in memory. They are a floor,
  not a substitute for edge rate limiting.
- TypeScript argument validation is a strict documented subset with a
  validator hook for full JSON Schema. Unsupported keywords fail
  closed without a hook.
