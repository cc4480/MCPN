# Security Policy

Status: draft, private review. Public security contact not decided yet.
Until the author publishes a contact, report issues privately to the
author. Do not open a public issue with exploit detail before a
contact and disclosure process exist.

## Scope

In scope: protocol.py, crypto.py, server.py, client.py, keygen.py,
mint_token.py, adapter.py, and the revised reference document.

Out of scope: MCP3 and other private successors, generated keys,
local clients.json registries, and demo tools echo and add.

## Rules for operators

- Never commit private keys, clients.json, tokens, or logs.
  The .gitignore excludes them. Check git status before every push.
- Generate fresh keys per deployment. Private keys are written with
  0600 permissions where the platform supports it.
- Keep the server signing key secret. Anyone with it can mint
  capability tokens.
- Register only the scopes each client needs. List and invoke are
  separate on purpose.
- The demo server binds 127.0.0.1 by default. Put TLS or a trusted
  network boundary in front of any wider exposure. server.py accepts
  --tls-cert and --tls-key.
- The 1 MiB message cap is implementation behavior today, not yet a
  normative spec cap.

## Known limits, stated plainly

- Tools only. Resources and prompts are not implemented.
- CAPS is refuse-or-full for list holders. Per-entry index filtering
  is not implemented.
- Custom per-tool actions need out-of-band token minting today.
- No request-correlation ID and no AUTH_RESULT type yet. Both are
  pending author decisions, not silent gaps.
