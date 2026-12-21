# MCPN Decisions

Recorded 2026-12-21 on the author's order: make MCPN native for everybody,
implementable directly with no adapter. The adapter stays legacy-MCP
migration only.

| Question | Decision | Compatibility |
|---|---|---|
| AUTH_RESULT message type | Added as 0x0B, sent only when the client negotiates `auth_result` in HELLO features; legacy clients still get the AUTH reply | Backward compatible, opt-in |
| Request-correlation IDs | Optional `id` field on any request, echoed by responders including errors and PONG; never invented | Backward compatible, additive |
| Normative payload cap | 1 MiB is normative: senders must not exceed, receivers must reject oversize headers before reading the body, servers may advertise a lower `max_message_size` | Breaking only for peers that sent over 1 MiB to lenient receivers; reference always enforced it |
| Resources and prompts | Message types 0x0C-0x13 and scopes `mcp:resources:list/read`, `mcp:prompts:list/get` reserved; not implemented, not grantable in 0.1; tools only | Additive later, no break today |
| Version stamp | Release 0.1.0, wire protocol `mcpn/0.1`, stamped in HELLO and the auth reply with features and cap | Additive; legacy HELLO without stamps still accepted |
| SDKs | Native Python SDK `sdk/python` and TypeScript SDK `sdk/typescript`, server and client each, examples in `examples/` | New |
| License | Apache-2.0, copyright Carlos Alejandro Cuellar (decided earlier 2026-12-21) | - |
| Public name | MCPN, full name MCP Nexus | - |

Panel pass, decided and implemented 2026-12-21 (repo already public):

| Question | Decision | Compatibility |
|---|---|---|
| Canonical JSON | Sorted keys, UTF-8, minimal escapes, ECMAScript number spelling; golden vector proves identical signed bytes Python/TypeScript | Additive for receivers; signers must canonicalize |
| HELLO srv_nonce | Negotiated challenge: server replies HELLO with srv_nonce only to clients advertising the feature; credential must echo it | Backward compatible; new clients fall back after a short wait against old servers |
| Credential window | exp and nbf required, exp-nbf at most 60s; token exp required | Tightening; conforming clients already use 60s |
| Kid rotation/revocation | Registry key lists with kid and active/retiring/revoked status plus not_after; signing kid with previous-key overlap; revoked jti/cid denial | Legacy single-key entries unchanged |
| Custom scopes | Grammar mcp:<surface>:<action> and tool:<name>:<action>, no wildcards; grant = requested, registered, and server policy; reserved scopes never granted | Additive; out-of-band minting no longer required |
| CAPS filtering | Visibility actions filter CAPS and TOOL_DEF identically; query, tags, limit, cursor, schema_digest | Additive fields; hidden tools now omitted instead of listed |
| Abuse defaults | Handshake timeout, connection cap, bounded post-verify nonce cache, per-IP/per-cid token buckets with 429 rate_limited | Configurable; defaults only |
| TypeScript validation | Strict documented subset, unsupported keywords fail closed, validator hook for full JSON Schema; zero runtime dependencies kept | Tightening for unsupported schemas without a hook |
| CI | GitHub Actions runs all suites Python 3.10/3.12 plus Node 22 and the TypeScript build | New |
| Registry publishing | PyPI/npm held until tag, security contact, and CI green are settled | Held, not shipped |

Still open, author decisions: public security contact, PyPI/npm
publishing and tagging, online key-rotation/revocation distribution,
resources and prompts implementation, transport profiles beyond TCP.
