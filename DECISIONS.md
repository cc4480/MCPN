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

Still open, author decisions: key rotation and revocation, rate limits,
per-entry CAPS filtering, custom-action minting in AUTH, full JSON Schema
validation in the TypeScript SDK, package registry publishing, and any
public flip of the repository.
