# MCPN Upgrade Audit

Audit date: 2026-12-21. Rule: implement only clear bug, docs, test,
or install improvements. Bigger design changes are proposals for the
author, never silent protocol changes.

## Implemented in this release candidate

1. Clean one-folder tree. Fixed protocol, adapter, server, and the
   companion client and keygen defaults land together, so the
   reference CLI flow works against the scope-gated server.
2. Revised reference only. The original draft with HMAC and 99
   percent claims is excluded. The stale adapter known-issue callout
   is replaced with the fixed status.
3. Paperwork: README, ARCHITECTURE, SECURITY, CONTRIBUTING,
   .gitignore, requirements, license-pending note.
4. keygen private keys are created owner-only, 0600, instead of
   inheriting a loose umask.
5. run_tests.py runs all four suites and exits nonzero on any fail.
6. Adapter dependency split into requirements-adapter.txt, so the
   core install stays cryptography plus jsonschema only.

## Decided and implemented 2026-12-21 (native MCPN order)

Author order: MCPN for everybody, implementable directly, no adapter
required. Full record in DECISIONS.md, normative text in SPEC.md.

1. AUTH_RESULT 0x0B, negotiated via HELLO features, legacy AUTH reply
   preserved. Backward compatible.
2. Correlation IDs: optional id, echoed everywhere including errors.
3. Normative payload cap: 1 MiB spec law, lower server cap advertised.
4. Resources and prompts: types 0x0C-0x13 and scopes reserved,
   implementation still roadmap, tools only today.
5. Native Python and TypeScript SDKs with examples, conformance
   suite, cross-language interop suite, version stamp 0.1.0.

## Panel pass, implemented 2026-12-21

Carlos pasted a four-panel review; the safe pass landed in the public
repo. Full record in DECISIONS.md, normative text in SPEC.md.

1. Doc drift fixed: SECURITY.md and README.md reconciled to shipped
   0.1.0, unofficial disclaimer on line 1, stateless-verification
   wording corrected.
2. Canonical JSON specified with a golden vector; identical signed
   bytes proven Python/TypeScript, including Unicode escapes, nested
   keys, and float spellings.
3. Negotiated HELLO srv_nonce challenge, backward compatible.
4. TypeScript strict schema subset plus validator hook; unsupported
   keywords fail closed; negative interop cases both directions.
5. Rate limit defaults: handshake timeout, connection cap, bounded
   post-verify nonce cache, credential window at most 60 seconds,
   per-IP/per-cid token buckets returning 429 rate_limited.
6. Kid rotation and revocation: registry key lists with status,
   signing kid with previous-key overlap, revoked jti/cid denial.
7. CAPS filtering by visibility actions, same rule as TOOL_DEF, with
   schema_digest, query, tags, limit, and cursor.
8. Custom-action minting through AUTH under the scope grammar, no
   wildcards, requested/registered/policy intersection.
9. CI workflow runs all suites on Python 3.10/3.12 with Node 22.

## Held and deferred, with traps labeled

- PyPI/npm publishing and tagging: held until security contact, tag
  decision, and CI green are settled. Publishing early locks in patch
  churn.
- Public security contact: author decision; SECURITY.md says so.
- PC hash compare against the original working tree: still owed
  before any finished-standard claim.
- Online key-rotation/revocation distribution: registry edits only
  today; a distribution protocol is design work.
- Transport profiles beyond TCP (stdio, UDS), mcpn wrap command,
  decorator API: adoption work, not in this pass.
- Resources and prompts: reserved types and scopes only.
- Restore the older auth, mint, and conformance suites: they failed
  for environment and SDK reasons on the original tree too.
- TypeScript TLS listener: terminate TLS in front outside loopback.

## Explicitly not proposed here

MCP3 features stay out of MCPN: hardened gate stages, signed
manifests, receipts, delegation chains, and budgets belong to the
private successor. MCPN is the early open layer. Keeping the line
clean protects both.
