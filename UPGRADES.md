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

## Proposals, author decides
5. Per-entry CAPS filtering. Today list holders see the full index.
   Filtering by scope or action is a design choice with enumeration
   tradeoffs.
6. Custom action minting through AUTH. Today custom per-tool actions
   need out-of-band minting because the grant filter allows only the
   two tool scopes. Widening the filter changes the trust model.
7. Key rotation and revocation story. clients.json edits work today.
   A rotation protocol, expiry, and revocation list are design work.
8. Rate limiting and connection limits on the reference server.
   Good hardening, but defaults are policy, not bug fixes.
9. Package registry publishing (PyPI, npm) and console entry points.
   SDK package metadata exists; publishing is an author decision.
10. CI workflow. Add after the repo home and license are settled.
11. Restore the older auth, mint, and conformance suites. They failed
    for environment and SDK reasons on the original tree too. Fixing
    them is real work with its own receipt, not a release-day edit.
12. Changelog and first tagged release. Version stamp 0.1.0 exists;
    tagging is an author decision.

## Explicitly not proposed here

MCP3 features stay out of MCPN: hardened gate stages, signed
manifests, receipts, delegation chains, and budgets belong to the
private successor. MCPN is the early open layer. Keeping the line
clean protects both.
