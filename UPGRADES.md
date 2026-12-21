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

## Proposals, author decides

1. AUTH_RESULT message type. Today auth replies travel on AUTH.
   Adding a type is a wire change. Pending author decision.
2. Request-correlation IDs. Needed for pipelined requests and clean
   error matching. Wire change. Pending author decision.
3. Normative payload cap. Implementation enforces 1 MiB. Making it
   spec law, or changing the number, is an author decision.
4. Resources and prompts. Planned scopes exist in the reference.
   Implementation is new surface, not a bug fix.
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
9. Package layout with pyproject and a console entry point. Do this
   after the license decision, so metadata is written once, right.
10. CI workflow. Add after the repo home and license are settled.
11. Restore the older auth, mint, and conformance suites. They failed
    for environment and SDK reasons on the original tree too. Fixing
    them is real work with its own receipt, not a release-day edit.
12. Version stamp and changelog. Start at the first tagged release,
    once the author picks the version number.

## Explicitly not proposed here

MCP3 features stay out of MCPN: hardened gate stages, signed
manifests, receipts, delegation chains, and budgets belong to the
private successor. MCPN is the early open layer. Keeping the line
clean protects both.
