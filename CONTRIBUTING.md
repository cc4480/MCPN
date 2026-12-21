# Contributing

Status: draft, private review. Licensed under the Apache License,
Version 2.0. See LICENSE and NOTICE. Unless you explicitly state
otherwise, any contribution intentionally submitted for inclusion in
this work is under the terms of that license, per Section 5.

## Ground rules

- Proof over claims. Every change ships with a test receipt.
- Plain words in docs. Short sentences. No claim without evidence.
- Do not change protocol behavior silently. AUTH_RESULT, request
  correlation, and the normative payload cap are author decisions.
- Never commit keys, clients.json, tokens, logs, caches, or venvs.
- Keep the tree in one folder. Code, docs, and tests live together.

## Run the tests

    pip install -r requirements.txt
    python run_tests.py

All 49 checks must pass. A failing check is reported with its exact
name and output, never rounded up to a pass.

## Propose a change

State the problem, the smallest fix, the test that proves it, and
what behavior stays unchanged. Bigger design upgrades go in
UPGRADES.md as proposals first.
