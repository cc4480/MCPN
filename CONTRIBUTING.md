# Contributing

Status: draft, private review. License not decided yet, so no
contribution terms are granted or accepted by this file alone.
Wait for the author license decision before submitting code for
public release.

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
