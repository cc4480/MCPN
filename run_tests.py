"""Run every MCPN release-candidate suite and report one verdict.

Usage: python run_tests.py
Exit code 0 only when every suite exits 0.
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SUITES = [
    "test_pairA_fragmentation.py",
    "test_pairA_adapter.py",
    "test_scope_enforcement.py",
    "test_roundtrip.py",
    "conformance/test_conformance.py",
    "tests/test_interop.py",
    "tests/test_panel_pass.py",
]


def main():
    failed = []
    for name in SUITES:
        print(f"=== {name} ===", flush=True)
        proc = subprocess.run([sys.executable, os.path.join(HERE, name)], cwd=HERE)
        print(f"--- {name}: exit {proc.returncode} ---", flush=True)
        if proc.returncode != 0:
            failed.append(name)
    if failed:
        print("FAILED suites:", ", ".join(failed))
        return 1
    print(f"ALL {len(SUITES)} SUITES PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
