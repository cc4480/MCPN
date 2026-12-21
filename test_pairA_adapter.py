"""Pair A regression test — Bug 2: DualEraMCPClient mcp1 path crash.

DualEraMCPClient._adapt_v1 unpacked 3 values from
streamable_http_client_v1_compat, which returns exactly 2 on every
path -> ValueError whenever the era resolved to mcp1.

Run against a tree by pointing PYTHONPATH at it:
    PYTHONPATH=<tree> python3 test_pairA_adapter.py
Exits 0 when every case passes, 1 otherwise.
"""
import sys

from adapter import DualEraMCPClient

RESULTS = []


def check(name, fn):
    try:
        fn()
        RESULTS.append((name, True))
        print(f"PASS: {name}")
    except Exception as e:
        RESULTS.append((name, False))
        print(f"FAIL: {name} — {type(e).__name__}: {e}")


class _CM:
    """Context-manager double: __enter__ returns a 1.x 3-tuple."""

    def __init__(self, value):
        self._value = value

    def __enter__(self):
        return self._value

    def __exit__(self, *exc):
        return False


def case_explicit_mcp1_tuple():
    r, w = object(), object()
    c = DualEraMCPClient((r, w, "sid-123"), era="mcp1")
    assert c.era == "mcp1"
    assert c.session_id == "sid-123", c.session_id
    assert c._read is r and c._write is w


def case_auto_detect_mcp1_tuple():
    r, w = object(), object()
    c = DualEraMCPClient((r, w, "sid-xyz"))  # era="auto"
    assert c.era == "mcp1", c.era
    assert c.session_id == "sid-xyz", c.session_id
    assert c._read is r and c._write is w


def case_mcp1_context_manager():
    r, w = object(), object()
    c = DualEraMCPClient(_CM((r, w, "sid-cm")), era="mcp1")
    assert c.era == "mcp1"
    assert c._read is r and c._write is w
    # id is inside the CM and cannot be peeked without entering it twice
    assert c.session_id is None, c.session_id


def case_auto_context_manager_fallback():
    r, w = object(), object()
    c = DualEraMCPClient(_CM((r, w, "sid-cm2")))  # auto -> fallback -> v1
    assert c.era == "mcp1", c.era
    assert c._read is r and c._write is w


def case_mcp1_class_level_use():
    c = DualEraMCPClient((object(), object(), "sid-9"), era="mcp1")
    out = c.normalize_tool_schema(
        {"inputSchema": {"type": "object"}, "isError": False})
    assert "input_schema" in out, out
    assert c.validate_tool_schema({"$schema": "http://json-schema.org/draft-07/schema#"}) == []


def case_mcp2_still_works():
    r, w = object(), object()
    c = DualEraMCPClient((r, w), era="mcp2")
    assert c.era == "mcp2" and c.session_id is None
    assert c._read is r and c._write is w


def main():
    check("explicit era='mcp1' with 3-tuple constructs, sid recovered", case_explicit_mcp1_tuple)
    check("era='auto' detects 3-tuple as mcp1, sid recovered", case_auto_detect_mcp1_tuple)
    check("era='mcp1' with context-manager session constructs", case_mcp1_context_manager)
    check("era='auto' context-manager fallback (v1) constructs", case_auto_context_manager_fallback)
    check("mcp1 client normalizes tool schemas at class level", case_mcp1_class_level_use)
    check("era='mcp2' 2-tuple still constructs (no regression)", case_mcp2_still_works)
    failed = [n for n, ok in RESULTS if not ok]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
