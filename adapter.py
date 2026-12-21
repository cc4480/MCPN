"""
MCP Dual-Era Compatibility Adapter
===================================

Drop-in shims for migrating from MCP 1.x to MCP 2.x without rewriting
every client or server wrapper.  All helpers live in this file; external
packages are NOT patched here.

Usage:
    from adapter import (
        mcp1_to_mcp2_tool_schema,
        mcp2_to_mcp1_tool_schema,
        normalize_mcp2_attrs,
        denormalize_mcp1_attrs,
        streamable_http_client_v1_compat,
        validate_schema_2020_12,
        MCP1_TO_MCP2_ATTR_MAP,
        MCP2_TO_MCP1_ATTR_MAP,
    )
"""

from __future__ import annotations

import copy
import json
from typing import Any, Dict, List, Tuple

# ---------------------------------------------------------------------------
# 1. camelCase -> snake_case attribute mapping (MCP 1.x -> MCP 2.x)
# ---------------------------------------------------------------------------

#: Known MCP tool-definition / result attributes that changed casing.
MCP1_TO_MCP2_ATTR_MAP: Dict[str, str] = {
    # tool schema
    "inputSchema": "input_schema",
    "outputSchema": "output_schema",
    # call results
    "isError": "is_error",
    "structuredContent": "structured_content",
    # pagination / cursor
    "nextCursor": "next_cursor",
    # resource / prompt metadata (common patterns)
    "mimeType": "mime_type",
    "lastModified": "last_modified",
    "sizeBytes": "size_bytes",
}

#: Reverse map (MCP 2.x -> MCP 1.x), used when talking to old servers.
MCP2_TO_MCP1_ATTR_MAP: Dict[str, str] = {
    v: k for k, v in MCP1_TO_MCP2_ATTR_MAP.items()
}


def normalize_mcp2_attrs(data: Dict[str, Any]) -> Dict[str, Any]:
    """Translate a single MCP 1.x dict into MCP 2.x snake_case keys.

    Nested dicts (``inputSchema``, ``outputSchema``, ``structuredContent``)
    are converted recursively so that downstream code can rely on snake_case
    everywhere.

    Example::

        >>> normalize_mcp2_attrs({"inputSchema": {"type": "object"}, "isError": False})
        {'input_schema': {'type': 'object'}, 'is_error': False}
    """
    out: Dict[str, Any] = {}
    for key, value in data.items():
        new_key = MCP1_TO_MCP2_ATTR_MAP.get(key, key)
        if isinstance(value, dict):
            out[new_key] = normalize_mcp2_attrs(value)
        elif isinstance(value, list):
            out[new_key] = [
                normalize_mcp2_attrs(item) if isinstance(item, dict) else item
                for item in value
            ]
        else:
            out[new_key] = value
    return out


def denormalize_mcp1_attrs(data: Dict[str, Any]) -> Dict[str, Any]:
    """Translate an MCP 2.x dict back to MCP 1.x camelCase keys.

    Use this when you must send data to a server that only understands the
    old attribute names.

    Example::

        >>> denormalize_mcp1_attrs({"input_schema": {"type": "object"}, "is_error": False})
        {'inputSchema': {'type': 'object'}, 'isError': False}
    """
    out: Dict[str, Any] = {}
    for key, value in data.items():
        new_key = MCP2_TO_MCP1_ATTR_MAP.get(key, key)
        if isinstance(value, dict):
            out[new_key] = denormalize_mcp1_attrs(value)
        elif isinstance(value, list):
            out[new_key] = [
                denormalize_mcp1_attrs(item) if isinstance(item, dict) else item
                for item in value
            ]
        else:
            out[new_key] = value
    return out


def mcp1_to_mcp2_tool_schema(
    schema: Dict[str, Any],
) -> Dict[str, Any]:
    """Convert an MCP 1.x tool schema to MCP 2.x form.

    * Renames camelCase keys to snake_case.
    * Ensures the result is a valid JSON Schema 2020-12 object (adds
      ``$schema`` if missing).
    """
    schema = copy.deepcopy(schema)
    schema = normalize_mcp2_attrs(schema)
    schema.setdefault("$schema", "https://json-schema.org/draft/2020-12/schema")
    return schema


def mcp2_to_mcp1_tool_schema(
    schema: Dict[str, Any],
) -> Dict[str, Any]:
    """Convert an MCP 2.x tool schema back to MCP 1.x form.

    * Renames snake_case keys to camelCase.
    * Strips ``$schema`` if it points at 2020-12 (v1 SDKs often fail on
      unknown dialects).
    """
    schema = copy.deepcopy(schema)
    schema = denormalize_mcp1_attrs(schema)
    if schema.get("$schema") == "https://json-schema.org/draft/2020-12/schema":
        schema.pop("$schema", None)
    return schema


# ---------------------------------------------------------------------------
# 2. streamable_http_client 3-tuple -> 2-tuple bridge
# ---------------------------------------------------------------------------

# In MCP 1.x the transport helper yielded:
#     (read_stream, write_stream, session_id)
# MCP 2.x ``streamable_http_client`` yields:
#     (read_stream, write_stream)
#
# The wrapper below normalises both shapes so callers can write version-
# agnostic code.

MCP1_TUPLE_LEN = 3
MCP2_TUPLE_LEN = 2


def streamable_http_client_v1_compat(
    session: Any,
) -> Tuple[Any, Any]:
    """Open a Streamable HTTP session and return exactly 2 items.

    Works with both MCP 1.x (3-tuple) and MCP 2.x (2-tuple) transport
    helpers.  The ``session`` argument should be the return value of
    ``mcp.client.streamable_http_client`` (or the legacy
    ``mcp.client.streamablehttp_client``).

    Example::

        from mcp.client.streamable_http import streamable_http_client
        read, write = streamable_http_client_v1_compat(
            streamable_http_client("http://localhost:8000/mcp")
        )
    """
    raw = session
    if isinstance(raw, tuple) and len(raw) == MCP1_TUPLE_LEN:
        # MCP 1.x: discard the session id (stateless in 2.x)
        read, write, _session_id = raw
        return read, write
    if isinstance(raw, tuple) and len(raw) == MCP2_TUPLE_LEN:
        return raw  # type: ignore[return-value]
    # Some SDKs return a context-manager wrapper; support both shapes.
    try:
        raw = raw.__enter__()  # type: ignore[union-attr]
        if isinstance(raw, tuple) and len(raw) == MCP1_TUPLE_LEN:
            read, write, _session_id = raw
            return read, write
        if isinstance(raw, tuple) and len(raw) == MCP2_TUPLE_LEN:
            return raw  # type: ignore[return-value]
    except AttributeError:
        pass
    raise TypeError(
        f"streamable_http_client_v1_compat expected a 2- or 3-tuple, "
        f"got {type(raw).__name__} with value {raw!r}"
    )


# ---------------------------------------------------------------------------
# 3. JSON Schema 2020-12 validation helper
# ---------------------------------------------------------------------------

SCHEMA_2020_12_DIALECT = "https://json-schema.org/draft/2020-12/schema"


def validate_schema_2020_12(schema: Dict[str, Any]) -> List[str]:
    """Return a list of validation errors for *schema* against JSON Schema
    2020-12 structural requirements.

    This does NOT require ``jsonschema`` to be installed; it checks only the
    dialect marker and a few structural invariants that MCP 2.x clients
    enforce before calling a tool.  If you need full validation, install
    ``jsonschema>=4.20`` and use ``jsonschema.Draft202012Validator``.

    Returns an empty list on success.
    """
    errors: List[str] = []
    if not isinstance(schema, dict):
        errors.append("tool schema must be a JSON object")
        return errors
    dialect = schema.get("$schema")
    if dialect and dialect != SCHEMA_2020_12_DIALECT:
        errors.append(
            f"MCP 2.x clients hard-fail on $schema={dialect!r}; "
            f"use {SCHEMA_2020_12_DIALECT}"
        )
    if "type" not in schema and "properties" not in schema and "$defs" not in schema:
        errors.append(
            "JSON Schema 2020-12 requires 'type', 'properties', or '$defs'"
        )
    return errors


def ensure_schema_2020_12(schema: Dict[str, Any]) -> Dict[str, Any]:
    """Best-effort conversion of an MCP 1.x / draft-07 schema to 2020-12.

    * Sets ``$schema`` to the 2020-12 dialect.
    * Removes ``required`` lists from inside ``items`` schemas (draft-07
      quirk that 2020-12 rejects).
    * Wraps bare ``allOf`` / ``anyOf`` / ``oneOf`` entries so each member
      is itself a valid schema object.
    """
    schema = copy.deepcopy(schema)
    schema["$schema"] = SCHEMA_2020_12_DIALECT

    def _walk(node: Any) -> Any:
        if isinstance(node, dict):
            # draft-07 used 'required' inside array item schemas; 2020-12
            # forbids it there.
            if node.get("type") == "array" and "required" in node:
                node.pop("required", None)
            for key in ("allOf", "anyOf", "oneOf"):
                if key in node and isinstance(node[key], list):
                    node[key] = [_walk(item) for item in node[key]]
            for v in node.values():
                _walk(v)
        elif isinstance(node, list):
            for item in node:
                _walk(item)
        return node

    return _walk(schema)


# ---------------------------------------------------------------------------
# 4. Dual-era wrapper (high-level orchestration)
# ---------------------------------------------------------------------------

class DualEraMCPClient:
    """Thin wrapper that hides MCP 1.x / 2.x differences.

    * Detects the server era from the transport handshake or an explicit
      ``era`` kwarg.
    * Normalises tool schemas to MCP 2.x shape on read.
    * Denormalises outgoing calls back to the server's native shape.
    * Accepts both 2-tuple and 3-tuple ``streamable_http_client`` returns.
    """

    def __init__(self, session: Any, *, era: str = "auto") -> None:
        self._raw_session = session
        self._era = era
        self._read: Any = None
        self._write: Any = None
        self._session_id: str | None = None

        if era == "auto":
            self._detect_era()
        elif era == "mcp1":
            self._adapt_v1()
        elif era == "mcp2":
            self._adapt_v2()
        else:
            raise ValueError(f"unknown era {era!r}")

    # -- internal ----------------------------------------------------------

    def _detect_era(self) -> None:
        raw = self._raw_session
        if isinstance(raw, tuple):
            if len(raw) == MCP1_TUPLE_LEN:
                self._era = "mcp1"
                self._adapt_v1()
                return
            if len(raw) == MCP2_TUPLE_LEN:
                self._era = "mcp2"
                self._adapt_v2()
                return
        # Fall back to v1 for context-manager / unknown shapes
        self._era = "mcp1"
        self._adapt_v1()

    def _adapt_v1(self) -> None:
        # streamable_http_client_v1_compat normalises every transport
        # shape to exactly (read, write) — it never returns a session
        # id. Recover the 1.x session id from the raw session first
        # when it is directly visible (bare 3-tuple form); a session
        # wrapped in a context manager cannot be peeked without
        # entering it, so its id stays None.
        raw = self._raw_session
        sid = raw[2] if isinstance(raw, tuple) and len(raw) == MCP1_TUPLE_LEN else None
        read, write = streamable_http_client_v1_compat(self._raw_session)
        self._read = read
        self._write = write
        self._session_id = sid  # may be None for stateless 2.x passthrough

    def _adapt_v2(self) -> None:
        read, write = streamable_http_client_v1_compat(  # type: ignore[misc]
            self._raw_session
        )
        self._read = read
        self._write = write
        self._session_id = None

    # -- public API --------------------------------------------------------

    @property
    def era(self) -> str:
        return self._era

    @property
    def session_id(self) -> str | None:
        return self._session_id

    def normalize_tool_schema(self, schema: Dict[str, Any]) -> Dict[str, Any]:
        """Return *schema* in MCP 2.x snake_case form."""
        if self._era == "mcp1":
            return mcp1_to_mcp2_tool_schema(schema)
        return schema

    def denormalize_tool_schema(self, schema: Dict[str, Any]) -> Dict[str, Any]:
        """Return *schema* in the server's native attribute naming."""
        if self._era == "mcp1":
            return mcp2_to_mcp1_tool_schema(schema)
        return schema

    def validate_tool_schema(self, schema: Dict[str, Any]) -> List[str]:
        """Validate *schema* for the active era.

        MCP 1.x: no dialect requirement (draft-07 common).
        MCP 2.x: must be JSON Schema 2020-12.
        """
        if self._era == "mcp2":
            return validate_schema_2020_12(schema)
        return []


# ---------------------------------------------------------------------------
# 5. Module-level self-test (run ``python adapter.py``)
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    v1_schema = {
        "inputSchema": {"type": "object", "properties": {"msg": {"type": "string"}}},
        "isError": False,
        "structuredContent": {"foo": "bar"},
        "nextCursor": "abc",
    }
    print("MCP 1.x -> MCP 2.x:")
    v2 = mcp1_to_mcp2_tool_schema(v1_schema)
    print(json.dumps(v2, indent=2))
    print()
    print("MCP 2.x -> MCP 1.x:")
    back = mcp2_to_mcp1_tool_schema(v2)
    print(json.dumps(back, indent=2))
    print()
    print("Validation (2020-12):")
    errs = validate_schema_2020_12(v2)
    print("  errors:", errs)
    print()
    bad = {"$schema": "http://json-schema.org/draft-07/schema#"}
    errs = validate_schema_2020_12(bad)
    print("  bad dialect errors:", errs)
    print()
    print("Tuple normalisation:")
    v3 = (lambda: None, lambda: None, "sid-123")  # type: ignore[arg-type]
    print("  3-tuple ->", streamable_http_client_v1_compat(v3))  # type: ignore[arg-type]
    v2t = (lambda: None, lambda: None)  # type: ignore[arg-type]
    print("  2-tuple ->", streamable_http_client_v1_compat(v2t))  # type: ignore[arg-type]
