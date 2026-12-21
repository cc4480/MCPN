"""MCP-N (Nexus Protocol) v2 - wire framing helpers.

Framing (per message):
    uint32 (LE)  payload length in bytes
    1 byte       message type
    bytes        UTF-8 JSON payload

Message types:
    HELLO          0x01  C->S open connection (identity + version)
    AUTH           0x02  C->S signed credential -> capability token
    CAPS           0x03  C->S request capability index
    CAPS_RESULT    0x04  S->C capability index
    TOOL_CALL      0x05  C->S execute a tool
    TOOL_RESULT    0x06  S->C tool result / structured error
    PING           0x07  keepalive
    PONG           0x08  keepalive reply
    TOOL_DEF       0x09  C->S fetch full tool schema (progressive disclosure)
    TOOL_DEF_RESULT 0x0A S->C tool schema / error
    AUTH_RESULT    0x0B S->C auth outcome (only when negotiated, see SPEC.md)

Version: MCPN 0.1.0, wire protocol "mcpn/0.1". Optional payload field
"id" is a request-correlation ID echoed by responders. Normative cap:
MAX_MESSAGE_SIZE (1 MiB); see SPEC.md section 3.
"""
import json
import struct

HELLO, AUTH, CAPS, CAPS_RESULT, TOOL_CALL, TOOL_RESULT, PING, PONG, TOOL_DEF, TOOL_DEF_RESULT, AUTH_RESULT = range(0x01, 0x0C)

VERSION = "0.1.0"
PROTOCOL_VERSION = "mcpn/0.1"
# Reserved for the resources/prompts roadmap (SPEC.md section 9). Not implemented.
RESERVED_TYPES = {0x0C: "RESOURCES", 0x0D: "RESOURCES_RESULT", 0x0E: "RESOURCE_READ",
                  0x0F: "RESOURCE_RESULT", 0x10: "PROMPTS", 0x11: "PROMPTS_RESULT",
                  0x12: "PROMPT_GET", 0x13: "PROMPT_RESULT"}

TYPE_NAMES = {
    HELLO: "HELLO",
    AUTH: "AUTH",
    CAPS: "CAPS",
    CAPS_RESULT: "CAPS_RESULT",
    TOOL_CALL: "TOOL_CALL",
    TOOL_RESULT: "TOOL_RESULT",
    PING: "PING",
    PONG: "PONG",
    TOOL_DEF: "TOOL_DEF",
    TOOL_DEF_RESULT: "TOOL_DEF_RESULT",
    AUTH_RESULT: "AUTH_RESULT",
}

MAX_MESSAGE_SIZE = 1 * 1024 * 1024  # 1 MiB


class ProtocolError(Exception):
    pass


def _read_exact(stream, n: int) -> bytes:
    chunks = []
    remaining = n
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            raise EOFError("connection closed mid-message")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def encode_message(msg_type: int, payload: dict) -> bytes:
    if msg_type not in TYPE_NAMES:
        raise ProtocolError(f"unknown type {msg_type}")
    body = canonical_json(payload)
    if len(body) > MAX_MESSAGE_SIZE:
        raise ProtocolError(f"payload too large: {len(body)} bytes (max {MAX_MESSAGE_SIZE})")
    return struct.pack("<I", len(body)) + bytes([msg_type]) + body


def _parse_body(body: bytes):
    try:
        return json.loads(body.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise ProtocolError(f"bad json payload: {e}")


def decode_message(stream) -> dict:
    header = _read_exact(stream, 5)
    length = struct.unpack("<I", header[:4])[0]
    if length > MAX_MESSAGE_SIZE:
        raise ProtocolError(f"message too large: header claims {length} bytes (max {MAX_MESSAGE_SIZE})")
    body = _read_exact(stream, length)
    return {"type": header[4], "payload": _parse_body(body)}


async def _read_exact_async(stream, n: int) -> bytes:
    """Async twin of _read_exact: loop over short reads until n bytes.

    stream.read(n) returns *up to* n bytes, so a message fragmented
    across TCP segments must be reassembled here. Returns short of n
    only when the stream hits EOF (read returns b"").
    """
    chunks = []
    remaining = n
    while remaining > 0:
        chunk = await stream.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


async def async_decode_message(stream) -> dict:
    header = await _read_exact_async(stream, 5)
    if not header:
        raise EOFError("connection closed")
    if len(header) < 5:
        raise ProtocolError("incomplete header")
    length = struct.unpack("<I", header[:4])[0]
    if length > MAX_MESSAGE_SIZE:
        raise ProtocolError(f"message too large: header claims {length} bytes (max {MAX_MESSAGE_SIZE})")
    body = await _read_exact_async(stream, length)
    if len(body) < length:
        raise ProtocolError("incomplete payload")
    return {"type": header[4], "payload": _parse_body(body)}


def message_type_name(msg_type: int) -> str:
    return TYPE_NAMES.get(msg_type, f"0x{msg_type:02x}")


def _format_float_js(value: float) -> str:
    """ECMAScript Number::toString for finite floats.

    MCPN canonical JSON uses this spelling in every language so signed
    bytes do not drift between Python repr and JavaScript JSON.stringify
    (1.0, 1e16, and 1e-6 are the classic traps).
    """
    import math
    from decimal import Decimal

    if not math.isfinite(value):
        raise ProtocolError("non-finite numbers are not valid MCPN JSON")
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    dec = Decimal(repr(abs(value))).normalize()
    digits = "".join(str(d) for d in dec.as_tuple().digits)
    # value = digits * 10^exp10; n is position of decimal point after
    # the first digit in ECMAScript's formulation (value = 0.digits*10^n
    # equivalently digits with point after n-k digits).
    exp10 = dec.as_tuple().exponent
    k = len(digits)
    n = k + exp10
    if k <= n <= 21:
        return sign + digits + "0" * (n - k)
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + "0" * (-n) + digits
    mantissa = digits if k == 1 else digits[0] + "." + digits[1:]
    exponent = n - 1
    return f"{sign}{mantissa}e{'+' if exponent >= 0 else '-'}{abs(exponent)}"


def canonical_json(value) -> bytes:
    """MCPN canonical JSON bytes (SPEC.md section 2.1).

    UTF-8, object keys sorted by Unicode code point, no whitespace,
    minimal string escapes, ECMAScript number spelling. Lone surrogates
    and non-finite numbers are rejected. Integers outside the IEEE-754
    safe range are rejected in signed/canonical contexts because other
    languages cannot represent them exactly.
    """
    if value is None:
        return b"null"
    if value is True:
        return b"true"
    if value is False:
        return b"false"
    if isinstance(value, int):
        if abs(value) > 9007199254740991:
            raise ProtocolError("integer outside IEEE-754 safe range")
        return str(value).encode("ascii")
    if isinstance(value, float):
        return _format_float_js(value).encode("ascii")
    if isinstance(value, str):
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
            raise ProtocolError("lone surrogate is not valid MCPN JSON")
        return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if isinstance(value, (list, tuple)):
        return b"[" + b",".join(canonical_json(v) for v in value) + b"]"
    if isinstance(value, dict):
        parts = []
        for key in sorted(value.keys()):
            if not isinstance(key, str):
                raise ProtocolError("JSON object keys must be strings")
            parts.append(canonical_json(key) + b":" + canonical_json(value[key]))
        return b"{" + b",".join(parts) + b"}"
    raise ProtocolError(f"unsupported JSON value: {type(value).__name__}")
