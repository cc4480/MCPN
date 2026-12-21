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
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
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
