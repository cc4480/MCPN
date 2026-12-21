"""Pair A regression test — Bug 1: async decoder fragmentation.

protocol.async_decode_message used stream.read(n), which returns UP TO
n bytes; any message fragmented across TCP segments raised
ProtocolError and the server closed the connection.

Run against a tree by pointing PYTHONPATH at it:
    PYTHONPATH=<tree> python3 test_pairA_fragmentation.py
Exits 0 when every case passes, 1 otherwise.
"""
import asyncio
import sys

import protocol
from protocol import ProtocolError, async_decode_message, encode_message

RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, ok))
    print(f"{'PASS' if ok else 'FAIL'}: {name}" + (f" — {detail}" if detail else ""))


class ChunkedStream:
    """Async stream double: read(n) returns at most chunk_size bytes,
    then b"" at EOF — exactly asyncio StreamReader semantics, with the
    fragmentation made deterministic."""

    def __init__(self, data: bytes, chunk_size: int):
        self._data = data
        self._pos = 0
        self._chunk = chunk_size

    async def read(self, n: int) -> bytes:
        if self._pos >= len(self._data):
            return b""
        end = min(self._pos + min(n, self._chunk), len(self._data))
        out = self._data[self._pos:end]
        self._pos = end
        return out


async def case_fragmented_tiny_chunks():
    wire = encode_message(protocol.PING, {"seq": 1})
    msg = await async_decode_message(ChunkedStream(wire, 1))
    assert msg["type"] == protocol.PING and msg["payload"] == {"seq": 1}, msg


async def case_fragmented_large_payload():
    payload = {"blob": "x" * 500, "n": 42}
    wire = encode_message(protocol.TOOL_CALL, payload)
    msg = await async_decode_message(ChunkedStream(wire, 3))
    assert msg["type"] == protocol.TOOL_CALL and msg["payload"] == payload, msg


async def case_fragmented_real_socket():
    payload = {"hello": "world", "pad": "y" * 200}
    wire = encode_message(protocol.HELLO, payload)

    async def serve(reader, writer):
        try:
            for i in range(len(wire)):
                writer.write(wire[i:i + 1])
                await writer.drain()
                await asyncio.sleep(0.001)
            await asyncio.sleep(0.05)
        finally:
            writer.close()

    server = await asyncio.start_server(serve, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        msg = await asyncio.wait_for(async_decode_message(reader), timeout=10)
        writer.close()
        assert msg["type"] == protocol.HELLO and msg["payload"] == payload, msg
    finally:
        server.close()
        await server.wait_closed()


async def case_clean_eof_at_boundary():
    try:
        await async_decode_message(ChunkedStream(b"", 5))
    except EOFError:
        return
    raise AssertionError("expected EOFError on clean close")


async def case_truncated_header():
    wire = encode_message(protocol.PING, {"seq": 1})[:2]
    try:
        await async_decode_message(ChunkedStream(wire, 64))
    except ProtocolError as e:
        assert "incomplete header" in str(e), e
        return
    raise AssertionError("expected ProtocolError(incomplete header)")


async def case_truncated_body():
    wire = encode_message(protocol.TOOL_CALL, {"blob": "z" * 100})[:-10]
    try:
        await async_decode_message(ChunkedStream(wire, 64))
    except ProtocolError as e:
        assert "incomplete payload" in str(e), e
        return
    raise AssertionError("expected ProtocolError(incomplete payload)")


async def main():
    cases = [
        ("fragmented message, 1-byte chunks decodes", case_fragmented_tiny_chunks),
        ("fragmented message, 3-byte chunks, 500B payload decodes", case_fragmented_large_payload),
        ("fragmented message over a real TCP socket decodes", case_fragmented_real_socket),
        ("clean EOF at message boundary -> EOFError (preserved)", case_clean_eof_at_boundary),
        ("truncated header -> ProtocolError incomplete header (preserved)", case_truncated_header),
        ("truncated body -> ProtocolError incomplete payload (preserved)", case_truncated_body),
    ]
    for name, fn in cases:
        try:
            await fn()
            check(name, True)
        except Exception as e:
            check(name, False, f"{type(e).__name__}: {e}")
    failed = [n for n, ok in RESULTS if not ok]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
