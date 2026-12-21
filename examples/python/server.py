"""Native MCPN server example. Run from repo root after keygen (README.md):
    PYTHONPATH=sdk/python python examples/python/server.py
"""
import asyncio
import sys

from mcpn import MCPNServer, crypto, load_clients
from mcpn.server import make_server


def main():
    srv = MCPNServer(clients=load_clients("clients.json"),
                     signing_key=crypto.load_private_key("server_key.pem"))
    srv.register_tool("echo", lambda msg: {"echo": msg}, "Echo back the input message",
                      schema={"type": "object", "properties": {"msg": {"type": "string"}},
                              "required": ["msg"]})
    srv.register_tool("add", lambda a, b: {"sum": a + b}, "Add two numbers a and b",
                      schema={"type": "object",
                              "properties": {"a": {"type": "number"}, "b": {"type": "number"}},
                              "required": ["a", "b"]})
    asyncio.run(make_server("127.0.0.1", 8080, srv))


if __name__ == "__main__":
    sys.exit(main())
