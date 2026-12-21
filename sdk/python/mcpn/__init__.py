"""MCPN (MCP Nexus) native Python SDK. Version 0.1.0, wire mcpn/0.1.

Implement MCPN directly. No adapter required; adapter.py in the repo root
exists only to migrate legacy MCP servers.
"""
from .client import MCPNClient, MCPNError
from .protocol import PROTOCOL_VERSION, VERSION
from .server import MCPNServer, MCPServer, build_echo_server, load_clients

__all__ = ["MCPNClient", "MCPNError", "MCPNServer", "MCPServer",
           "build_echo_server", "load_clients", "VERSION", "PROTOCOL_VERSION"]
__version__ = VERSION
