"""Native MCPN client example:
    PYTHONPATH=sdk/python python examples/python/client.py
"""
import json

from mcpn import MCPNClient

with MCPNClient(cid="cli-demo", client_key="client_key.pem",
                server_pubkey="server_pub.pem") as client:
    print("server:", client.server_info)
    print("tools:", json.dumps(client.caps(), indent=2))
    print("echo:", client.call("echo", {"msg": "hello"}))
    print("add:", client.call("add", {"a": 3, "b": 5}))
