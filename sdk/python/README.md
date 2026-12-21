# MCPN Python SDK

Native MCPN for everybody. Implement the protocol directly, no adapter.

Install from this folder: `pip install .`

Server:

    from mcpn import MCPNServer, load_clients
    from mcpn import crypto
    import asyncio
    from mcpn.server import make_server

    srv = MCPNServer(clients=load_clients("clients.json"),
                     signing_key=crypto.load_private_key("server_key.pem"))
    srv.register_tool("echo", lambda msg: {"echo": msg}, "Echo back the input",
                      schema={"type": "object",
                              "properties": {"msg": {"type": "string"}},
                              "required": ["msg"]})
    asyncio.run(make_server("127.0.0.1", 8080, srv))

Client:

    from mcpn import MCPNClient
    with MCPNClient(cid="cli-demo", client_key="client_key.pem",
                    server_pubkey="server_pub.pem") as client:
        print(client.caps())
        print(client.call("echo", {"msg": "hello"}))

Keys come from the repo-root keygen.py. Wire spec: ../../SPEC.md.
Apache-2.0. Copyright 2026 Carlos Alejandro Cuellar.
