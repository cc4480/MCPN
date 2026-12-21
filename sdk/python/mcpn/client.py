"""Native MCPN client. No adapter needed.

    client = MCPNClient("127.0.0.1", 8080, cid="cli-demo",
                        client_key="client_key.pem", server_pubkey="server_pub.pem")
    client.connect()
    print(client.caps())
    print(client.call("echo", {"msg": "hello"}))
    client.close()
"""
import socket
import uuid
from datetime import datetime, timezone

from . import crypto
from .protocol import (
    AUTH, AUTH_RESULT, CAPS, CAPS_RESULT, HELLO, PING, PONG, PROTOCOL_VERSION,
    TOOL_CALL, TOOL_DEF, TOOL_DEF_RESULT, TOOL_RESULT, decode_message,
    encode_message,
)


class MCPNError(Exception):
    def __init__(self, payload):
        self.payload = payload
        super().__init__(str(payload.get("error", payload)))


class MCPNClient:
    def __init__(self, host="127.0.0.1", port=8080, cid="cli-demo",
                 client="mcpn-python-client", client_key=None, server_pubkey=None,
                 scopes=("mcp:tools:list", "mcp:tools:invoke"), timeout=10):
        self.host, self.port, self.cid, self.client = host, port, cid, client
        self.scopes = list(scopes)
        self.timeout = timeout
        self._client_key = crypto.load_private_key(client_key)
        self._server_pub = crypto.load_public_key(server_pubkey)
        self._sock = None
        self._rfile = None
        self.token = None
        self.granted_scopes = []
        self.server_info = {}
        self._seq = 0

    def _next_id(self):
        self._seq += 1
        return f"req-{self._seq}"

    def _send(self, msg_type, payload):
        self._sock.sendall(encode_message(msg_type, payload))

    def _request(self, msg_type, payload, expect_type):
        req_id = self._next_id()
        self._send(msg_type, {**payload, "id": req_id})
        resp = decode_message(self._rfile)
        if resp["type"] != expect_type:
            raise MCPNError({"error": f"expected type {expect_type}, got {resp['type']}"})
        if resp["payload"].get("id") not in (None, req_id):
            raise MCPNError({"error": "correlation id mismatch"})
        if not resp["payload"].get("ok", True):
            raise MCPNError(resp["payload"])
        return resp["payload"]

    def connect(self):
        self._sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        self._rfile = self._sock.makefile("rb")
        self._send(HELLO, {"protocol": PROTOCOL_VERSION,
                           "features": ["auth_result", "correlation_id"],
                           "identity": {"cid": self.cid, "client": self.client}})
        now = datetime.now(timezone.utc).timestamp()
        credential = crypto.sign_token({
            "cid": self.cid, "client": self.client, "scopes": self.scopes,
            "nonce": str(uuid.uuid4()), "nbf": now, "exp": now + 60,
        }, self._client_key)
        self._send(AUTH, {"credential": credential})
        resp = decode_message(self._rfile)
        if resp["type"] not in (AUTH, AUTH_RESULT) or not resp["payload"].get("ok"):
            raise MCPNError(resp["payload"])
        self.token = resp["payload"]["token"]
        self.granted_scopes = resp["payload"].get("scopes", [])
        self.server_info = {k: resp["payload"].get(k) for k in
                            ("protocol", "version", "max_message_size", "features")}
        if crypto.verify_token(self.token, self._server_pub) is None:
            raise MCPNError({"error": "capability token failed verification"})
        return self

    def caps(self):
        return self._request(CAPS, {"token": self.token}, CAPS_RESULT)["tools"]

    def tool_def(self, tool_id):
        return self._request(TOOL_DEF, {"token": self.token, "tool_id": tool_id},
                             TOOL_DEF_RESULT)

    def call(self, tool_id, args=None):
        payload = self._request(TOOL_CALL, {"token": self.token, "tool_id": tool_id,
                                            "args": args or {}}, TOOL_RESULT)
        return payload["result"]

    def ping(self):
        req_id = self._next_id()
        self._send(PING, {"id": req_id})
        resp = decode_message(self._rfile)
        return resp["type"] == PONG

    def close(self):
        if self._sock is not None:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None

    def __enter__(self):
        return self.connect()

    def __exit__(self, *exc):
        self.close()
