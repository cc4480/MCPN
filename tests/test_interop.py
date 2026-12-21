"""Cross-language interop: Python client <-> TypeScript server and
TypeScript client <-> Python server, same keys, same wire.

Run: python tests/test_interop.py   (from repo root; needs node >= 22.6
for TypeScript type stripping, or a built sdk/typescript/dist)
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "sdk", "python"))

PASS = FAIL = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  PASS  {name}")
    else:
        FAIL += 1
        print(f"  FAIL  {name}   {detail}")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_tcp(port, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def wait_port(port, proc, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return True
        except OSError:
            time.sleep(0.2)
    return False


STRICT_SCHEMA = {
    "type": "object",
    "properties": {
        "mode": {"type": "string", "enum": ["a", "b"]},
        "count": {"type": "integer", "minimum": 2},
        "nested": {"type": "object", "properties": {"x": {"type": "string"}},
                   "required": ["x"], "additionalProperties": False},
    },
    "required": ["mode", "count"],
    "additionalProperties": False,
}

TS_SERVER = """
import { readFileSync } from "node:fs";
import { buildEchoServer, loadClients, loadPrivateKey } from "%s/sdk/typescript/src/index.ts";
const srv = buildEchoServer(
  loadClients(JSON.parse(readFileSync(process.argv[2], "utf8"))),
  loadPrivateKey(process.argv[3]));
srv.registerTool("strict", (a) => ({ ok: true, mode: a.mode }), "Strict schema tool",
  JSON.parse(process.argv[5]));
console.log("listening", await srv.listen(Number(process.argv[4])));
"""

TS_CLIENT = """
import { MCPNClient } from "%s/sdk/typescript/src/index.ts";
const client = await new MCPNClient({ port: Number(process.argv[2]), cid: "cli-demo",
  clientKey: process.argv[3], serverPubkey: process.argv[4] }).connect();
console.log(JSON.stringify({ caps: Object.keys(await client.caps()).sort(),
  echo: await client.call("echo", { msg: "hello" }),
  add: await client.call("add", { a: 3, b: 5 }),
  protocol: client.serverInfo.protocol }));
client.close();
"""

TS_STRICT_CLIENT = """
import { MCPNClient, validateArgs } from "%s/sdk/typescript/src/index.ts";
const client = await new MCPNClient({ port: Number(process.argv[2]), cid: "cli-demo",
  clientKey: process.argv[3], serverPubkey: process.argv[4] }).connect();
const out = { valid: await client.call("strict", { mode: "b", count: 3 }), rejected: [] };
for (const bad of [{ mode: "c", count: 2 }, { mode: "a", count: 1 },
                   { mode: "a", count: 2, extra: 1 },
                   { mode: "a", count: 2, nested: {} }]) {
  try { await client.call("strict", bad); out.rejected.push(false); }
  catch (e) { out.rejected.push(String(e.message).includes("invalid arguments")); }
}
out.unsupportedFailsClosed = validateArgs({}, { type: "object", allOf: [] }) !== null;
out.unsupportedWithHook = validateArgs({}, { type: "object", allOf: [] }, "args", true) === null;
console.log(JSON.stringify(out));
client.close();
"""

TS_GOLDEN = """
import { createPrivateKey } from "node:crypto";
import { canonicalString, signToken } from "%s/sdk/typescript/src/index.ts";
const seed = Buffer.from(Array.from({ length: 32 }, (_, i) => i));
const der = Buffer.concat([
  Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
const key = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
const payload = { z: "é\\n\\u0001", a: { b: [1.5, 2.0, 0.1, 1e21], a: "x" },
                  float: 1.0, exp: 9999999999 };
console.log(JSON.stringify({ canonical: canonicalString(payload),
                             token: signToken(payload, key) }));
"""


def main():
    node = shutil.which("node")
    if not node:
        print("SKIP interop: node not found")
        return 0
    with tempfile.TemporaryDirectory() as tmp:
        # Keys via the repo keygen, exactly as a user would.
        subprocess.run([sys.executable, os.path.join(ROOT, "keygen.py"), "server",
                        "--key-out", f"{tmp}/server_key.pem",
                        "--pub-out", f"{tmp}/server_pub.pem"],
                       check=True, cwd=tmp, capture_output=True)
        subprocess.run([sys.executable, os.path.join(ROOT, "keygen.py"), "client",
                        "--cid", "cli-demo", "--key-out", f"{tmp}/client_key.pem",
                        "--clients", f"{tmp}/clients.json"],
                       check=True, cwd=tmp, capture_output=True)

        # 1. TypeScript server, Python SDK client
        ts_server = os.path.join(tmp, "ts_server.ts")
        with open(ts_server, "w") as f:
            f.write(TS_SERVER % ROOT)
        port = free_port()
        proc = subprocess.Popen([node, ts_server, f"{tmp}/clients.json",
                                 f"{tmp}/server_key.pem", str(port),
                                 json.dumps(STRICT_SCHEMA)],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            check("typescript server starts", wait_port(port, proc))
            from mcpn import MCPNClient
            client = MCPNClient(port=port, cid="cli-demo",
                                client_key=f"{tmp}/client_key.pem",
                                server_pubkey=f"{tmp}/server_pub.pem").connect()
            check("py client -> ts server caps", {"echo", "add"} <= set(client.caps()))
            check("py client -> ts server echo",
                  client.call("echo", {"msg": "hello"}) == {"echo": "hello"})
            check("py client -> ts server add", client.call("add", {"a": 3, "b": 5}) == {"sum": 8})
            check("py client sees ts server stamp",
                  client.server_info.get("protocol") == "mcpn/0.1")
            check("py client -> ts strict valid",
                  client.call("strict", {"mode": "a", "count": 2}) == {"ok": True, "mode": "a"})
            for label, bad_args in [
                    ("enum", {"mode": "c", "count": 2}),
                    ("minimum", {"mode": "a", "count": 1}),
                    ("additionalProperties", {"mode": "a", "count": 2, "extra": 1}),
                    ("nested required", {"mode": "a", "count": 2, "nested": {}})]:
                try:
                    client.call("strict", bad_args)
                    check(f"py client -> ts strict rejects {label}", False, "accepted")
                except Exception as e:
                    check(f"py client -> ts strict rejects {label}",
                          "invalid arguments" in str(e), str(e))
            page = client.caps_page(tags=["math"])
            check("py client -> ts caps tags filter",
                  list(page.get("tools", {})) == ["add"], str(page))
            client.close()
        finally:
            proc.terminate()
            proc.wait(timeout=10)

        # 2. Python reference server, TypeScript client
        port = free_port()
        proc = subprocess.Popen([sys.executable, os.path.join(ROOT, "server.py"),
                                 "--host", "127.0.0.1", "--port", str(port),
                                 "--clients", f"{tmp}/clients.json",
                                 "--signing-key", f"{tmp}/server_key.pem"],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            check("python server starts", wait_port(port, proc))
            ts_client = os.path.join(tmp, "ts_client.ts")
            with open(ts_client, "w") as f:
                f.write(TS_CLIENT % ROOT)
            out = subprocess.run([node, ts_client, str(port), f"{tmp}/client_key.pem",
                                  f"{tmp}/server_pub.pem"],
                                 capture_output=True, text=True, timeout=30)
            check("ts client exits 0", out.returncode == 0, out.stderr[-500:])
            data = json.loads(out.stdout.strip().splitlines()[-1]) if out.stdout.strip() else {}
            check("ts client -> py server caps", {"echo", "add"} <= set(data.get("caps", [])))
            check("ts client -> py server echo", data.get("echo") == {"echo": "hello"})
            check("ts client -> py server add", data.get("add") == {"sum": 8})
            check("ts client sees py server stamp", data.get("protocol") == "mcpn/0.1")
        finally:
            proc.terminate()
            proc.wait(timeout=10)

        # 3. Python SDK server with strict tool, TypeScript client negatives
        import asyncio
        import threading
        sys.path.insert(0, os.path.join(ROOT, "sdk", "python"))
        from mcpn import MCPNServer, load_clients as py_load_clients
        from mcpn import crypto as py_crypto
        py_srv = MCPNServer(
            clients=py_load_clients(f"{tmp}/clients.json"),
            signing_key=py_crypto.load_private_key(f"{tmp}/server_key.pem"))
        py_srv.register_tool("strict", lambda mode, count, nested=None: {"ok": True, "mode": mode},
                             "Strict schema tool", schema=STRICT_SCHEMA)
        port = free_port()
        loop = asyncio.new_event_loop()
        async def serve():
            handle = await asyncio.start_server(py_srv.handle, "127.0.0.1", port)
            async with handle:
                await handle.serve_forever()
        thread = threading.Thread(target=lambda: loop.run_until_complete(serve()),
                                  daemon=True)
        thread.start()
        try:
            check("python sdk strict server starts", _wait_tcp(port))
            ts_strict = os.path.join(tmp, "ts_strict.ts")
            with open(ts_strict, "w") as f:
                f.write(TS_STRICT_CLIENT % ROOT)
            out = subprocess.run([node, ts_strict, str(port), f"{tmp}/client_key.pem",
                                  f"{tmp}/server_pub.pem"],
                                 capture_output=True, text=True, timeout=30)
            check("ts strict client exits 0", out.returncode == 0, out.stderr[-500:])
            data = json.loads(out.stdout.strip().splitlines()[-1]) if out.stdout.strip() else {}
            check("ts client -> py strict valid",
                  data.get("valid") == {"ok": True, "mode": "b"}, str(data))
            check("ts client -> py strict rejects enum/minimum/additional/nested",
                  data.get("rejected") == [True, True, True, True], str(data))
            check("ts validateArgs unsupported keyword fails closed, hook opens it",
                  data.get("unsupportedFailsClosed") is True
                  and data.get("unsupportedWithHook") is True, str(data))
        finally:
            pass  # daemon thread; process exit ends the in-process server

        # 4. Golden canonical bytes + identical signed token, both languages
        from cryptography.hazmat.primitives.asymmetric import ed25519
        import crypto as root_crypto
        import protocol as root_proto
        payload = {"z": "é\n\u0001", "a": {"b": [1.5, 2.0, 0.1, 1e21], "a": "x"},
                   "float": 1.0, "exp": 9999999999}
        seed_key = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        py_canonical = root_proto.canonical_json(payload).decode("utf-8")
        py_token = root_crypto.sign_token(payload, seed_key)
        ts_golden = os.path.join(tmp, "ts_golden.ts")
        with open(ts_golden, "w") as f:
            f.write(TS_GOLDEN % ROOT)
        out = subprocess.run([node, ts_golden], capture_output=True, text=True, timeout=30)
        check("ts golden script exits 0", out.returncode == 0, out.stderr[-500:])
        data = json.loads(out.stdout.strip().splitlines()[-1]) if out.stdout.strip() else {}
        check("golden canonical bytes identical py/ts",
              data.get("canonical") == py_canonical,
              f"{data.get('canonical')} != {py_canonical}")
        check("golden signed token identical py/ts",
              data.get("token") == py_token, "token mismatch")

    print(f"{PASS} passed, {FAIL} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    raise SystemExit(main())
