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


TS_SERVER = """
import { readFileSync } from "node:fs";
import { buildEchoServer, loadClients, loadPrivateKey } from "%s/sdk/typescript/src/index.ts";
const srv = buildEchoServer(
  loadClients(JSON.parse(readFileSync(process.argv[2], "utf8"))),
  loadPrivateKey(process.argv[3]));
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
                                 f"{tmp}/server_key.pem", str(port)],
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

    print(f"{PASS} passed, {FAIL} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    raise SystemExit(main())
