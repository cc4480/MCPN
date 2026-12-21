// Native MCPN server example. Run from repo root after keygen (README.md):
//   node examples/typescript/server.ts
import { readFileSync } from "node:fs";
import { MCPNServer, loadClients, loadPrivateKey } from "../../sdk/typescript/src/index.ts";

const srv = new MCPNServer({
  clients: loadClients(JSON.parse(readFileSync("clients.json", "utf8"))),
  signingKey: loadPrivateKey("server_key.pem"),
});
srv.registerTool("echo", (a) => ({ echo: a.msg }), "Echo back the input message",
  { type: "object", properties: { msg: { type: "string" } }, required: ["msg"] });
srv.registerTool("add", (a) => ({ sum: (a.a as number) + (a.b as number) }), "Add two numbers a and b",
  { type: "object", properties: { a: { type: "number" }, b: { type: "number" } }, required: ["a", "b"] });
const port = await srv.listen(8080);
console.log(`Serving MCPN on 127.0.0.1:${port}`);
