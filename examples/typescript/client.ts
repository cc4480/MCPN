// Native MCPN client example:
//   node examples/typescript/client.ts
import { MCPNClient } from "../../sdk/typescript/src/index.ts";

const client = await new MCPNClient({ cid: "cli-demo",
  clientKey: "client_key.pem", serverPubkey: "server_pub.pem" }).connect();
console.log("server:", client.serverInfo);
console.log("tools:", JSON.stringify(await client.caps(), null, 2));
console.log("echo:", await client.call("echo", { msg: "hello" }));
console.log("add:", await client.call("add", { a: 3, b: 5 }));
client.close();
