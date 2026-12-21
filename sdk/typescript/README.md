# MCPN TypeScript SDK

Native MCPN for everybody. Implement the protocol directly, no adapter.
Zero runtime dependencies: node:crypto Ed25519 and node:net only.
Node 20 or newer. Build with `npm install && npm run build`, or run the
TypeScript sources directly on Node 22.6+ type stripping as the examples do.

Server:

    import { MCPNServer, loadClients, loadPrivateKey } from "mcpn";
    import { readFileSync } from "node:fs";
    const srv = new MCPNServer({
      clients: loadClients(JSON.parse(readFileSync("clients.json", "utf8"))),
      signingKey: loadPrivateKey("server_key.pem"),
    });
    srv.registerTool("echo", (a) => ({ echo: a.msg }), "Echo back the input",
      { type: "object", properties: { msg: { type: "string" } }, required: ["msg"] });
    await srv.listen(8080);

Client:

    import { MCPNClient } from "mcpn";
    const client = await new MCPNClient({ cid: "cli-demo",
      clientKey: "client_key.pem", serverPubkey: "server_pub.pem" }).connect();
    console.log(await client.caps());
    console.log(await client.call("echo", { msg: "hello" }));
    client.close();

Argument validation is a strict documented subset (type, properties,
required, additionalProperties, enum, const, minimum, maximum,
exclusiveMinimum/Maximum, minLength, maxLength, pattern, items,
minItems, maxItems). Unsupported validation keywords fail closed
unless you pass a validator hook in server options, for example Ajv,
which then owns full JSON Schema. Zero runtime dependencies either
way. The Python SDK validates full JSON Schema today; schemas inside
the subset get identical verdicts in both SDKs.

Server options include allowedScopes, signingKid,
previousSigningKeys, revokedJtis, revokedCids, maxConnections,
handshakeTimeoutMs, idleTimeoutMs, nonceCacheMax, rate limits, and
validator. Client options include kid and srvNonceTimeoutMs; caps()
accepts query, tags, limit, and cursor. Wire spec: ../../SPEC.md.
Apache-2.0. Copyright 2026 Carlos Alejandro Cuellar.
