// Native MCPN server. No adapter needed.
//   const srv = new MCPNServer({ clients, signingKey });
//   srv.registerTool("echo", ({msg}) => ({echo: msg}), "Echo", schema);
//   await srv.listen(8080);
import { createServer, Server, Socket } from "node:net";
import { createPublicKey, randomUUID } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { Decoder, encodeMessage, Msg, PROTOCOL_VERSION, VERSION, MAX_MESSAGE_SIZE } from "./protocol.ts";
import type { Message } from "./protocol.ts";
import { loadPublicKey, peekPayload, signToken, verifyToken } from "./crypto.ts";

export interface ClientEntry { publicKey: KeyObject; scopes: string[]; }
export type ToolFunc = (args: Record<string, unknown>) => unknown | Promise<unknown>;
interface Tool { desc: string; actions: string[]; func: ToolFunc; schema: Record<string, unknown>; }

export const ALLOWED_SCOPES = new Set(["mcp:tools:invoke", "mcp:tools:list"]);

export function loadClients(raw: { clients: Record<string, { public_key: string; scopes: string[] }> }): Record<string, ClientEntry> {
  const out: Record<string, ClientEntry> = {};
  for (const [cid, cfg] of Object.entries(raw.clients ?? {})) {
    out[cid] = { publicKey: loadPublicKey(cfg.public_key), scopes: [...(cfg.scopes ?? [])] };
  }
  return out;
}

function validateArgs(args: Record<string, unknown>, schema: Record<string, unknown>): string | null {
  // Minimal JSON-Schema subset: required + primitive property types.
  // Full JSON Schema validation is a roadmap item for this SDK (SPEC.md).
  const required = (schema.required as string[]) ?? [];
  for (const name of required) if (!(name in args)) return `'${name}' is a required property`;
  const props = (schema.properties as Record<string, { type?: string }>) ?? {};
  for (const [name, sub] of Object.entries(props)) {
    if (!(name in args) || !sub.type) continue;
    const v = args[name];
    const ok =
      sub.type === "string" ? typeof v === "string" :
      sub.type === "number" ? typeof v === "number" :
      sub.type === "integer" ? Number.isInteger(v) :
      sub.type === "boolean" ? typeof v === "boolean" :
      sub.type === "array" ? Array.isArray(v) :
      sub.type === "object" ? typeof v === "object" && v !== null : true;
    if (!ok) return `'${name}' must be ${sub.type}`;
  }
  return null;
}

export class MCPNServer {
  private tools = new Map<string, Tool>();
  private nonces = new Map<string, number>();
  private server: Server | null = null;
  readonly publicKey: KeyObject;
  private opts: { clients: Record<string, ClientEntry>; signingKey: KeyObject; tokenTtl?: number };
  constructor(opts: { clients: Record<string, ClientEntry>; signingKey: KeyObject; tokenTtl?: number }) {
    this.opts = opts;
    this.publicKey = createPublicKey(opts.signingKey);
  }
  registerTool(name: string, func: ToolFunc, desc: string,
               schema: Record<string, unknown> = { type: "object", properties: {} },
               actions: string[] = ["mcp:tools:invoke"]): void {
    this.tools.set(name, { desc, actions, func, schema });
  }
  capabilityIndex(): Record<string, { desc: string; actions: string[] }> {
    const out: Record<string, { desc: string; actions: string[] }> = {};
    for (const [name, t] of this.tools) out[name] = { desc: t.desc, actions: t.actions };
    return out;
  }
  listen(port: number, host = "127.0.0.1"): Promise<number> {
    this.server = createServer((sock) => { void this.handle(sock); });
    return new Promise((resolve) => {
      this.server!.listen(port, host, () => {
        resolve((this.server!.address() as { port: number }).port);
      });
    });
  }
  close(): Promise<void> {
    return new Promise((resolve) => this.server ? this.server.close(() => resolve()) : resolve());
  }
  private authenticate(credential: string): Record<string, unknown> | null {
    const peek = peekPayload(credential);
    if (!peek) return null;
    const entry = this.opts.clients[peek.cid as string];
    if (!entry) return null;
    const payload = verifyToken(credential, entry.publicKey);
    if (!payload || payload.cid !== peek.cid) return null;
    const nonce = payload.nonce as string;
    const now = Date.now() / 1000;
    for (const [n, exp] of this.nonces) if (exp < now) this.nonces.delete(n);
    if (!nonce || this.nonces.has(nonce)) return null;
    this.nonces.set(nonce, Math.min((payload.exp as number) ?? now + 300, now + 300));
    return payload;
  }
  private async handle(sock: Socket): Promise<void> {
    const decoder = new Decoder();
    const queue: Message[] = [];
    let notify: (() => void) | null = null;
    sock.on("data", (chunk: Buffer) => {
      try { queue.push(...decoder.push(chunk)); } catch { sock.destroy(); return; }
      notify?.();
    });
    const next = async (): Promise<Message> => {
      while (queue.length === 0) await new Promise<void>((r) => { notify = r; });
      return queue.shift()!;
    };
    const send = (type: number, payload: Record<string, unknown>, id?: unknown) => {
      sock.write(encodeMessage(type, id !== undefined ? { ...payload, id } : payload));
    };
    try {
      const hello = await next();
      if (hello.type !== Msg.HELLO) throw new Error("expected HELLO");
      const features = (hello.payload.features as string[]) ?? [];
      const authReply = features.includes("auth_result") ? Msg.AUTH_RESULT : Msg.AUTH;
      const auth = await next();
      if (auth.type !== Msg.AUTH) throw new Error("expected AUTH");
      const creds = this.authenticate(auth.payload.credential as string);
      const stamp = { protocol: PROTOCOL_VERSION, version: VERSION };
      if (!creds) { send(authReply, { ok: false, error: "bad_or_expired_credential", code: 401, ...stamp }); sock.end(); return; }
      const entry = this.opts.clients[creds.cid as string];
      const granted = ((creds.scopes as string[]) ?? []).filter(
        (s) => ALLOWED_SCOPES.has(s) && entry.scopes.includes(s));
      if (granted.length === 0) { send(authReply, { ok: false, error: "no authorized scopes", code: 403, ...stamp }); sock.end(); return; }
      const now = Date.now() / 1000;
      const token = signToken({
        jti: randomUUID(), cid: creds.cid, client: creds.client, scopes: granted,
        nbf: now, exp: now + (this.opts.tokenTtl ?? 900),
      }, this.opts.signingKey);
      send(authReply, { ok: true, token, scopes: granted, ...stamp,
                        max_message_size: MAX_MESSAGE_SIZE,
                        features: ["auth_result", "correlation_id"] });
      for (;;) {
        const msg = await next();
        const p = msg.payload;
        const id = p.id;
        if (msg.type === Msg.PING) { send(Msg.PONG, {}, id); continue; }
        if (msg.type === Msg.CAPS) {
          const c = typeof p.token === "string" ? verifyToken(p.token, this.publicKey) : null;
          if (!c) { send(Msg.CAPS_RESULT, { ok: false, error: "unauthorized", code: 401 }, id); continue; }
          if (!((c.scopes as string[]) ?? []).includes("mcp:tools:list")) {
            send(Msg.CAPS_RESULT, { ok: false, error: "missing_list_scope", code: 403 }, id); continue;
          }
          send(Msg.CAPS_RESULT, { ok: true, tools: this.capabilityIndex() }, id);
          continue;
        }
        if (msg.type === Msg.TOOL_DEF) {
          const c = typeof p.token === "string" ? verifyToken(p.token, this.publicKey) : null;
          if (!c) { send(Msg.TOOL_DEF_RESULT, { ok: false, error: "unauthorized", code: 401 }, id); continue; }
          if (!((c.scopes as string[]) ?? []).includes("mcp:tools:list")) {
            send(Msg.TOOL_DEF_RESULT, { ok: false, error: "missing_list_scope", code: 403 }, id); continue;
          }
          const tool = this.tools.get(p.tool_id as string);
          if (!tool) { send(Msg.TOOL_DEF_RESULT, { ok: false, error: "schema_not_found", code: 404 }, id); continue; }
          send(Msg.TOOL_DEF_RESULT, { ok: true, tool_id: p.tool_id, schema: tool.schema, actions: tool.actions }, id);
          continue;
        }
        if (msg.type === Msg.TOOL_CALL) {
          const c = typeof p.token === "string" ? verifyToken(p.token, this.publicKey) : null;
          if (!c) { send(Msg.TOOL_RESULT, { ok: false, error: "unauthorized", code: 401 }, id); continue; }
          const scopes = (c.scopes as string[]) ?? [];
          if (!scopes.includes("mcp:tools:invoke")) {
            send(Msg.TOOL_RESULT, { ok: false, error: "missing_invoke_scope", code: 403 }, id); continue;
          }
          const tool = this.tools.get(p.tool_id as string);
          if (!tool) { send(Msg.TOOL_RESULT, { ok: false, error: "tool_not_found", code: 404 }, id); continue; }
          if (tool.actions.some((a) => !scopes.includes(a))) {
            send(Msg.TOOL_RESULT, { ok: false, error: "missing_action_scope", code: 403 }, id); continue;
          }
          const args = (p.args as Record<string, unknown>) ?? {};
          const invalid = validateArgs(args, tool.schema);
          if (invalid) { send(Msg.TOOL_RESULT, { ok: false, error: `invalid arguments: ${invalid}`, code: 400 }, id); continue; }
          try {
            const result = await tool.func(args);
            send(Msg.TOOL_RESULT, { ok: true, result }, id);
          } catch (e) {
            send(Msg.TOOL_RESULT, { ok: false, error: `internal_error: ${(e as Error).message}`, code: 500 }, id);
          }
          continue;
        }
        throw new Error(`unexpected type ${msg.type} after auth`);
      }
    } catch {
      sock.destroy();
    }
  }
}

export function buildEchoServer(clients: Record<string, ClientEntry>, signingKey: KeyObject): MCPNServer {
  const srv = new MCPNServer({ clients, signingKey });
  srv.registerTool("echo", (a) => ({ echo: a.msg }), "Echo back the input message",
    { type: "object", properties: { msg: { type: "string" } }, required: ["msg"] });
  srv.registerTool("add", (a) => ({ sum: (a.a as number) + (a.b as number) }), "Add two numbers a and b",
    { type: "object", properties: { a: { type: "number" }, b: { type: "number" } }, required: ["a", "b"] });
  return srv;
}
