// Native MCPN server. No adapter needed.
//   const srv = new MCPNServer({ clients, signingKey });
//   srv.registerTool("echo", ({msg}) => ({echo: msg}), "Echo", schema);
//   await srv.listen(8080);
import { createServer, Server, Socket } from "node:net";
import { createHash, createPublicKey, randomBytes, randomUUID } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { Decoder, encodeMessage, Msg, PROTOCOL_VERSION, VERSION, MAX_MESSAGE_SIZE, canonicalJson } from "./protocol.ts";
import type { Message } from "./protocol.ts";
import { loadPublicKey, peekPayload, signToken, verifyToken } from "./crypto.ts";

export interface ClientKey {
  kid?: string;
  publicKey: KeyObject;
  status?: "active" | "retiring" | "revoked";
  notAfter?: number;
}
export interface ClientEntry {
  publicKey: KeyObject;
  keys?: ClientKey[];
  scopes: string[];
  revoked?: boolean;
}
export type ToolFunc = (args: Record<string, unknown>) => unknown | Promise<unknown>;
export type ValidatorHook = (
  args: Record<string, unknown>,
  schema: Record<string, unknown>,
) => string | null | Promise<string | null>;
interface Tool {
  desc: string;
  actions: string[];
  func: ToolFunc;
  schema: Record<string, unknown>;
  tags: string[];
}

export const ALLOWED_SCOPES = new Set(["mcp:tools:invoke", "mcp:tools:list"]);
export const RESERVED_SCOPES = new Set([
  "mcp:resources:list", "mcp:resources:read", "mcp:prompts:list", "mcp:prompts:get",
]);
export const SERVER_FEATURES = [
  "auth_result", "correlation_id", "srv_nonce", "caps_filter", "custom_scopes", "kid_rotation",
];
const SCOPE_RE = /^(?:mcp|tool):[a-z0-9][a-z0-9._-]*:[a-z0-9][a-z0-9._-]*$/;

export function isValidScope(scope: unknown): boolean {
  return typeof scope === "string" && !scope.includes("*") && SCOPE_RE.test(scope);
}
export function schemaDigest(schema: Record<string, unknown>): string {
  return createHash("sha256").update(canonicalJson(schema)).digest("hex").slice(0, 12);
}
function visibilityActions(tool: Tool): string[] {
  return tool.actions.filter((a) => a !== "mcp:tools:list" && a !== "mcp:tools:invoke");
}

type RawClient = {
  public_key?: string;
  kid?: string;
  scopes?: string[];
  revoked?: boolean;
  keys?: Array<{ kid?: string; public_key: string; status?: ClientKey["status"]; not_after?: number }>;
};

export function loadClients(raw: { clients: Record<string, RawClient> }): Record<string, ClientEntry> {
  const out: Record<string, ClientEntry> = {};
  for (const [cid, cfg] of Object.entries(raw.clients ?? {})) {
    let keys: ClientKey[] = [];
    if (cfg.keys?.length) {
      keys = cfg.keys.map((k) => {
        const status = k.status ?? "active";
        if (!["active", "retiring", "revoked"].includes(status)) {
          throw new Error(`client ${cid} key has bad status ${status}`);
        }
        return { kid: k.kid, publicKey: loadPublicKey(k.public_key), status, notAfter: k.not_after };
      });
    } else if (cfg.public_key) {
      keys = [{
        kid: cfg.kid,
        publicKey: loadPublicKey(cfg.public_key),
        status: cfg.revoked ? "revoked" : "active",
      }];
    } else {
      throw new Error(`client ${cid} has no public_key or keys`);
    }
    const usable = keys.find((k) => k.status !== "revoked") ?? keys[0];
    out[cid] = { publicKey: usable.publicKey, keys, scopes: [...(cfg.scopes ?? [])], revoked: !!cfg.revoked };
  }
  return out;
}

// Strict documented JSON-Schema subset (SPEC.md section 10): type,
// properties, required, additionalProperties, enum, const, minimum,
// maximum, exclusiveMinimum/Maximum, minLength, maxLength, pattern,
// items, minItems, maxItems. Annotation keywords are ignored. Any other
// validation keyword fails closed unless a validator hook is supplied;
// the hook then owns full validation (for example Ajv) and runs after
// the subset checks. Zero runtime dependencies either way.
const SUPPORTED = new Set([
  "type", "properties", "required", "additionalProperties", "enum", "const",
  "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum",
  "minLength", "maxLength", "pattern", "items", "minItems", "maxItems",
]);
const ANNOTATIONS = new Set([
  "title", "description", "default", "examples", "deprecated", "readOnly",
  "writeOnly", "$schema", "$id", "$comment",
]);

function typeOk(v: unknown, t: string): boolean {
  switch (t) {
    case "string": return typeof v === "string";
    case "number": return typeof v === "number" && Number.isFinite(v);
    case "integer": return Number.isInteger(v);
    case "boolean": return typeof v === "boolean";
    case "array": return Array.isArray(v);
    case "object": return typeof v === "object" && v !== null && !Array.isArray(v);
    case "null": return v === null;
    default: return false;
  }
}

export function validateArgs(
  args: unknown,
  schema: Record<string, unknown>,
  path = "args",
  hasHook = false,
): string | null {
  for (const key of Object.keys(schema)) {
    if (!SUPPORTED.has(key) && !ANNOTATIONS.has(key) && !hasHook) {
      return `unsupported schema keyword '${key}' at ${path}; supply a validator hook for full JSON Schema`;
    }
  }
  if (schema.const !== undefined && JSON.stringify(args) !== JSON.stringify(schema.const)) {
    return `'${path}' must equal ${JSON.stringify(schema.const)}`;
  }
  if (Array.isArray(schema.enum) &&
      !schema.enum.some((e) => JSON.stringify(e) === JSON.stringify(args))) {
    return `'${path}' must be one of ${JSON.stringify(schema.enum)}`;
  }
  const types = schema.type === undefined ? [] :
    Array.isArray(schema.type) ? schema.type as string[] : [schema.type as string];
  if (types.length && !types.some((t) => typeOk(args, t))) {
    return `'${path}' must be ${types.join(" or ")}`;
  }
  if (typeof args === "number") {
    if (typeof schema.minimum === "number" && args < schema.minimum) return `'${path}' must be >= ${schema.minimum}`;
    if (typeof schema.maximum === "number" && args > schema.maximum) return `'${path}' must be <= ${schema.maximum}`;
    if (typeof schema.exclusiveMinimum === "number" && args <= schema.exclusiveMinimum) return `'${path}' must be > ${schema.exclusiveMinimum}`;
    if (typeof schema.exclusiveMaximum === "number" && args >= schema.exclusiveMaximum) return `'${path}' must be < ${schema.exclusiveMaximum}`;
  }
  if (typeof args === "string") {
    if (typeof schema.minLength === "number" && args.length < schema.minLength) return `'${path}' is too short`;
    if (typeof schema.maxLength === "number" && args.length > schema.maxLength) return `'${path}' is too long`;
    if (typeof schema.pattern === "string") {
      let re: RegExp;
      try { re = new RegExp(schema.pattern); } catch { return `bad pattern at ${path}`; }
      if (!re.test(args)) return `'${path}' does not match pattern`;
    }
  }
  if (Array.isArray(args)) {
    if (typeof schema.minItems === "number" && args.length < schema.minItems) return `'${path}' has too few items`;
    if (typeof schema.maxItems === "number" && args.length > schema.maxItems) return `'${path}' has too many items`;
    if (schema.items && typeof schema.items === "object") {
      for (let i = 0; i < args.length; i++) {
        const bad = validateArgs(args[i], schema.items as Record<string, unknown>, `${path}[${i}]`, hasHook);
        if (bad) return bad;
      }
    }
  }
  if (typeof args === "object" && args !== null && !Array.isArray(args)) {
    const obj = args as Record<string, unknown>;
    const required = (schema.required as string[]) ?? [];
    for (const name of required) {
      if (!(name in obj)) return `'${name}' is a required property`;
    }
    const props = (schema.properties as Record<string, Record<string, unknown>>) ?? {};
    for (const [name, sub] of Object.entries(props)) {
      if (!(name in obj)) continue;
      const bad = validateArgs(obj[name], sub, name, hasHook);
      if (bad) return bad;
    }
    const extra = Object.keys(obj).filter((k) => !(k in props));
    if (schema.additionalProperties === false && extra.length) {
      return `additional property '${extra[0]}' is not allowed`;
    }
    if (schema.additionalProperties && typeof schema.additionalProperties === "object") {
      for (const name of extra) {
        const bad = validateArgs(obj[name],
          schema.additionalProperties as Record<string, unknown>, name, hasHook);
        if (bad) return bad;
      }
    }
  }
  return null;
}

class TokenBucket {
  private tokens: number;
  private updated = Date.now();
  private capacity: number;
  private refillPerSecond: number;
  constructor(capacity: number, refillPerSecond: number) {
    this.capacity = capacity;
    this.refillPerSecond = refillPerSecond;
    this.tokens = capacity;
  }
  allow(): boolean {
    const now = Date.now();
    this.tokens = Math.min(this.capacity,
      this.tokens + ((now - this.updated) / 1000) * this.refillPerSecond);
    this.updated = now;
    if (this.tokens < 1) return false;
    this.tokens -= 1;
    return true;
  }
}

export interface ServerOptions {
  clients: Record<string, ClientEntry>;
  signingKey: KeyObject;
  tokenTtl?: number;
  allowedScopes?: string[] | null;
  signingKid?: string;
  previousSigningKeys?: Record<string, KeyObject>;
  revokedJtis?: string[];
  revokedCids?: string[];
  maxConnections?: number;
  handshakeTimeoutMs?: number;
  idleTimeoutMs?: number;
  nonceCacheMax?: number;
  authRateCapacity?: number;
  authRateRefill?: number;
  rateCapacity?: number;
  rateRefill?: number;
  maxCredentialTtl?: number;
  validator?: ValidatorHook;
}

export class MCPNServer {
  private tools = new Map<string, Tool>();
  private nonces = new Map<string, number>();
  private buckets = new Map<string, TokenBucket>();
  private server: Server | null = null;
  private activeConnections = 0;
  readonly publicKey: KeyObject;
  private opts: ServerOptions;
  constructor(opts: ServerOptions) {
    this.opts = opts;
    this.publicKey = createPublicKey(opts.signingKey);
  }
  registerTool(name: string, func: ToolFunc, desc: string,
               schema: Record<string, unknown> = { type: "object", properties: {} },
               actions: string[] = ["mcp:tools:invoke"],
               tags: string[] = []): void {
    this.tools.set(name, { desc, actions, func, schema, tags });
  }
  capabilityIndex(scopes?: string[], query?: string, tags?: string[],
                  limit?: number, cursor?: string):
      { tools: Record<string, unknown>; next_cursor: string | null; total: number } {
    const scopeSet = new Set(scopes ?? []);
    const wantedTags = (tags ?? []).map((t) => t.toLowerCase());
    const q = query?.toLowerCase();
    let after: string | null = null;
    if (cursor) {
      try { after = Buffer.from(cursor, "base64url").toString("utf8"); }
      catch { throw new Error("bad cursor"); }
      if (!after) throw new Error("bad cursor");
    }
    const matched: string[] = [];
    for (const name of [...this.tools.keys()].sort()) {
      const tool = this.tools.get(name)!;
      if (scopes !== undefined && !visibilityActions(tool).every((a) => scopeSet.has(a))) continue;
      const toolTags = tool.tags.map((t) => t.toLowerCase());
      if (wantedTags.length && !wantedTags.every((t) => toolTags.includes(t))) continue;
      if (q && !name.toLowerCase().includes(q) && !tool.desc.toLowerCase().includes(q) &&
          !toolTags.some((t) => t.includes(q))) continue;
      matched.push(name);
    }
    const total = matched.length;
    const rest = after ? matched.filter((n) => n > after!) : matched;
    const page = limit ? rest.slice(0, limit) : rest;
    const next_cursor = limit && rest.length > limit && page.length
      ? Buffer.from(page[page.length - 1], "utf8").toString("base64url") : null;
    const tools: Record<string, unknown> = {};
    for (const name of page) {
      const tool = this.tools.get(name)!;
      const entry: Record<string, unknown> = {
        desc: tool.desc, actions: tool.actions, schema_digest: schemaDigest(tool.schema),
      };
      if (tool.tags.length) entry.tags = tool.tags;
      tools[name] = entry;
    }
    return { tools, next_cursor, total };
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
  private rateAllow(key: string, capacity: number, refill: number): boolean {
    if (!capacity || capacity <= 0) return true;
    let bucket = this.buckets.get(key);
    if (!bucket) {
      if (this.buckets.size > 10000) this.buckets.clear();
      bucket = new TokenBucket(capacity, refill);
      this.buckets.set(key, bucket);
    }
    return bucket.allow();
  }
  private usableKeys(entry: ClientEntry, kid?: unknown): ClientKey[] {
    if (entry.revoked) return [];
    const now = Date.now() / 1000;
    const keys = entry.keys?.length ? entry.keys
      : [{ publicKey: entry.publicKey, status: "active" as const }];
    return keys.filter((k) =>
      k.status !== "revoked" &&
      (k.notAfter === undefined || k.notAfter >= now) &&
      (kid === undefined || kid === null || k.kid === kid));
  }
  private authenticate(credential: string, srvNonce: string | null):
      Record<string, unknown> | null {
    const peek = peekPayload(credential);
    if (!peek) return null;
    const cid = peek.cid as string;
    const entry = this.opts.clients[cid];
    if (!entry || (this.opts.revokedCids ?? []).includes(cid)) return null;
    let payload: Record<string, unknown> | null = null;
    for (const item of this.usableKeys(entry, peek.kid)) {
      payload = verifyToken(credential, item.publicKey);
      if (payload) break;
    }
    if (!payload || payload.cid !== cid) return null;
    if (peek.kid !== undefined && payload.kid !== peek.kid) return null;
    const nbf = payload.nbf, exp = payload.exp;
    if (typeof nbf !== "number" || typeof exp !== "number") return null;
    const maxTtl = this.opts.maxCredentialTtl ?? 60;
    if (exp - nbf <= 0 || exp - nbf > maxTtl) return null;
    if (srvNonce !== null && payload.srv_nonce !== srvNonce) return null;
    const nonce = payload.nonce;
    if (typeof nonce !== "string" || !nonce) return null;
    const cacheKey = `${cid}\0${nonce}`;
    const now = Date.now() / 1000;
    for (const [n, e] of this.nonces) if (e < now) this.nonces.delete(n);
    if (this.nonces.has(cacheKey)) return null;
    // Insert only after every check above passed; bounded LRU.
    this.nonces.set(cacheKey, Math.min(exp, now + 300));
    const max = Math.max(1, this.opts.nonceCacheMax ?? 10000);
    while (this.nonces.size > max) {
      const oldest = this.nonces.keys().next().value as string;
      this.nonces.delete(oldest);
    }
    return payload;
  }
  private verifyCapability(p: Record<string, unknown>): Record<string, unknown> | null {
    if (typeof p.token !== "string") return null;
    const peek = peekPayload(p.token) ?? {};
    const kid = peek.kid as string | undefined;
    let candidates: KeyObject[] = [];
    if (kid === undefined || kid === this.opts.signingKid) candidates = [this.publicKey];
    else if (this.opts.previousSigningKeys?.[kid]) candidates = [this.opts.previousSigningKeys[kid]];
    else return null;
    let creds: Record<string, unknown> | null = null;
    for (const key of candidates) {
      creds = verifyToken(p.token, key);
      if (creds) break;
    }
    if (!creds) return null;
    if ((this.opts.revokedJtis ?? []).includes(creds.jti as string)) return null;
    if ((this.opts.revokedCids ?? []).includes(creds.cid as string)) return null;
    if (!Array.isArray(creds.scopes ?? [])) return null;
    return creds;
  }
  private async handle(sock: Socket): Promise<void> {
    const maxConnections = this.opts.maxConnections ?? 100;
    if (this.activeConnections >= maxConnections) { sock.destroy(); return; }
    this.activeConnections++;
    const peer = sock.remoteAddress ?? "unknown";
    const decoder = new Decoder();
    const queue: Message[] = [];
    let notify: (() => void) | null = null;
    let closed = false;
    sock.on("data", (chunk: Buffer) => {
      try { queue.push(...decoder.push(chunk)); } catch { sock.destroy(); return; }
      notify?.();
    });
    sock.on("close", () => { closed = true; notify?.(); });
    sock.on("error", () => { closed = true; notify?.(); });
    const next = async (timeoutMs: number): Promise<Message> => {
      const deadline = Date.now() + timeoutMs;
      while (queue.length === 0) {
        if (closed) throw new Error("connection closed");
        const remaining = deadline - Date.now();
        if (remaining <= 0) throw new Error("timeout");
        await new Promise<void>((r) => {
          const timer = setTimeout(r, remaining);
          notify = () => { clearTimeout(timer); r(); };
        });
      }
      return queue.shift()!;
    };
    const send = (type: number, payload: Record<string, unknown>, id?: unknown) => {
      sock.write(encodeMessage(type, id !== undefined ? { ...payload, id } : payload));
    };
    const handshakeMs = this.opts.handshakeTimeoutMs ?? 10000;
    const idleMs = this.opts.idleTimeoutMs ?? 300000;
    try {
      const hello = await next(handshakeMs);
      if (hello.type !== Msg.HELLO) throw new Error("expected HELLO");
      const features = Array.isArray(hello.payload.features)
        ? hello.payload.features as string[] : [];
      const authReply = features.includes("auth_result") ? Msg.AUTH_RESULT : Msg.AUTH;
      let srvNonce: string | null = null;
      if (features.includes("srv_nonce")) {
        srvNonce = randomBytes(24).toString("base64url");
        send(Msg.HELLO, {
          ok: true, srv_nonce: srvNonce, protocol: PROTOCOL_VERSION,
          version: VERSION, max_message_size: MAX_MESSAGE_SIZE, features: SERVER_FEATURES,
        });
      }
      const auth = await next(handshakeMs);
      if (auth.type !== Msg.AUTH) throw new Error("expected AUTH");
      const credential = auth.payload.credential as string;
      const peek = typeof credential === "string" ? peekPayload(credential) : null;
      const stamp = { protocol: PROTOCOL_VERSION, version: VERSION };
      if (!this.rateAllow(`auth:${peer}:${peek?.cid}`,
          this.opts.authRateCapacity ?? 10, this.opts.authRateRefill ?? 1)) {
        send(authReply, { ok: false, error: "rate_limited", code: 429, ...stamp });
        sock.end(); return;
      }
      const creds = typeof credential === "string"
        ? this.authenticate(credential, srvNonce) : null;
      if (!creds) {
        send(authReply, { ok: false, error: "bad_or_expired_credential", code: 401, ...stamp });
        sock.end(); return;
      }
      const entry = this.opts.clients[creds.cid as string];
      const granted: string[] = [];
      for (const scope of (creds.scopes as string[]) ?? []) {
        if (granted.includes(scope)) continue;
        if (!isValidScope(scope) || RESERVED_SCOPES.has(scope)) continue;
        if (!entry.scopes.includes(scope)) continue;
        if (this.opts.allowedScopes && !this.opts.allowedScopes.includes(scope)) continue;
        granted.push(scope);
      }
      if (granted.length === 0) {
        send(authReply, { ok: false, error: "no authorized scopes", code: 403, ...stamp });
        sock.end(); return;
      }
      const now = Date.now() / 1000;
      const claims: Record<string, unknown> = {
        jti: randomUUID(), cid: creds.cid, client: creds.client, scopes: granted,
        nbf: now, exp: now + (this.opts.tokenTtl ?? 900),
      };
      if (this.opts.signingKid) claims.kid = this.opts.signingKid;
      const token = signToken(claims, this.opts.signingKey);
      send(authReply, {
        ok: true, token, scopes: granted, ...stamp,
        max_message_size: MAX_MESSAGE_SIZE, features: SERVER_FEATURES,
      });
      const resultTypes = new Map<number, number>([
        [Msg.CAPS, Msg.CAPS_RESULT], [Msg.TOOL_DEF, Msg.TOOL_DEF_RESULT],
        [Msg.TOOL_CALL, Msg.TOOL_RESULT], [Msg.PING, Msg.PONG],
      ]);
      for (;;) {
        const msg = await next(idleMs);
        const p = msg.payload;
        const id = p.id;
        const bucketCid = typeof p.token === "string"
          ? (peekPayload(p.token)?.cid ?? creds.cid) : creds.cid;
        if (resultTypes.has(msg.type) && !this.rateAllow(
            `req:${peer}:${bucketCid}`,
            this.opts.rateCapacity ?? 120, this.opts.rateRefill ?? 60)) {
          send(resultTypes.get(msg.type)!,
            { ok: false, error: "rate_limited", code: 429 }, id);
          continue;
        }
        if (msg.type === Msg.PING) { send(Msg.PONG, {}, id); continue; }
        if (msg.type === Msg.CAPS) {
          const c = this.verifyCapability(p);
          if (!c) { send(Msg.CAPS_RESULT, { ok: false, error: "unauthorized", code: 401 }, id); continue; }
          const scopes = (c.scopes as string[]) ?? [];
          if (!scopes.includes("mcp:tools:list")) {
            send(Msg.CAPS_RESULT, { ok: false, error: "missing_list_scope", code: 403 }, id); continue;
          }
          const { query, tags, limit, cursor } = p as Record<string, unknown>;
          if ((query !== undefined && typeof query !== "string") ||
              (tags !== undefined && (!Array.isArray(tags) || tags.some((t) => typeof t !== "string"))) ||
              (limit !== undefined && (!Number.isInteger(limit) || (limit as number) < 1 || (limit as number) > 1000)) ||
              (cursor !== undefined && typeof cursor !== "string")) {
            send(Msg.CAPS_RESULT, { ok: false, error: "bad caps filter", code: 400 }, id); continue;
          }
          try {
            const page = this.capabilityIndex(scopes, query as string, tags as string[],
              limit as number, cursor as string);
            send(Msg.CAPS_RESULT, { ok: true, ...page }, id);
          } catch {
            send(Msg.CAPS_RESULT, { ok: false, error: "bad cursor", code: 400 }, id);
          }
          continue;
        }
        if (msg.type === Msg.TOOL_DEF) {
          const c = this.verifyCapability(p);
          if (!c) { send(Msg.TOOL_DEF_RESULT, { ok: false, error: "unauthorized", code: 401 }, id); continue; }
          const scopes = (c.scopes as string[]) ?? [];
          if (!scopes.includes("mcp:tools:list")) {
            send(Msg.TOOL_DEF_RESULT, { ok: false, error: "missing_list_scope", code: 403 }, id); continue;
          }
          const tool = this.tools.get(p.tool_id as string);
          if (!tool || !visibilityActions(tool).every((a) => scopes.includes(a))) {
            send(Msg.TOOL_DEF_RESULT, { ok: false, error: "schema_not_found", code: 404 }, id); continue;
          }
          send(Msg.TOOL_DEF_RESULT, {
            ok: true, tool_id: p.tool_id, schema: tool.schema, actions: tool.actions,
            schema_digest: schemaDigest(tool.schema), tags: tool.tags,
          }, id);
          continue;
        }
        if (msg.type === Msg.TOOL_CALL) {
          const c = this.verifyCapability(p);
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
          let invalid = validateArgs(args, tool.schema, "args", !!this.opts.validator);
          if (!invalid && this.opts.validator) {
            invalid = await this.opts.validator(args, tool.schema);
          }
          if (invalid) {
            send(Msg.TOOL_RESULT, { ok: false, error: `invalid arguments: ${invalid}`, code: 400 }, id);
            continue;
          }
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
    } finally {
      this.activeConnections--;
    }
  }
}

export function buildEchoServer(clients: Record<string, ClientEntry>, signingKey: KeyObject): MCPNServer {
  const srv = new MCPNServer({ clients, signingKey });
  srv.registerTool("echo", (a) => ({ echo: a.msg }), "Echo back the input message",
    { type: "object", properties: { msg: { type: "string" } }, required: ["msg"] },
    ["mcp:tools:invoke"], ["demo", "text"]);
  srv.registerTool("add", (a) => ({ sum: (a.a as number) + (a.b as number) }), "Add two numbers a and b",
    { type: "object", properties: { a: { type: "number" }, b: { type: "number" } }, required: ["a", "b"] },
    ["mcp:tools:invoke"], ["demo", "math"]);
  return srv;
}
