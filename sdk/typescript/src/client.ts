// Native MCPN client. No adapter needed.
import { connect, Socket } from "node:net";
import { randomUUID } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { Decoder, encodeMessage, Msg, PROTOCOL_VERSION } from "./protocol.ts";
import type { Message } from "./protocol.ts";
import { loadPrivateKey, loadPublicKey, signToken, verifyToken } from "./crypto.ts";

export interface ClientOptions {
  host?: string; port?: number; cid?: string; client?: string;
  clientKey: string; serverPubkey: string; scopes?: string[];
}

export class MCPNClient {
  private sock: Socket | null = null;
  private decoder = new Decoder();
  private queue: Message[] = [];
  private notify: (() => void) | null = null;
  private seq = 0;
  token = "";
  grantedScopes: string[] = [];
  serverInfo: Record<string, unknown> = {};
  private clientKey: KeyObject;
  private serverPub: KeyObject;
  private opts: ClientOptions;
  constructor(opts: ClientOptions) {
    this.opts = opts;
    this.clientKey = loadPrivateKey(opts.clientKey);
    this.serverPub = loadPublicKey(opts.serverPubkey);
  }
  private send(type: number, payload: Record<string, unknown>): void {
    this.sock!.write(encodeMessage(type, payload));
  }
  private async next(): Promise<Message> {
    while (this.queue.length === 0) await new Promise<void>((r) => { this.notify = r; });
    return this.queue.shift()!;
  }
  private async request(type: number, payload: Record<string, unknown>, expect: number): Promise<Record<string, unknown>> {
    const id = `req-${++this.seq}`;
    this.send(type, { ...payload, id });
    const resp = await this.next();
    if (resp.type !== expect) throw new Error(`expected type ${expect}, got ${resp.type}`);
    if (resp.payload.id !== undefined && resp.payload.id !== id) throw new Error("correlation id mismatch");
    if (resp.payload.ok === false) throw new Error(String(resp.payload.error));
    return resp.payload;
  }
  async connect(): Promise<this> {
    const host = this.opts.host ?? "127.0.0.1";
    const port = this.opts.port ?? 8080;
    this.sock = connect(port, host);
    this.sock.on("data", (chunk: Buffer) => {
      this.queue.push(...this.decoder.push(chunk));
      this.notify?.();
    });
    await new Promise<void>((resolve, reject) => {
      this.sock!.once("connect", resolve);
      this.sock!.once("error", reject);
    });
    const cid = this.opts.cid ?? "cli-demo";
    const client = this.opts.client ?? "mcpn-typescript-client";
    this.send(Msg.HELLO, { protocol: PROTOCOL_VERSION,
                           features: ["auth_result", "correlation_id"],
                           identity: { cid, client } });
    const now = Date.now() / 1000;
    const credential = signToken({
      cid, client, scopes: this.opts.scopes ?? ["mcp:tools:list", "mcp:tools:invoke"],
      nonce: randomUUID(), nbf: now, exp: now + 60,
    }, this.clientKey);
    this.send(Msg.AUTH, { credential });
    const resp = await this.next();
    if (![Msg.AUTH, Msg.AUTH_RESULT].includes(resp.type as 2 | 11) || resp.payload.ok !== true) {
      throw new Error(`auth failed: ${String(resp.payload.error)}`);
    }
    this.token = resp.payload.token as string;
    this.grantedScopes = (resp.payload.scopes as string[]) ?? [];
    this.serverInfo = { protocol: resp.payload.protocol, version: resp.payload.version,
                        max_message_size: resp.payload.max_message_size,
                        features: resp.payload.features };
    if (!verifyToken(this.token, this.serverPub)) throw new Error("capability token failed verification");
    return this;
  }
  async caps(): Promise<Record<string, unknown>> {
    return (await this.request(Msg.CAPS, { token: this.token }, Msg.CAPS_RESULT)).tools as Record<string, unknown>;
  }
  async toolDef(toolId: string): Promise<Record<string, unknown>> {
    return this.request(Msg.TOOL_DEF, { token: this.token, tool_id: toolId }, Msg.TOOL_DEF_RESULT);
  }
  async call(toolId: string, args: Record<string, unknown> = {}): Promise<unknown> {
    return (await this.request(Msg.TOOL_CALL, { token: this.token, tool_id: toolId, args }, Msg.TOOL_RESULT)).result;
  }
  async ping(): Promise<boolean> {
    const id = `req-${++this.seq}`;
    this.send(Msg.PING, { id });
    return (await this.next()).type === Msg.PONG;
  }
  close(): void { this.sock?.destroy(); this.sock = null; }
}
