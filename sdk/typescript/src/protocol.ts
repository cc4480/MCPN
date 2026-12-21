// MCPN wire framing. 5-byte header: uint32 LE payload length + 1-byte type,
// then UTF-8 JSON. Normative cap 1 MiB (SPEC.md section 3).
export const VERSION = "0.1.0";
export const PROTOCOL_VERSION = "mcpn/0.1";
export const MAX_MESSAGE_SIZE = 1024 * 1024;

export const Msg = {
  HELLO: 0x01, AUTH: 0x02, CAPS: 0x03, CAPS_RESULT: 0x04, TOOL_CALL: 0x05,
  TOOL_RESULT: 0x06, PING: 0x07, PONG: 0x08, TOOL_DEF: 0x09,
  TOOL_DEF_RESULT: 0x0a, AUTH_RESULT: 0x0b,
} as const;

export interface Message { type: number; payload: Record<string, unknown>; }

export function encodeMessage(type: number, payload: Record<string, unknown>): Buffer {
  const body = canonicalJson(payload);
  if (body.length > MAX_MESSAGE_SIZE) throw new Error(`payload too large: ${body.length}`);
  const header = Buffer.alloc(5);
  header.writeUInt32LE(body.length, 0);
  header[4] = type;
  return Buffer.concat([header, body]);
}

/** Incremental decoder: feed chunks, get complete messages. Handles fragmentation. */
export class Decoder {
  private buf: Buffer = Buffer.alloc(0);
  push(chunk: Buffer): Message[] {
    this.buf = Buffer.concat([this.buf, chunk]);
    const out: Message[] = [];
    for (;;) {
      if (this.buf.length < 5) break;
      const length = this.buf.readUInt32LE(0);
      if (length > MAX_MESSAGE_SIZE) throw new Error(`message too large: ${length}`);
      if (this.buf.length < 5 + length) break;
      const type = this.buf[4];
      const payload = JSON.parse(this.buf.subarray(5, 5 + length).toString("utf8"));
      out.push({ type, payload });
      this.buf = this.buf.subarray(5 + length);
    }
    return out;
  }
}

/** MCPN canonical JSON (SPEC.md section 2.1): sorted keys, no whitespace,
 * minimal escapes, ECMAScript number spelling (JSON.stringify for
 * primitives), UTF-8. Lone surrogates and non-finite numbers rejected. */
export function canonicalJson(value: unknown): Buffer {
  return Buffer.from(canonicalString(value), "utf8");
}
export function canonicalString(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("non-finite numbers are not valid MCPN JSON");
    return JSON.stringify(value);
  }
  if (typeof value === "string") {
    for (let i = 0; i < value.length; i++) {
      const c = value.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff) {
        const next = value.charCodeAt(i + 1);
        if (!(next >= 0xdc00 && next <= 0xdfff)) throw new Error("lone surrogate is not valid MCPN JSON");
        i++;
      } else if (c >= 0xdc00 && c <= 0xdfff) {
        throw new Error("lone surrogate is not valid MCPN JSON");
      }
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return "[" + value.map(canonicalString).join(",") + "]";
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
    return "{" + keys.map((k) => canonicalString(k) + ":" + canonicalString(obj[k])).join(",") + "}";
  }
  throw new Error(`unsupported JSON value: ${typeof value}`);
}
