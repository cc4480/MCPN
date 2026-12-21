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
  const body = Buffer.from(JSON.stringify(payload), "utf8");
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
