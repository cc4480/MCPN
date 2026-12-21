// Ed25519 token helpers. Token: base64url(payload) "." base64url(signature),
// signature over the payload segment bytes. Same format as the Python SDK.
import { createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { readFileSync, existsSync } from "node:fs";
import { canonicalJson } from "./protocol.ts";

export function b64url(data: Buffer): string {
  return data.toString("base64url");
}
export function b64urlDecode(s: string): Buffer {
  return Buffer.from(s, "base64url");
}
function loadPem(valueOrPath: string): string {
  if (!valueOrPath) throw new Error("no key provided");
  if (!valueOrPath.includes("-----BEGIN") && existsSync(valueOrPath)) {
    return readFileSync(valueOrPath, "utf8");
  }
  return valueOrPath;
}
export function loadPrivateKey(valueOrPath: string): KeyObject {
  return createPrivateKey(loadPem(valueOrPath));
}
export function loadPublicKey(valueOrPath: string): KeyObject {
  return createPublicKey(loadPem(valueOrPath));
}
export function signToken(payload: Record<string, unknown>, key: KeyObject): string {
  const clean: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(payload)) if (v !== null && v !== undefined) clean[k] = v;
  const seg = b64url(canonicalJson(clean));
  const sig = sign(null, Buffer.from(seg, "ascii"), key);
  return `${seg}.${b64url(sig)}`;
}
export function verifyToken(token: string, key: KeyObject): Record<string, unknown> | null {
  try {
    const [seg, sig] = token.split(".", 2);
    if (!seg || !sig) return null;
    if (!verify(null, Buffer.from(seg, "ascii"), key, b64urlDecode(sig))) return null;
    const payload = JSON.parse(b64urlDecode(seg).toString("utf8"));
    if (typeof payload !== "object" || payload === null || Array.isArray(payload)) return null;
    const now = Date.now() / 1000;
    if (typeof payload.exp !== "number" || payload.exp < now) return null;
    if (payload.nbf !== undefined &&
        (typeof payload.nbf !== "number" || payload.nbf > now + 60)) return null;
    return payload;
  } catch {
    return null;
  }
}
export function peekPayload(token: string): Record<string, unknown> | null {
  try {
    return JSON.parse(b64urlDecode(token.split(".", 1)[0]).toString("utf8"));
  } catch {
    return null;
  }
}
