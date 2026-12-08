// Canonical JSON: the one byte encoding every hash and signature in the world
// is taken over. Spec: spec/PROTOCOL.md section 1. Any language must be able to
// reproduce these bytes exactly, which is why the accepted value space is
// deliberately small: no floats, no -0, no undefined, no non-plain objects.

import { createHash } from "node:crypto";

export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

export class CanonicalError extends Error {
  readonly path: string;
  constructor(path: string, message: string) {
    super(`canonical JSON at ${path || "$"}: ${message}`);
    this.name = "CanonicalError";
    this.path = path;
  }
}

/** Containers nested deeper than this are refused: the recursive encoder below must never meet a stack overflow. Spec section 1. */
export const MAX_JSON_DEPTH = 64;

/**
 * Throws CanonicalError when `value` holds arrays or objects nested more than MAX_JSON_DEPTH deep. Iterative, so it is safe
 * on any depth (and on a cycle, which just keeps growing until it hits the limit). The HTTP layer runs it before canonicalize.
 */
export function assertJsonDepth(value: unknown): void {
  const stack: Array<[unknown, number]> = [[value, 1]];
  for (let top = stack.pop(); top !== undefined; top = stack.pop()) {
    const [v, depth] = top;
    if (typeof v !== "object" || v === null) continue;
    if (depth > MAX_JSON_DEPTH) throw new CanonicalError("", `nesting is deeper than ${MAX_JSON_DEPTH} levels`);
    for (const child of Array.isArray(v) ? v : Object.values(v)) stack.push([child, depth + 1]);
  }
}

function encode(value: unknown, path: string, depth: number): string {
  if (value === null) return "null";
  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false";
    case "number":
      if (!Number.isSafeInteger(value)) throw new CanonicalError(path, `number ${value} is not a safe integer`);
      if (Object.is(value, -0)) throw new CanonicalError(path, "negative zero is not allowed");
      return String(value);
    case "string":
      if (!value.isWellFormed()) throw new CanonicalError(path, "string contains a lone surrogate");
      return JSON.stringify(value);
    case "object": {
      // Depth checked as it recurses, so the stack stays bounded at MAX_JSON_DEPTH frames of encode.
      if (depth >= MAX_JSON_DEPTH) throw new CanonicalError("", `nesting is deeper than ${MAX_JSON_DEPTH} levels`);
      if (Array.isArray(value)) {
        return "[" + value.map((v, i) => encode(v, `${path}[${i}]`, depth + 1)).join(",") + "]";
      }
      const proto = Object.getPrototypeOf(value);
      if (proto !== Object.prototype && proto !== null) {
        throw new CanonicalError(path, "only plain objects are allowed");
      }
      const obj = value as Record<string, unknown>;
      const keys = Object.keys(obj).sort();
      const parts: string[] = [];
      for (const k of keys) {
        if (!k.isWellFormed()) throw new CanonicalError(path, "key contains a lone surrogate");
        parts.push(JSON.stringify(k) + ":" + encode(obj[k], `${path}.${k}`, depth + 1));
      }
      return "{" + parts.join(",") + "}";
    }
    default:
      throw new CanonicalError(path, `type ${typeof value} is not allowed`);
  }
}

/** Canonical JSON text. Throws CanonicalError on any value outside the spec. */
export function canonicalize(value: unknown): string {
  return encode(value, "", 0);
}

/** Canonical JSON as UTF-8 bytes. */
export function canonicalBytes(value: unknown): Buffer {
  return Buffer.from(canonicalize(value), "utf8");
}

export function sha256(data: string | Uint8Array): Buffer {
  return createHash("sha256").update(data).digest();
}

export function sha256Hex(data: string | Uint8Array): string {
  return sha256(data).toString("hex");
}

export function toBase64url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url");
}

/** Strict base64url decode: rejects padding, other alphabets and non-canonical encodings. */
export function fromBase64url(text: string): Buffer {
  if (!/^[A-Za-z0-9_-]*$/.test(text)) throw new Error("not base64url");
  const bytes = Buffer.from(text, "base64url");
  if (bytes.toString("base64url") !== text) throw new Error("non-canonical base64url");
  return bytes;
}
