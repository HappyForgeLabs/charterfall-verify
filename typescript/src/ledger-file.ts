// Reads a ledger file (or any JSON file the verifier takes) without ever holding it as one string (security review 2026-12, H12).
// V8 cannot make a string longer than 0x1fffffe8 characters (about 512 MiB), and a season's ledger passes that near 1.1 million
// entries. The file is read in pieces and cut into values at the top level, and one level down: the elements of a top-level array,
// and the members of a top-level object (and the elements of any array that is such a member, which is where `entries` lives).
// Each cut value is decoded (strict UTF-8, BOM kept) and given to JSON.parse alone, so what is accepted is what JSON.parse of the
// whole file would accept, and a malformed file is refused the same way (with a different message).

import { closeSync, openSync, readSync } from "node:fs";

/** Where the bytes come from: fill `buf` from `position`, return how many were read (0 at the end). A test passes a synthetic one. */
export interface ByteSource {
  read(buf: Uint8Array, position: number): number;
}

export const READ_CHUNK_BYTES = 1 << 20;

const WS = new Uint8Array(256);
for (const c of [0x20, 0x09, 0x0a, 0x0d]) WS[c] = 1;
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

class Reader {
  readonly #src: ByteSource;
  readonly #buf: Uint8Array;
  #len = 0;
  #at = 0;
  #pos = 0;
  constructor(src: ByteSource, chunk: number) {
    this.#src = src;
    this.#buf = new Uint8Array(chunk);
  }
  /** the next byte without consuming it, or -1 at the end */
  peek(): number {
    if (this.#at >= this.#len && !this.#fill()) return -1;
    return this.#buf[this.#at]!;
  }
  next(): number {
    const b = this.peek();
    if (b !== -1) this.#at++;
    return b;
  }
  #fill(): boolean {
    const n = this.#src.read(this.#buf, this.#pos);
    this.#pos += n;
    this.#len = n;
    this.#at = 0;
    return n > 0;
  }
  skipWs(): void {
    for (;;) {
      if (this.#at >= this.#len && !this.#fill()) return;
      const buf = this.#buf;
      let i = this.#at;
      const end = this.#len;
      while (i < end && WS[buf[i]!] === 1) i++;
      this.#at = i;
      if (i < end) return;
    }
  }
  /** The bytes of one JSON value, cut by brackets and strings alone: JSON.parse of them does the real checking. */
  capture(): Uint8Array {
    const parts: Uint8Array[] = [];
    let depth = 0;
    let inStr = false;
    let esc = false;
    let first = true;
    let scalar = false;
    for (;;) {
      if (this.#at >= this.#len && !this.#fill()) break;
      const buf = this.#buf;
      const start = this.#at;
      let i = start;
      const end = this.#len;
      let done = false;
      for (; i < end; i++) {
        const c = buf[i]!;
        if (first) {
          first = false;
          if (c === 0x22) inStr = true;
          else if (c === 0x7b || c === 0x5b) depth = 1;
          else scalar = true;
          continue;
        }
        if (scalar) {
          if (WS[c] === 1 || c === 0x2c || c === 0x5d || c === 0x7d || c === 0x3a) {
            done = true;
            break;
          }
          continue;
        }
        if (inStr) {
          if (esc) esc = false;
          else if (c === 0x5c) esc = true;
          else if (c === 0x22) {
            inStr = false;
            if (depth === 0) {
              i++;
              done = true;
              break;
            }
          }
          continue;
        }
        if (c === 0x22) inStr = true;
        else if (c === 0x7b || c === 0x5b) depth++;
        else if (c === 0x7d || c === 0x5d) {
          depth--;
          if (depth === 0) {
            i++;
            done = true;
            break;
          }
        }
      }
      parts.push(buf.slice(start, i));
      this.#at = i;
      if (done) break;
    }
    if (parts.length === 1) return parts[0]!;
    let total = 0;
    for (const p of parts) total += p.length;
    const out = new Uint8Array(total);
    let o = 0;
    for (const p of parts) (out.set(p, o), (o += p.length));
    return out;
  }
}

const parse = (bytes: Uint8Array): unknown => JSON.parse(decoder.decode(bytes));

function readArray(r: Reader): unknown[] {
  r.next(); // [
  const out: unknown[] = [];
  r.skipWs();
  if (r.peek() === 0x5d) return (r.next(), out);
  for (;;) {
    r.skipWs();
    out.push(parse(r.capture()));
    r.skipWs();
    const c = r.next();
    if (c === 0x5d) return out;
    if (c !== 0x2c) throw new SyntaxError(c === -1 ? "Unexpected end of JSON input" : `Unexpected token ${JSON.stringify(String.fromCharCode(c))} in the array`);
  }
}

function readObject(r: Reader): Record<string, unknown> {
  r.next(); // {
  const members = new Map<string, unknown>();
  r.skipWs();
  if (r.peek() === 0x7d) return (r.next(), {});
  for (;;) {
    r.skipWs();
    if (r.peek() !== 0x22) throw new SyntaxError(r.peek() === -1 ? "Unexpected end of JSON input" : "Expected a string key in the object");
    const key = parse(r.capture()) as string;
    r.skipWs();
    if (r.next() !== 0x3a) throw new SyntaxError("Expected ':' after an object key");
    r.skipWs();
    members.set(key, r.peek() === 0x5b ? readArray(r) : parse(r.capture()));
    r.skipWs();
    const c = r.next();
    if (c === 0x7d) break;
    if (c !== 0x2c) throw new SyntaxError(c === -1 ? "Unexpected end of JSON input" : `Unexpected token ${JSON.stringify(String.fromCharCode(c))} in the object`);
  }
  // CreateDataProperty, as JSON.parse does: a key named __proto__ is an own property, and a repeated key keeps its last value.
  return Object.fromEntries(members);
}

/** JSON.parse of everything `src` holds, read in pieces of `chunk` bytes. */
export function parseJsonStream(src: ByteSource, chunk: number = READ_CHUNK_BYTES): unknown {
  const r = new Reader(src, chunk);
  r.skipWs();
  const first = r.peek();
  if (first === -1) throw new SyntaxError("Unexpected end of JSON input");
  const value = first === 0x5b ? readArray(r) : first === 0x7b ? readObject(r) : parse(r.capture());
  r.skipWs();
  if (r.peek() !== -1) throw new SyntaxError("Unexpected data after the end of the JSON value");
  return value;
}

/** A file as a ByteSource. The descriptor is the caller's to close. */
export function fileSource(fd: number): ByteSource {
  return { read: (buf, position) => readSync(fd, buf, 0, buf.length, position) };
}

/** JSON.parse of a file of any size. Throws what JSON.parse or the file system throws. */
export function readJsonFile(path: string, chunk: number = READ_CHUNK_BYTES): unknown {
  const fd = openSync(path, "r");
  try {
    return parseJsonStream(fileSource(fd), chunk);
  } finally {
    closeSync(fd);
  }
}
