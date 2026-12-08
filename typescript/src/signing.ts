// Signed requests. Spec: spec/PROTOCOL.md section 3.
// verifyRequest returns errors as values and never throws on bad input.

import type { KeyObject } from "node:crypto";
import { canonicalize, sha256, sha256Hex } from "./canonical.ts";
import { agentId as deriveAgentId, checkPublicKey, signBytes, verifyBytes } from "./identity.ts";
import type { NonceStore } from "./nonces.ts";

export const CLOCK_SKEW_MS = 5000;
export const SEQ_PATH = "/v1/seq";
export const REGISTER_PATH = "/v1/agents";

export interface SignableRequest {
  method: string;
  path: string;
  body: unknown;
  nonce: string;
  ts: number;
  seq: number;
}

export type AuthHeaders = {
  "X-AW-Agent": string;
  "X-AW-Nonce": string;
  "X-AW-Timestamp": string;
  "X-AW-Seq": string;
  "X-AW-Sig": string;
};

export type ErrorCode =
  | "BAD_AUTH_HEADERS"
  | "BAD_REQUEST"
  | "AGENT_ID_MISMATCH"
  | "WEAK_PUBLIC_KEY"
  | "UNKNOWN_AGENT"
  | "BAD_SIGNATURE"
  | "NONCE_UNKNOWN"
  | "NONCE_EXPIRED"
  | "NONCE_REUSED"
  | "CLOCK_SKEW"
  | "SEQ_NOT_INCREASING";

export interface AuthError {
  ok: false;
  error: ErrorCode;
  message: string;
  next: string;
}

function fail(error: ErrorCode, message: string, next: string): AuthError {
  return { ok: false, error, message, next };
}

const US = Buffer.from([0x1f]);

/** The query string is never signed: it is not part of the resource identity the spec binds. */
function stripQuery(path: string): string {
  const i = path.indexOf("?");
  return i === -1 ? path : path.slice(0, i);
}

/** The 32 byte digest that is actually signed. Throws on input that cannot be signed unambiguously. */
export function signingMaterial(req: SignableRequest): Buffer {
  for (const [name, v] of [["method", req.method], ["path", req.path], ["nonce", req.nonce]] as const) {
    if (typeof v !== "string") throw new TypeError(`${name} must be a string`);
    // 0x1f is the field separator; allowing it inside a field would let two different requests share material.
    if (v.includes("\x1f")) throw new TypeError(`${name} must not contain the 0x1f separator`);
  }
  for (const [name, v] of [["ts", req.ts], ["seq", req.seq]] as const) {
    if (!Number.isSafeInteger(v) || v < 0) throw new TypeError(`${name} must be a non-negative safe integer`);
  }
  const bodyHash = sha256Hex(canonicalize(req.body === undefined ? {} : req.body));
  const fields = [req.method.toUpperCase(), stripQuery(req.path), bodyHash, req.nonce, String(req.ts), String(req.seq)];
  const parts: Buffer[] = [];
  fields.forEach((f, i) => {
    if (i > 0) parts.push(US);
    parts.push(Buffer.from(f, "utf8"));
  });
  return sha256(Buffer.concat(parts));
}

export function signRequest(privateKey: KeyObject, agentId: string, req: SignableRequest): AuthHeaders {
  return {
    "X-AW-Agent": agentId,
    "X-AW-Nonce": req.nonce,
    "X-AW-Timestamp": String(req.ts),
    "X-AW-Seq": String(req.seq),
    "X-AW-Sig": signBytes(privateKey, signingMaterial(req)),
  };
}

export interface ParsedAuth {
  ok: true;
  agent: string;
  nonce: string;
  ts: number;
  seq: number;
  sig: string;
}

type HeaderBag = Record<string, string | string[] | undefined>;

function headerValue(headers: HeaderBag, name: string): string | undefined {
  for (const k of Object.keys(headers)) {
    if (k.toLowerCase() !== name) continue;
    const v = headers[k];
    if (typeof v === "string") return v;
    if (Array.isArray(v) && v.length === 1) return v[0];
    return undefined;
  }
  return undefined;
}

/** Decimal integer: no sign, spaces, exponent or leading zeros, and a safe integer. */
function strictInt(text: string): number | undefined {
  if (!/^(0|[1-9][0-9]*)$/.test(text)) return undefined;
  const n = Number(text);
  return Number.isSafeInteger(n) ? n : undefined;
}

export function parseAuthHeaders(headers: HeaderBag): ParsedAuth | AuthError {
  const bad = (what: string) =>
    fail("BAD_AUTH_HEADERS", what, "send X-AW-Agent, X-AW-Nonce, X-AW-Timestamp, X-AW-Seq and X-AW-Sig, each once; see spec/PROTOCOL.md section 3");
  const agent = headerValue(headers, "x-aw-agent");
  const nonce = headerValue(headers, "x-aw-nonce");
  const tsText = headerValue(headers, "x-aw-timestamp");
  const seqText = headerValue(headers, "x-aw-seq");
  const sig = headerValue(headers, "x-aw-sig");
  if (agent === undefined || agent === "") return bad("X-AW-Agent is missing or repeated");
  if (nonce === undefined || !/^[A-Za-z0-9_-]{1,64}$/.test(nonce)) return bad("X-AW-Nonce is missing or not base64url");
  if (tsText === undefined) return bad("X-AW-Timestamp is missing or repeated");
  if (seqText === undefined) return bad("X-AW-Seq is missing or repeated");
  if (sig === undefined || sig === "") return bad("X-AW-Sig is missing or repeated");
  const ts = strictInt(tsText);
  if (ts === undefined) return bad("X-AW-Timestamp must be a plain decimal integer in milliseconds");
  const seq = strictInt(seqText);
  if (seq === undefined) return bad("X-AW-Seq must be a plain decimal integer");
  return { ok: true, agent, nonce, ts, seq, sig };
}

export interface AgentDirectory {
  /** base64url public key, or undefined when the agent is not registered */
  publicKey(agentId: string): string | undefined;
  /** last accepted seq; 0 when none */
  lastSeq(agentId: string): number;
  setLastSeq(agentId: string, seq: number): void;
}

export class MemoryAgentDirectory implements AgentDirectory {
  readonly #keys = new Map<string, string>();
  readonly #seqs = new Map<string, number>();
  /** Throws for a key that fails checkPublicKey (spec section 2): such a key is never one requests verify against. */
  register(agentId: string, pubkey: string): void {
    const problem = checkPublicKey(pubkey);
    if (problem !== null) throw new Error(`agent ${agentId}: ${problem}`);
    this.#keys.set(agentId, pubkey);
  }
  publicKey(agentId: string): string | undefined {
    return this.#keys.get(agentId);
  }
  lastSeq(agentId: string): number {
    return this.#seqs.get(agentId) ?? 0;
  }
  setLastSeq(agentId: string, seq: number): void {
    this.#seqs.set(agentId, seq);
  }
}

export interface VerifyContext {
  agents: AgentDirectory;
  nonces: NonceStore;
  now: () => number;
}

export interface IncomingRequest {
  method: string;
  path: string;
  body: unknown;
  headers: HeaderBag;
}

export interface Verified {
  ok: true;
  agentId: string;
  nonce: string;
  ts: number;
  seq: number;
  sig: string;
  /** true for the registration call, where the key came from the body */
  registration: boolean;
}

/**
 * The five checks in spec order. Nothing is mutated until all pass; then the
 * nonce is consumed and the seq recorded in the same synchronous step.
 * Registration records no seq (the agent is not in the directory yet; the
 * ledger append that creates it owns that), and /v1/seq never advances it.
 */
export function verifyRequest(ctx: VerifyContext, req: IncomingRequest): Verified | AuthError {
  try {
    return verifyInner(ctx, req);
  } catch (e) {
    return fail("BAD_REQUEST", `request could not be verified: ${e instanceof Error ? e.message : String(e)}`, "send a method, path and canonical JSON body (integers only, no floats) as in spec/PROTOCOL.md sections 1 and 3");
  }
}

function verifyInner(ctx: VerifyContext, req: IncomingRequest): Verified | AuthError {
  const h = parseAuthHeaders(req.headers);
  if (!h.ok) return h;
  if (typeof req.method !== "string" || typeof req.path !== "string") {
    return fail("BAD_REQUEST", "method and path must be strings", "fix the request line");
  }
  const method = req.method.toUpperCase();
  const path = stripQuery(req.path);
  const registration = method === "POST" && path === REGISTER_PATH;

  let pubkey: string | undefined;
  if (registration) {
    // Registration has no known key yet: the body carries it, and the claimed
    // agent id must be derived from it so nobody registers under another id.
    const b = req.body as { pubkey?: unknown } | null | undefined;
    if (typeof b !== "object" || b === null || typeof b.pubkey !== "string") {
      return fail("BAD_REQUEST", "registration body must contain string fields handle and pubkey", "POST /v1/agents with body { handle, pubkey }");
    }
    let derived: string;
    try {
      derived = deriveAgentId(b.pubkey);
    } catch {
      return fail("AGENT_ID_MISMATCH", "pubkey is not a base64url 32 byte Ed25519 key", "send the raw 32 byte public key as base64url");
    }
    if (derived !== h.agent) {
      return fail("AGENT_ID_MISMATCH", `X-AW-Agent ${h.agent} is not the id derived from the pubkey in the body (${derived})`, `set X-AW-Agent to ${derived}`);
    }
    // Before any signature: under a small order key a constant signature verifies with no private key.
    const problem = checkPublicKey(b.pubkey);
    if (problem !== null) {
      return fail("WEAK_PUBLIC_KEY", problem, "generate a fresh Ed25519 key pair (any standard library does) and register its public key; see spec/PROTOCOL.md section 2");
    }
    pubkey = b.pubkey;
  } else {
    pubkey = ctx.agents.publicKey(h.agent);
    if (pubkey === undefined) {
      return fail("UNKNOWN_AGENT", `agent ${h.agent} is not registered`, "register with POST /v1/agents { handle, pubkey } first, or check X-AW-Agent");
    }
  }

  let digest: Buffer;
  try {
    digest = signingMaterial({ method, path, body: req.body, nonce: h.nonce, ts: h.ts, seq: h.seq });
  } catch (e) {
    return fail("BAD_REQUEST", `cannot build signing material: ${e instanceof Error ? e.message : String(e)}`, "use canonical JSON: integers only, no floats, no undefined");
  }
  if (!verifyBytes(pubkey, digest, h.sig)) {
    return fail("BAD_SIGNATURE", "signature does not verify against the registered key", "sign sha256(METHOD 0x1f PATH 0x1f BODY_HASH 0x1f NONCE 0x1f TIMESTAMP 0x1f SEQ) with the agent key, see spec/PROTOCOL.md section 3");
  }

  const ns = ctx.nonces.check(h.agent, h.nonce);
  if (ns === "NONCE_UNKNOWN") return fail(ns, "nonce was not issued to this agent", "request a nonce from POST /v1/nonce");
  if (ns === "NONCE_EXPIRED") return fail(ns, "nonce is older than 10 seconds", "request a new nonce from POST /v1/nonce and sign within 10 seconds");
  if (ns === "NONCE_REUSED") return fail(ns, "nonce was already used", "request a new nonce from POST /v1/nonce; each nonce signs one request");

  const now = ctx.now();
  if (Math.abs(now - h.ts) > CLOCK_SKEW_MS) {
    return fail("CLOCK_SKEW", `timestamp ${h.ts} differs from server time ${now} by more than ${CLOCK_SKEW_MS} ms`, "set X-AW-Timestamp to the current time in ms; fix the client clock");
  }

  const isResync = path === SEQ_PATH && h.seq === 0;
  const last = ctx.agents.lastSeq(h.agent);
  if (!isResync && h.seq <= last) {
    return fail("SEQ_NOT_INCREASING", `seq ${h.seq} is not greater than the last accepted seq ${last}`, `sign with seq above ${last}; if you lost your counter call POST /v1/seq signed with seq 0`);
  }

  // All five passed: mutate, synchronously.
  if (!ctx.nonces.consume(h.agent, h.nonce)) {
    return fail("NONCE_REUSED", "nonce was consumed concurrently", "request a new nonce from POST /v1/nonce");
  }
  if (!isResync && path !== SEQ_PATH && !registration) ctx.agents.setLastSeq(h.agent, h.seq);
  return { ok: true, agentId: h.agent, nonce: h.nonce, ts: h.ts, seq: h.seq, sig: h.sig, registration };
}
