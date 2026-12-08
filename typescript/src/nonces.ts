// Single-use nonces. Spec: spec/PROTOCOL.md section 3.

import { randomBytes } from "node:crypto";
import { toBase64url } from "./canonical.ts";

export const NONCE_TTL_MS = 10_000;

/**
 * Outstanding (issued, unused, unexpired) nonces allowed per agent id. At the cap issue() REFUSES (NonceLimitError)
 * rather than evicting: POST /v1/nonce takes any agent id without a signature, so evicting the oldest would let a
 * stranger invalidate the nonce a real agent is about to sign with, for ever. Refusing means a stranger can only keep
 * an id's slots full until they expire (NONCE_TTL_MS), delaying new nonces for that id, never destroying one issued.
 */
export const MAX_OUTSTANDING_PER_AGENT = 16;

/**
 * Outstanding nonces for one agent id requested from one client address (the rate limit key, src/clientip.ts). Lower
 * than the per id cap, so one address cannot fill all of an id's slots: the owner, on another address, still gets one.
 */
export const MAX_OUTSTANDING_PER_AGENT_ADDRESS = 8;

export class NonceLimitError extends Error {
  readonly scope: "agent" | "address";
  /** Milliseconds until the oldest counted nonce expires and a slot frees. */
  readonly retryAfterMs: number;
  constructor(scope: "agent" | "address", retryAfterMs: number) {
    super(scope === "agent" ? "this agent id already has the most unused nonces allowed" : "this address already holds the most unused nonces allowed for this agent id");
    this.name = "NonceLimitError";
    this.scope = scope;
    this.retryAfterMs = retryAfterMs;
  }
}

/**
 * Entries held across ALL agent ids. Nonces can be requested for any id
 * without a signature (registration needs that), so without a global cap a
 * flood of random ids could grow memory without bound inside the 70 second
 * memory window. At the cap issue() throws NonceCapacityError, which the HTTP
 * layer answers with a retryable 503; per-client rate limits live there too.
 */
export const MAX_ENTRIES_TOTAL = 200_000;

export class NonceCapacityError extends Error {
  constructor() {
    super("nonce store is full; retry shortly");
    this.name = "NonceCapacityError";
  }
}

/** How long an expired, never used nonce is remembered so we can say NONCE_EXPIRED rather than NONCE_UNKNOWN. */
export const EXPIRED_MEMORY_MS = 60_000;

export type NonceStatus = "ok" | "NONCE_UNKNOWN" | "NONCE_EXPIRED" | "NONCE_REUSED";

interface Entry {
  issuedAt: number;
  /** the requesting address key, "" when not given */
  addr: string;
  used: boolean;
}

export class NonceStore {
  readonly #now: () => number;
  readonly #byAgent = new Map<string, Map<string, Entry>>();
  #lastSweep = 0;

  readonly #maxTotal: number;
  readonly #perAgent: number;
  readonly #perAddress: number;
  #total = 0;

  constructor(opts: { now?: () => number; maxTotal?: number; perAgent?: number; perAgentAddress?: number } = {}) {
    this.#now = opts.now ?? Date.now;
    this.#maxTotal = opts.maxTotal ?? MAX_ENTRIES_TOTAL;
    this.#perAgent = opts.perAgent ?? MAX_OUTSTANDING_PER_AGENT;
    this.#perAddress = opts.perAgentAddress ?? MAX_OUTSTANDING_PER_AGENT_ADDRESS;
  }

  /**
   * A fresh 128 bit nonce, base64url, bound to the agent id. `addr` is the requesting client's rate limit key. Throws
   * NonceLimitError at the per id or per id and address cap (never evicts), NonceCapacityError at the global cap.
   */
  issue(agentId: string, addr = ""): string {
    const now = this.#now();
    this.#sweep(now);
    let nonces = this.#byAgent.get(agentId);
    if (!nonces) {
      nonces = new Map();
      this.#byAgent.set(agentId, nonces);
    }
    // Map iterates in insertion order, so the first match is the oldest and the first to expire.
    let perAgent = 0;
    let perAddr = 0;
    let oldestAny = Infinity;
    let oldestAddr = Infinity;
    for (const e of nonces.values()) {
      if (e.used || this.#expired(e, now)) continue;
      perAgent++;
      if (e.issuedAt < oldestAny) oldestAny = e.issuedAt;
      if (e.addr === addr) {
        perAddr++;
        if (e.issuedAt < oldestAddr) oldestAddr = e.issuedAt;
      }
    }
    const wait = (oldest: number): number => Math.max(1, oldest + NONCE_TTL_MS + 1 - now);
    const refuse = (e: Error): never => {
      if (nonces.size === 0) this.#byAgent.delete(agentId);
      throw e;
    };
    if (perAgent >= this.#perAgent) refuse(new NonceLimitError("agent", wait(oldestAny)));
    if (perAddr >= this.#perAddress) refuse(new NonceLimitError("address", wait(oldestAddr)));
    // No forced sweep here: under a flood that would cost a full scan per
    // request. The once a second sweep at the top of issue() frees space.
    if (this.#total >= this.#maxTotal) refuse(new NonceCapacityError());
    const nonce = toBase64url(randomBytes(16));
    nonces.set(nonce, { issuedAt: now, addr, used: false });
    this.#total++;
    return nonce;
  }

  /** Reports the status without consuming. Deterministic in time, independent of when pruning ran. */
  check(agentId: string, nonce: string): NonceStatus {
    const e = this.#byAgent.get(agentId)?.get(nonce);
    if (!e) return "NONCE_UNKNOWN";
    return this.#status(e, this.#now());
  }

  /** Marks the nonce used. False (and no change) unless it was ok. */
  consume(agentId: string, nonce: string): boolean {
    const e = this.#byAgent.get(agentId)?.get(nonce);
    if (!e || this.#status(e, this.#now()) !== "ok") return false;
    e.used = true;
    return true;
  }

  /** Entries held, for tests that prove memory stays bounded. */
  size(): number {
    return this.#total;
  }

  #expired(e: Entry, now: number): boolean {
    return now - e.issuedAt > NONCE_TTL_MS;
  }

  #status(e: Entry, now: number): NonceStatus {
    const expired = this.#expired(e, now);
    // A used nonce is only reported as reused while it is still inside its
    // lifetime; after that it is forgotten, which is exactly what pruning does.
    if (e.used) return expired ? "NONCE_UNKNOWN" : "NONCE_REUSED";
    if (now - e.issuedAt > NONCE_TTL_MS + EXPIRED_MEMORY_MS) return "NONCE_UNKNOWN";
    return expired ? "NONCE_EXPIRED" : "ok";
  }

  // At most once a second, so issue stays cheap under load. Agents left with
  // no entries are dropped so unauthenticated agent ids cannot pile up.
  #sweep(now: number): void {
    if (now - this.#lastSweep < 1000 && now >= this.#lastSweep) return;
    this.#lastSweep = now;
    for (const [agent, nonces] of this.#byAgent) {
      for (const [n, e] of nonces) {
        if (this.#status(e, now) === "NONCE_UNKNOWN") {
          nonces.delete(n);
          this.#total--;
        }
      }
      if (nonces.size === 0) this.#byAgent.delete(agent);
    }
  }
}
