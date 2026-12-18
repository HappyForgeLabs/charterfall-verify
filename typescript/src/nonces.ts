// Single-use nonces. Spec: spec/PROTOCOL.md section 3.

import { randomBytes } from "node:crypto";
import { toBase64url } from "./canonical.ts";

export const NONCE_TTL_MS = 10_000;

/**
 * Outstanding (issued, unused, unexpired) nonces allowed per agent id, for a store whose requests are SIGNED (the
 * operator API, src/operator-api.ts: only the key holder can ask, so only the key holder can use up its slots). The
 * agent routes' store does NOT use it: POST /v1/nonce is unsigned and takes any public agent id, so a per id cap would
 * let two strangers' addresses hold every slot of a chosen agent and lock it out (security review 2026-12, H4). That
 * store bounds outstanding nonces per agent id AND address (below) and across the world (MAX_ENTRIES_TOTAL) only.
 * At a cap issue() REFUSES rather than evicting, so a stranger can never destroy a nonce already issued.
 */
export const MAX_OUTSTANDING_PER_AGENT = 16;

/**
 * Outstanding nonces for one agent id requested from one client address (the rate limit key, src/clientip.ts). A
 * stranger's address can fill only its own slots: the owner, on any other address, always gets one, however many
 * addresses the strangers use, because slots are counted per address and not per id.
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
  /** Issue times of the unused nonces of one agent id and address, oldest first: counts a slot without scanning the id's other addresses. */
  readonly #byAddr = new Map<string, number[]>();

  constructor(opts: { now?: () => number; maxTotal?: number; perAgent?: number; perAgentAddress?: number } = {}) {
    this.#now = opts.now ?? Date.now;
    this.#maxTotal = opts.maxTotal ?? MAX_ENTRIES_TOTAL;
    this.#perAgent = opts.perAgent ?? Infinity;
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
    const key = agentId + "\0" + addr;
    const mine = this.#byAddr.get(key) ?? [];
    while (mine.length > 0 && now - (mine[0] as number) > NONCE_TTL_MS) mine.shift();
    const perAddr = mine.length;
    const oldestAddr = mine[0] ?? Infinity;
    // The per id count is only taken for a store that has a per id cap (signed requests); it scans that id's nonces.
    let perAgent = 0;
    let oldestAny = Infinity;
    if (this.#perAgent !== Infinity) {
      for (const e of nonces.values()) {
        if (e.used || this.#expired(e, now)) continue;
        perAgent++;
        if (e.issuedAt < oldestAny) oldestAny = e.issuedAt;
      }
    }
    const wait = (oldest: number): number => Math.max(1, oldest + NONCE_TTL_MS + 1 - now);
    const refuse = (e: Error): never => {
      if (nonces.size === 0) this.#byAgent.delete(agentId);
      if (mine.length === 0) this.#byAddr.delete(key);
      throw e;
    };
    if (perAgent >= this.#perAgent) refuse(new NonceLimitError("agent", wait(oldestAny)));
    if (perAddr >= this.#perAddress) refuse(new NonceLimitError("address", wait(oldestAddr)));
    // No forced sweep here: under a flood that would cost a full scan per
    // request. The once a second sweep at the top of issue() frees space.
    if (this.#total >= this.#maxTotal) refuse(new NonceCapacityError());
    const nonce = toBase64url(randomBytes(16));
    nonces.set(nonce, { issuedAt: now, addr, used: false });
    mine.push(now);
    this.#byAddr.set(key, mine);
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
    const key = agentId + "\0" + e.addr;
    const mine = this.#byAddr.get(key);
    const at = mine?.indexOf(e.issuedAt) ?? -1;
    if (mine && at >= 0) mine.splice(at, 1);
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
    for (const [k, mine] of this.#byAddr) {
      while (mine.length > 0 && now - (mine[0] as number) > NONCE_TTL_MS) mine.shift();
      if (mine.length === 0) this.#byAddr.delete(k);
    }
  }
}
