// The append-only ledger. Spec: spec/PROTOCOL.md sections 4 and 5.
// It does not verify agent signatures: the HTTP layer does that before calling
// appendAgent. It does store everything an outside verifier needs to recheck them.

import type { KeyObject } from "node:crypto";
import { canonicalBytes, sha256Hex, toBase64url, type Json } from "./canonical.ts";
import { checkPublicKey, signBytes, verifyBytes } from "./identity.ts";
import { localSigner, type OperatorSigner } from "./operator-signer.ts";
import { CLOCK_SKEW_MS } from "./signing.ts";

export const GENESIS_PREV_HASH = "0".repeat(64);
export const DEFAULT_READ_LIMIT = 100;
export const MAX_READ_LIMIT = 500;

/** The exact signed request, spec section 3, kept verbatim so anyone can rebuild the signing material. */
export interface AgentAuth {
  method: string;
  path: string;
  nonce: string;
  ts: number;
  seq: number;
  sig: string;
}

export interface OperatorAuth {
  key_id: string;
  sig: string;
}

export interface LedgerEntry {
  seq: number;
  at: number;
  kind: string;
  actor: string;
  payload: Json;
  auth: AgentAuth | OperatorAuth | null;
  prev_hash: string;
  entry_hash: string;
}

export type UnhashedEntry = Omit<LedgerEntry, "entry_hash">;

export interface Checkpoint {
  seq: number;
  entry_hash: string;
  at: number;
  key_id: string;
  sig: string;
}

export interface Head {
  seq: number;
  entry_hash: string;
}

export interface OperatorKey {
  keyId: string;
  privateKey: KeyObject;
}

/** An operator whose private key lives elsewhere (AWS KMS): only the signer is reachable. */
export interface SignerKey {
  keyId: string;
  signer: OperatorSigner;
}

/** Anything that can sign as the operator: a local key (as before) or a signer. */
export type OperatorIdentity = OperatorKey | SignerKey;

/**
 * Signs `data` as the operator and returns the base64url signature, but only after checking it verifies
 * against the operator's published public key. A KMS misconfiguration, a wrong key or a corrupted reply
 * therefore fails here, before anything is appended, never as an entry the verifier would reject later.
 */
export async function operatorSign(op: OperatorIdentity, data: Uint8Array): Promise<string> {
  const signer = "signer" in op ? op.signer : localSigner(op.privateKey);
  const raw = await signer.sign(data);
  const sig = toBase64url(raw);
  if (raw.length !== 64 || !verifyBytes(signer.pubkey, data, sig)) {
    throw new LedgerError(
      `the operator signature does not verify against the operator key ${signer.pubkey} (${raw.length} bytes returned); nothing was written. ` +
        `Check that ${signer.configHint} is the key this world was created with, and that KMS signs with ED25519_SHA_512 and MessageType RAW.`,
    );
  }
  return sig;
}

export interface OperatorKeyInfo {
  key_id: string;
  pubkey: string;
}

/**
 * Storage contract. There is deliberately no update or delete: a store that
 * could rewrite history would make the whole chain meaningless.
 */
export interface LedgerStore {
  /**
   * Throws (or rejects) unless entry.seq is last + 1 and entry.prev_hash is the last entry_hash.
   * A durable remote store may return a promise: the Ledger awaits it, and the entry only counts as
   * appended once it resolves. A rejected append must leave last() and range() unchanged.
   */
  append(entry: LedgerEntry): void | Promise<void>;
  /**
   * Optional (D70): how the append that just settled split its time, for the SLOW_APPEND line. `connect_ms` is the wait for a
   * connection, `query_ms` the statement from send to reply. Read right after append() settles; null when the store has no split.
   */
  appendPhases?(): { connect_ms: number; query_ms: number } | null;
  last(): LedgerEntry | null;
  /** Entries with seq > after, ascending, at most limit. */
  range(after: number, limit: number): LedgerEntry[];
}

export class LedgerError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "LedgerError";
  }
}

/**
 * An agent entry whose `at`, chosen inside the writer queue, is more than CLOCK_SKEW_MS from the `ts` the agent signed
 * (spec 3, check 4, applied at the moment of writing). The request passed the same check when it was admitted, then
 * waited in the queue too long. Nothing was written. The HTTP layer answers it as CLOCK_SKEW (LedgerOptions.refuseSkew).
 */
export class QueueSkewError extends LedgerError {
  readonly at: number;
  readonly ts: number;
  constructor(at: number, ts: number) {
    super(`the entry would be written at ${at}, ${Math.abs(at - ts)} ms from the signed timestamp ${ts}, more than the ${CLOCK_SKEW_MS} ms limit; nothing was written`);
    this.name = "QueueSkewError";
    this.at = at;
    this.ts = ts;
  }
}

/** How backed up the writer queue is: what GET /v1/health shows and what load shedding reads. */
export interface Backlog {
  /** appends queued or running */
  depth: number;
  /** how long the oldest of them has been in the queue, ms (0 when empty) */
  oldest_ms: number;
  /**
   * a new append's likely wait, ms: the largest of oldest_ms, depth times the recent time per append, and what the running
   * append has taken so far plus the appends queued behind it (so a stall that begins after the queue was admitted counts at once)
   */
  expected_wait_ms: number;
}

/** What the writer queue saw since the last takeStall(): the figures bin/serve.ts logs in the MEM line (src/stalls.ts, D61). */
export interface LedgerStall {
  /** the longest one append (with its follow-ups) held the queue, ms */
  append_max_ms: number;
  /** the longest any write waited from joining the queue to starting, ms */
  queue_wait_max_ms: number;
  /** the longest the store's append took on its own (the `store.append` await), ms (D70) */
  store_max_ms: number;
}

/** An append whose time holding the queue is over this is written to stdout as one SLOW_APPEND line (D70). */
export const SLOW_APPEND_MS = 500;

/** How one append spent its time, on the queue clock, ms. Filled in as the append goes; read when it ends. */
interface Phases {
  seq: number;
  kind: string;
  queue_ms: number;
  decide_ms: number;
  store_ms: number;
  apply_ms: number;
  follow_ms: number;
  split: { connect_ms: number; query_ms: number } | null;
}

/** Shared by the stores so they enforce the identical chain rule. */
export function assertChainLink(last: LedgerEntry | null, entry: LedgerEntry): void {
  const wantSeq = last ? last.seq + 1 : 1;
  const wantPrev = last ? last.entry_hash : GENESIS_PREV_HASH;
  if (entry.seq !== wantSeq) throw new LedgerError(`seq must be ${wantSeq}, got ${entry.seq}`);
  if (entry.prev_hash !== wantPrev) throw new LedgerError(`prev_hash must be ${wantPrev}, got ${entry.prev_hash}`);
}

/**
 * Hex sha256 of the canonical JSON of the entry without entry_hash. For
 * operator entries auth.sig is hashed as "" because the signature is over the
 * hash and cannot be inside it. Throws CanonicalError on any invalid value.
 */
export function computeEntryHash(entry: UnhashedEntry | LedgerEntry): string {
  const { entry_hash: _ignored, ...rest } = entry as LedgerEntry;
  const auth = rest.auth;
  const hashed = auth && "key_id" in auth ? { ...rest, auth: { ...auth, sig: "" } } : rest;
  return sha256Hex(canonicalBytes(hashed));
}

/**
 * A rule check run inside the append queue. `decide` receives the `at` the
 * entry will carry and throws to refuse (nothing is written). It cannot
 * change the payload: an agent entry's payload is the body the agent signed.
 * `committed` runs synchronously once the store has the entry.
 */
export interface Gate {
  decide: (at: number) => void;
  committed?: (entry: LedgerEntry) => void;
  /**
   * Called synchronously after `committed`: a world entry to write straight after this one, in the same queue turn, so no other
   * append can land between them (spec 11.9: a chest that fills the hall is followed at once by `town_founded`). Null for none.
   */
  follow?: (entry: LedgerEntry) => { kind: string; payload: Json } | null;
  /** With `follow`: ask again after each follow-up, so a run of world entries can follow in the same turn (spec 7.3: season_opened, then the Forge ballot, then the theme ballot). */
  chain?: boolean;
}

/**
 * One entry of a run (Ledger.appendRun). `payload` is judged inside the queue, so it reads the state every earlier entry left.
 * `operator` writes an operator-signed entry, otherwise a world entry. `post` runs right after the entry is stored and applied.
 */
export interface RunStep {
  kind: string;
  payload: Json | ((seq: number) => Json);
  operator?: OperatorIdentity;
  post?: (entry: LedgerEntry) => void;
}

export interface LedgerOptions {
  /** Injectable for tests; milliseconds since the epoch. */
  clock?: () => number;
  /** Runs synchronously for every entry once the store has it (after an async store's append resolves), so in-memory state can never lag the ledger. */
  onAppend?: (entry: LedgerEntry) => void;
  /**
   * The error to throw when an agent entry's `at` is over the skew limit from its signed `ts` (default QueueSkewError).
   * The server passes one that answers 401 CLOCK_SKEW, so every route and the MCP binding refuse it the same way.
   */
  refuseSkew?: (at: number, ts: number) => Error;
  /** The clock the queue's backlog is measured with (default Date.now). The server passes its own clock. */
  queueClock?: () => number;
  /** The SLOW_APPEND line's threshold (default SLOW_APPEND_MS) and sink (default console.log). Injected by tests. */
  slowAppend?: { ms?: number; log?: (line: string) => void };
}

/** The most one append may move the moving average of the time per append: this many times the average, but never under the floor. */
const SERVICE_SAMPLE_CAP = 3;
const SERVICE_SAMPLE_FLOOR_MS = 10;

export class Ledger {
  readonly #store: LedgerStore;
  readonly #clock: () => number;
  readonly #onAppend: ((entry: LedgerEntry) => void) | undefined;
  readonly #refuseSkew: (at: number, ts: number) => Error;
  readonly #queueClock: () => number;
  readonly #slowMs: number;
  readonly #slowLog: (line: string) => void;
  // When each queued or running append entered the queue, oldest first. Appends finish in order, so the oldest leaves first.
  #waiting: number[] = [];
  // When the append running now started (queue clock), or null when none is running.
  #runningSince: number | null = null;
  // A moving average of how long one append (with its follow-ups) holds the queue, ms.
  #serviceMs = 0;
  // The longest append and the longest wait to start since takeStall() (D61): the writer's side of "what froze".
  #stallAppendMax = 0;
  #stallWaitMax = 0;
  #stallStoreMax = 0;
  // Appends finished so far: the first one sets the average outright, so a store that is slow from the start is believed at once.
  #serviced = 0;
  // Tail of the append queue: every append waits for the previous one, so seq
  // and prev_hash are read and written without interleaving.
  #queue: Promise<unknown> = Promise.resolve();
  // Set when an after-append hook throws: the entry is already stored but the
  // in-memory state that mirrors the ledger may have missed it, so nothing
  // more is written until a restart rebuilds that state from the ledger.
  #diverged: Error | null = null;

  constructor(store: LedgerStore, options: LedgerOptions = {}) {
    this.#store = store;
    this.#clock = options.clock ?? Date.now;
    this.#onAppend = options.onAppend;
    this.#refuseSkew = options.refuseSkew ?? ((at, ts) => new QueueSkewError(at, ts));
    this.#queueClock = options.queueClock ?? Date.now;
    this.#slowMs = options.slowAppend?.ms ?? SLOW_APPEND_MS;
    this.#slowLog = options.slowAppend?.log ?? ((line) => console.log(line));
  }

  /** The writer queue right now. Cheap: no store access. */
  backlog(): Backlog {
    const depth = this.#waiting.length;
    if (depth === 0) return { depth: 0, oldest_ms: 0, expected_wait_ms: 0 };
    const now = this.#queueClock();
    const oldest = Math.max(0, now - (this.#waiting[0] as number));
    // The running append is already past its average once it has taken longer than that; the ones behind it have not started.
    const running = this.#runningSince === null ? 0 : Math.max(0, now - this.#runningSince);
    const behindRunning = Math.round(running + (depth - 1) * this.#serviceMs);
    return { depth, oldest_ms: oldest, expected_wait_ms: Math.max(oldest, Math.round(depth * this.#serviceMs), behindRunning) };
  }

  /** The longest append and the longest queue wait since the last call, then a fresh window. Cheap: two numbers. */
  takeStall(): LedgerStall {
    const w = { append_max_ms: this.#stallAppendMax, queue_wait_max_ms: this.#stallWaitMax, store_max_ms: this.#stallStoreMax };
    this.#stallAppendMax = 0;
    this.#stallWaitMax = 0;
    this.#stallStoreMax = 0;
    return w;
  }

  #serialize<T>(job: (ph: Phases) => T | Promise<T>): Promise<T> {
    const joined = this.#queueClock();
    this.#waiting.push(joined);
    const timed = async (): Promise<T> => {
      const start = this.#queueClock();
      this.#stallWaitMax = Math.max(this.#stallWaitMax, Math.max(0, start - joined));
      this.#runningSince = start;
      const ph: Phases = { seq: 0, kind: "", queue_ms: Math.max(0, start - joined), decide_ms: 0, store_ms: 0, apply_ms: 0, follow_ms: 0, split: null };
      try {
        return await job(ph);
      } finally {
        this.#runningSince = null;
        this.#waiting.shift();
        // One stall must not stand for the next ten appends: a sample counts at most SERVICE_SAMPLE_CAP times the average (and never
        // less than SERVICE_SAMPLE_FLOOR_MS), so a writer that really has slowed is learned within a few appends while a 3 s pause
        // among 5 ms appends moves the average to 7 ms, not 600. The stall itself is read from the running append (backlog()).
        const took = Math.max(0, this.#queueClock() - start);
        this.#stallAppendMax = Math.max(this.#stallAppendMax, took);
        this.#stallStoreMax = Math.max(this.#stallStoreMax, ph.store_ms);
        if (took > this.#slowMs) this.#reportSlow(took, ph);
        this.#serviceMs = this.#serviced++ === 0 ? took : 0.8 * this.#serviceMs + 0.2 * Math.min(took, Math.max(SERVICE_SAMPLE_CAP * this.#serviceMs, SERVICE_SAMPLE_FLOOR_MS));
      }
    };
    const run = this.#queue.then(timed);
    this.#queue = run.catch(() => undefined); // a failed append must not wedge the queue
    return run;
  }

  /**
   * One line, never a payload or a key (D70): which append, how long it held the queue (the figure append_max_ms keeps), and where
   * the time went. queue_ms is the wait before it started and is not part of total_ms, so a stall is one line, not one per waiter.
   */
  #reportSlow(total: number, ph: Phases): void {
    const split = ph.split ? ` connect_ms=${ph.split.connect_ms} query_ms=${ph.split.query_ms}` : "";
    this.#slowLog(
      `SLOW_APPEND seq=${ph.seq} kind=${ph.kind} total_ms=${total} queue_ms=${ph.queue_ms} decide_ms=${ph.decide_ms} store_ms=${ph.store_ms} apply_ms=${ph.apply_ms} follow_ms=${ph.follow_ms}${split}`,
    );
  }

  #append(
    kind: string,
    actor: string,
    payload: Json | ((seq: number) => Json),
    auth: LedgerEntry["auth"],
    operator?: OperatorIdentity,
    precondition?: (last: LedgerEntry | null) => void,
    gate?: Gate,
  ): Promise<LedgerEntry> {
    return this.#serialize((ph) => this.#write(kind, actor, payload, auth, operator, precondition, gate, ph));
  }

  /** One append, run inside the queue (or, for a gate's follow-up, in the same turn as the entry it follows). */
  async #write(
    kind: string,
    actor: string,
    payload: Json | ((seq: number) => Json),
    auth: LedgerEntry["auth"],
    operator?: OperatorIdentity,
    precondition?: (last: LedgerEntry | null) => void,
    gate?: Gate,
    ph?: Phases,
  ): Promise<LedgerEntry> {
    {
      // Phase clock reads: a handful per append, on the queue clock. A follow-up passes no `ph`: its time is the parent's follow_ms.
      const t0 = ph ? this.#queueClock() : 0;
      if (ph) ph.kind = kind;
      if (this.#diverged) {
        throw new LedgerError(`refusing to append: in-memory state diverged from the ledger (${this.#diverged.message}); restart the server to rebuild it from the ledger`);
      }
      const last = this.#store.last();
      // Inside the queue, so no other append can slip between the check and the write.
      precondition?.(last);
      // Never earlier than the entry before it, so a clock step back cannot
      // make the ledger read as if time ran backwards.
      const at = Math.max(this.#clock(), last ? last.at : 0);
      // Spec 3, check 4, at the moment of writing: the request passed it when admitted, but may have waited in this queue
      // since. Judged before the gate and before anything is written, so a refusal changes nothing. Operator and world
      // entries carry no signed ts and are never judged by it.
      if (auth && "ts" in auth && Math.abs(at - auth.ts) > CLOCK_SKEW_MS) throw this.#refuseSkew(at, auth.ts);
      // The gate sees this exact `at`, so a rule checked at time t is written at time t.
      gate?.decide(at);
      const seq = last ? last.seq + 1 : 1;
      if (ph) ph.seq = seq;
      const base: UnhashedEntry = {
        seq,
        at,
        kind,
        actor,
        payload: typeof payload === "function" ? payload(seq) : payload,
        auth,
        prev_hash: last ? last.entry_hash : GENESIS_PREV_HASH,
      };
      // Hashing canonicalizes everything, so invalid input throws here, before any write.
      const entry_hash = computeEntryHash(base);
      let final: LedgerEntry = { ...base, entry_hash };
      if (operator) {
        // Awaited inside the queue: the next append cannot start until this signature is in hand and has verified.
        const sig = await operatorSign(operator, Buffer.from(entry_hash, "hex"));
        final = { ...final, auth: { key_id: operator.keyId, sig } };
      }
      // A synchronous store returns undefined and nothing is awaited, so memory and sqlite behave exactly as before.
      // An async store is awaited here, inside the queue: no hook runs and the caller's promise does not resolve
      // until the entry is durable, and a rejection propagates with no in-memory trace.
      const t1 = ph ? this.#queueClock() : 0;
      if (ph) ph.decide_ms = t1 - t0;
      try {
        const stored = this.#store.append(final);
        if (stored) await stored;
      } finally {
        // Also when the store throws or rejects: a slow failure is the one most worth seeing.
        if (ph) {
          ph.store_ms = this.#queueClock() - t1;
          ph.split = this.#store.appendPhases?.() ?? null;
        }
      }
      const t2 = ph ? this.#queueClock() : 0;
      try {
        this.#onAppend?.(final);
        // Synchronous, still inside the queue: the next append cannot start before in-memory state has seen this one.
        gate?.committed?.(final);
      } catch (e) {
        this.#diverged = e instanceof Error ? e : new Error(String(e));
        throw new LedgerError(`entry ${final.seq} is stored, but updating in-memory state failed: ${this.#diverged.message}; restart the server to rebuild it from the ledger`);
      }
      const t3 = ph ? this.#queueClock() : 0;
      if (ph) ph.apply_ms = t3 - t2;
      if (gate?.follow) {
        let prev = final;
        for (let next = gate.follow(final); next; next = gate.chain ? gate.follow(prev) : null) {
          prev = await this.#write(next.kind, "world", next.payload, null);
        }
        if (ph) ph.follow_ms = this.#queueClock() - t3;
      }
      return final;
    }
  }

  /**
   * `payload` may be a function of the entry's own seq, run inside the queue after every earlier append's hooks:
   * an envoy_arrived carries its own seq as its id (spec 11.3), and an envoy_departed reads the port store as
   * the entry before it left it, so neither can be raced by another append.
   */
  appendWorld(kind: string, payload: Json | ((seq: number) => Json)): Promise<LedgerEntry> {
    return this.#append(kind, "world", payload, null);
  }

  /**
   * A run of world or operator entries written in ONE queue turn: `step(null)` is asked inside the queue for the first, then
   * `step(previous)` after each write, until it returns null. No other append can land between them, and every decision is
   * made from the state the entry before it left, so a close that is no longer due, or a founding already written, is never
   * written from a stale reading (security review 2026-12, H1 to H3). An entry written stays written if a later one fails.
   */
  appendRun(step: (prev: LedgerEntry | null) => RunStep | null): Promise<LedgerEntry[]> {
    return this.#serialize(async (ph) => {
      const out: LedgerEntry[] = [];
      let prev: LedgerEntry | null = null;
      for (let s = step(null); s; s = step(prev)) {
        const op = s.operator;
        prev = await this.#write(s.kind, op ? op.keyId : "world", s.payload, op ? { key_id: op.keyId, sig: "" } : null, op, undefined, undefined, out.length === 0 ? ph : undefined);
        out.push(prev);
        s.post?.(prev);
      }
      return out;
    });
  }

  /** auth is the exact signed request block; payload is the request body. */
  appendAgent(kind: string, actor: string, payload: Json, auth: AgentAuth): Promise<LedgerEntry> {
    return this.#append(kind, actor, payload, { ...auth });
  }

  /** Like appendAgent, but `gate.decide(at)` runs first at the entry's own `at` and may refuse. */
  appendAgentGated(kind: string, actor: string, payload: Json, auth: AgentAuth, gate: Gate): Promise<LedgerEntry> {
    return this.#append(kind, actor, payload, { ...auth }, undefined, undefined, gate);
  }

  appendOperator(kind: string, payload: Json, operatorKey: OperatorIdentity): Promise<LedgerEntry> {
    return this.#append(kind, operatorKey.keyId, payload, { key_id: operatorKey.keyId, sig: "" }, operatorKey);
  }

  /** Like appendOperator, but `decide()` runs inside the append queue first and may refuse by throwing. */
  appendOperatorGated(kind: string, payload: Json, operatorKey: OperatorIdentity, decide: () => void, follow?: Gate["follow"]): Promise<LedgerEntry> {
    return this.#append(kind, operatorKey.keyId, payload, { key_id: operatorKey.keyId, sig: "" }, operatorKey, undefined, { decide: () => decide(), ...(follow ? { follow, chain: true } : {}) });
  }

  /** Seq 1. The payload shape is the phase 1 `genesis` row of spec section 4. */
  createGenesis(worldName: string, operatorKeys: OperatorKeyInfo[]): Promise<LedgerEntry> {
    // Checked before anything is written (spec section 2): a weak operator key would verify forged operator entries.
    for (const k of operatorKeys) {
      const problem = checkPublicKey(k.pubkey);
      if (problem !== null) return Promise.reject(new LedgerError(`operator key ${k.key_id}: ${problem}; nothing was written`));
    }
    const payload = {
      world: worldName,
      protocol: 0,
      operator_keys: operatorKeys.map((k) => ({ key_id: k.key_id, pubkey: k.pubkey })),
    };
    return this.#append("genesis", "world", payload, null, undefined, (last) => {
      if (last) throw new LedgerError("ledger already has a genesis entry");
    });
  }

  head(): Head | null {
    const last = this.#store.last();
    return last ? { seq: last.seq, entry_hash: last.entry_hash } : null;
  }

  /**
   * Entries with seq > after. A limit outside 1..500 (or not an integer) is
   * rejected rather than clamped: silently returning fewer rows than asked for
   * hides a client bug, and the HTTP layer can turn the error into a 400.
   */
  read(after = 0, limit = DEFAULT_READ_LIMIT): { entries: LedgerEntry[]; head: Head | null } {
    if (!Number.isSafeInteger(after) || after < 0) throw new RangeError(`after must be an integer >= 0, got ${after}`);
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > MAX_READ_LIMIT) {
      throw new RangeError(`limit must be an integer from 1 to ${MAX_READ_LIMIT}, got ${limit}`);
    }
    return { entries: this.#store.range(after, limit), head: this.head() };
  }

  /** Operator signature over the canonical JSON of { seq, entry_hash, at, key_id }. Local keys only; use signCheckpoint for KMS. */
  checkpoint(operatorKey: OperatorKey): Checkpoint {
    const body = this.#checkpointBody(operatorKey.keyId);
    return { ...body, sig: signBytes(operatorKey.privateKey, canonicalBytes(body)) };
  }

  /** The same checkpoint for any operator identity, signature verified locally before it is returned. */
  async signCheckpoint(operator: OperatorIdentity): Promise<Checkpoint> {
    const body = this.#checkpointBody(operator.keyId);
    return { ...body, sig: await operatorSign(operator, canonicalBytes(body)) };
  }

  #checkpointBody(keyId: string): Omit<Checkpoint, "sig"> {
    const head = this.head();
    if (!head) throw new LedgerError("cannot checkpoint an empty ledger");
    return { seq: head.seq, entry_hash: head.entry_hash, at: this.#clock(), key_id: keyId };
  }
}
