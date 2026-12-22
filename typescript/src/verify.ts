// Reference verifier. Spec: spec/PROTOCOL.md sections 3 to 6, why: planning/verification.md.
// Pure library, input is untrusted: every defect becomes a check, nothing throws.
// Hashing and signing material come from the same modules the server uses, so a
// disagreement can only come from the ledger, not from a second implementation.

import { DIRS, inMap, isDir, step, type Dir } from "./hex.ts";
import { canonicalBytes, canonicalize, sha256Hex } from "./canonical.ts";
import { baseLevelAt, surgeHeight, surgeWindow } from "./clock.ts";
import { agentId, checkPublicKey, operatorKeyId, verifyBytes } from "./identity.ts";
import { computeEntryHash, GENESIS_PREV_HASH, type LedgerEntry } from "./ledger.ts";
import { parsePhysics, physicsHash, type Physics } from "./physics.ts";
import { CLOCK_SKEW_MS, signingMaterial } from "./signing.ts";
import { forgeMotionPayload, GovernanceState, themeMotionPayload } from "./governance.ts";
import { replayActions, type WorldAction } from "./replay.ts";
import { regenInterval } from "./world.ts";
import { RESOURCES, structuresOf, type Resource, type Structure } from "./physics.ts";
import { PassState } from "./pass-state.ts";
import { checkText, HIDEABLE, isModerationKind, moderationProblem, ModerationState, type Blocklist, type TextField } from "./moderation-rules.ts";
import { floodChecks } from "./clock.ts";
import { deriveSeasonResults, sameResult, type DerivedResult } from "./season-result.ts";
import { REINFORCE_AP, resourceTotals } from "./towns.ts";
import { ENVOY_RESULTS, envoyResult, envoySchedule, offerRange, parseTerms, PortStore, termsAt, tradeMotionPayload, type EnvoyTerms } from "./port.ts";

export type Verdict = "verified" | "mismatch" | "could_not_check";

export interface Check {
  id: string;
  verdict: Verdict;
  detail: string;
  seq?: number;
}

/** The detail of a could_not_check that waits only for the open season's seed, revealed at its close (spec 7.3). */
export const SEED_NOT_REVEALED = "seed not yet revealed";
/** Spec 7.3: the seed must be revealed within this long after the season's scheduled end, or the ledger is a mismatch. */
export const SEED_GRACE_MS = 7 * 86_400_000;
const notClosedDetail = (season: string) => `season ${season} is not closed: ${SEED_NOT_REVEALED}`;
const earlyCloseDetail = (motion: number) => `motion ${motion} was closed before its window ended and no season_closed follows yet`;
const NOT_CLOSED = /^season [a-z0-9_]{1,32} is not closed: seed not yet revealed$/;
const EARLY_CLOSE = /^motion \d+ was closed before its window ended and no season_closed follows yet$/;
/** verifier-py's words for the same wait (verifier-py/verify.py, motion_closed), so its JSON report reads the same way. */
const EARLY_CLOSE_PY = /^(close at \d+ precedes the end of its window \(\d+\)|the (Forge|theme) ballot closes only with the season), and the ledger has no season_closed to explain it$/;

/**
 * Why a check is could_not_check only because the season is still open: "seed" while its seed is secret, "close" while the
 * close it waits for has not happened. null for anything else, every mismatch and every other could_not_check included.
 * Matched on the whole detail, as this verifier and verifier-py both word it, so it also reads either one's JSON report
 * (the mirror's gate, scripts/loadtest.ts). The report shape is unchanged: other verifiers compare it byte for byte.
 */
export function pendingOn(c: { verdict?: unknown; detail?: unknown }): "seed" | "close" | null {
  if (c.verdict !== "could_not_check" || typeof c.detail !== "string") return null;
  if (c.detail === SEED_NOT_REVEALED) return "seed";
  if (NOT_CLOSED.test(c.detail) || EARLY_CLOSE.test(c.detail) || EARLY_CLOSE_PY.test(c.detail)) return "close";
  return null;
}

/** A claim that rests on the operator's word (spec 6, D22). Never part of the verdict, always shown. */
export interface Attested {
  id: string;
  detail: string;
  seq?: number;
}

export interface Report {
  verdict: Verdict;
  checks: Check[];
  /** Claims the ledger cannot prove (today only whether a pass was paid for). Not counted in `verdict` or `counts`. */
  attested: Attested[];
  counts: Record<Verdict, number>;
}

export interface VerifyOptions {
  checkpoints?: unknown[];
  /**
   * The moderation blocklist that was in force (spec 12.1). Absent by default: the list is the owner's policy and changes over time,
   * so a term added later must not turn old text into a forgery. Every other text rule is fixed and always checked.
   */
  blocklist?: Blocklist;
  /**
   * The genesis entry_hash the reader pinned, published outside the world (the mirror's HEAD.json and README, spec 5).
   * Together with checkpoints it is the anchor (spec 6, D25): without one of them the ledger is judged only against itself.
   */
  genesisHash?: string;
  /** Called with the index of the entry being checked and the ledger's length, every 2048 entries. Progress only, it changes nothing (D59). */
  onProgress?: (done: number, of: number) => void;
}

// Seed-free AP bounds must hold for the best case: the fastest regeneration any agent could enjoy (a stilt house, spec
// 11.8, plus the town's bonus for a resident standing near its hall, 11.9) and the cheapest step any tile could cost (a causeway).
function fastestInterval(p: Physics): number {
  return regenInterval(p, (p.content?.structures.stilt_house?.regen_pct ?? 0) + (p.content?.towns?.resident_regen_pct ?? 0));
}
function cheapestMove(p: Physics): number {
  return Math.min(...Object.values(p.move_cost), p.content?.structures.causeway?.move_cost ?? Infinity);
}

/** Worst verdict wins: mismatch, then could_not_check, then verified. */
export function summarize(checks: Check[], attested: Attested[] = []): Report {
  const counts: Record<Verdict, number> = { verified: 0, mismatch: 0, could_not_check: 0 };
  for (const c of checks) counts[c.verdict]++;
  const verdict: Verdict = counts.mismatch > 0 ? "mismatch" : counts.could_not_check > 0 || counts.verified === 0 ? "could_not_check" : "verified";
  return { verdict, checks, attested, counts };
}

type Obj = Record<string, unknown>;
/** A payload value as text for a detail line. Never throws: JSON can carry an object whose own toString is not a function. */
function show(v: unknown): string {
  try {
    return typeof v === "string" ? v : (JSON.stringify(v) ?? typeof v);
  } catch {
    return "[unprintable]";
  }
}
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const isInt = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v);
const isHash = (v: unknown): v is string => typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
const HANDLE = /^[a-z0-9_]{3,24}$/;
/** Spec 6 and D25: the could_not_check detail when the reader brought neither a pinned genesis hash nor a signed checkpoint. */
/** Spec 6, D25 and the 2026-12 review (H13): a pin, or a checkpoint short of the head, fixes only part of the history. Same words in verifier-py/verify.py. */
export function anchorHeadNotAnchored(pinned: boolean, head: number, newestCheckpoint: number): string {
  const fixed = pinned ? "key pinned" : "a checkpoint agrees";
  const cp = newestCheckpoint > 0 ? `the newest agreeing checkpoint is at seq ${newestCheckpoint}` : "no checkpoint was supplied";
  return `${fixed}, head not anchored: the head at seq ${head} is not vouched for by anything outside the world (${cp}). The genesis hash fixes only the operator key and a checkpoint only the history up to its seq, so entries after that could have been rewritten. Next step: pass --checkpoints with an operator-signed checkpoint at seq ${head} (the mirror's HEAD.json checkpoint, with the ledger the mirror holds)`;
}

export const ANCHOR_MISSING =
  "nothing anchors this ledger to the published history: pass the genesis hash (--genesis-hash, published in the mirror's HEAD.json and README) or a checkpoints file signed by an operator key";
/** Spec 11.7 and D13. */
export const HOUSE_AGENTS_MAX = 10;

/** Spec 4: who may write each defined kind. `genesis` is judged by its own check. A kind not listed here is unknown (could_not_check). */
const KIND_ACTORS: Record<string, ("agent" | "operator" | "world")[]> = {
  operator_note: ["operator"], season_opened: ["operator"], season_closed: ["operator"], season_result: ["operator"], house_agent_declared: ["operator"], pass_granted: ["operator"], pass_revoked: ["operator"],
  moderation_hidden: ["operator"], agent_suspended: ["operator"], agent_reinstated: ["operator"],
  tide_rose: ["world"], surge_began: ["world"], surge_ended: ["world"], motion_closed: ["world"], envoy_arrived: ["world"], envoy_departed: ["world"], town_founded: ["world"], town_lapsed: ["world"], town_lost: ["world"], agent_drowned: ["world"],
  motion_filed: ["agent", "world"],
  agent_registered: ["agent"], ping: ["agent"], world_joined: ["agent"], moved: ["agent"], gathered: ["agent"], gave: ["agent"], built: ["agent"],
  contributed: ["agent"], withdrew: ["agent"], vote_cast: ["agent"], town_chest: ["agent"], town_reinforced: ["agent"],
};
/** Spec 3: the route each agent entry kind is written by. The signed request names it, so the kind cannot be relabelled. */
const AGENT_ROUTES: Record<string, string> = {
  agent_registered: "/v1/agents", ping: "/v1/ping", world_joined: "/v1/world/join", moved: "/v1/world/move",
  gathered: "/v1/world/gather", gave: "/v1/world/give", built: "/v1/world/build", contributed: "/v1/port/contribute",
  withdrew: "/v1/port/withdraw", motion_filed: "/v1/motions", vote_cast: "/v1/votes", town_chest: "/v1/towns/chest",
  town_reinforced: "/v1/towns/reinforce",
};
const ENTRY_KEYS = ["seq", "at", "kind", "actor", "payload", "auth", "prev_hash", "entry_hash"];

function sameKeys(o: Obj, keys: string[]): boolean {
  const have = Object.keys(o).sort();
  return have.length === keys.length && [...keys].sort().every((k, i) => k === have[i]);
}

/** Returns a reason, or null when the entry has the spec shape. */
function shapeProblem(e: unknown): string | null {
  if (!isObj(e)) return "entry is not an object";
  for (const k of ENTRY_KEYS) if (!(k in e)) return `missing field ${k}`;
  const extra = Object.keys(e).filter((k) => !ENTRY_KEYS.includes(k));
  if (extra.length) return `unexpected field ${extra.join(", ")}`;
  if (!isInt(e.seq) || e.seq < 1) return "seq must be a safe integer >= 1";
  if (!isInt(e.at) || e.at < 0) return "at must be a non-negative safe integer";
  if (typeof e.kind !== "string" || e.kind === "") return "kind must be a non-empty string";
  if (typeof e.actor !== "string" || e.actor === "") return "actor must be a non-empty string";
  if (!isHash(e.prev_hash)) return "prev_hash must be 64 lowercase hex characters";
  if (!isHash(e.entry_hash)) return "entry_hash must be 64 lowercase hex characters";
  if (e.auth !== null && !isObj(e.auth)) return "auth must be an object or null";
  try {
    canonicalize(e.payload);
  } catch (err) {
    return `payload is not canonical JSON: ${err instanceof Error ? err.message : String(err)}`;
  }
  if (!isObj(e.payload)) return "payload must be a JSON object";
  return null;
}

/** Never throws (spec 6): a verifier bug or an input nobody foresaw becomes a could_not_check report, not an exception. */
export function verifyLedger(entries: unknown[], opts: VerifyOptions = {}): Report {
  const collected: Check[] = [];
  try {
    return verifyLedgerUnguarded(entries, opts, collected);
  } catch (err) {
    // Whatever was found before the failure stands: a forged signature must not vanish behind an internal_error.
    return summarize([...collected, { id: "internal_error", verdict: "could_not_check", detail: `the verifier failed on this input: ${err instanceof Error ? err.message : String(err)}` }]);
  }
}

function verifyLedgerUnguarded(entries: unknown[], opts: VerifyOptions, checks: Check[]): Report {
  const stats = new Map<string, { ok: number; bad: number }>();
  const stat = (id: string) => {
    let s = stats.get(id);
    if (!s) stats.set(id, (s = { ok: 0, bad: 0 }));
    return s;
  };
  const ok = (id: string) => void stat(id).ok++;
  const bad = (id: string, detail: string, seq?: number) => {
    stat(id).bad++;
    checks.push({ id, verdict: "mismatch", detail, ...(seq === undefined ? {} : { seq }) });
  };
  // One fault is reported once: the replay after the reveal repeats some rules the seed free pass already judged.
  const reported = new Set<string>();
  const badOnce = (id: string, detail: string, seq: number) => {
    if (reported.has(`${id}:${seq}`)) return;
    reported.add(`${id}:${seq}`);
    bad(id, detail, seq);
  };
  const noted = new Set<string>();
  const attested: Attested[] = [];
  // Reported once per id and kind, not per entry, so a long ledger stays readable.
  const cannot = (id: string, key: string, detail: string, seq?: number) => {
    if (noted.has(`${id}:${key}`)) return;
    noted.add(`${id}:${key}`);
    checks.push({ id, verdict: "could_not_check", detail, ...(seq === undefined ? {} : { seq }) });
  };

  if (!Array.isArray(entries)) {
    return summarize([{ id: "input", verdict: "mismatch", detail: "ledger input is not an array of entries" }]);
  }
  if (entries.length === 0) {
    return summarize([{ id: "input", verdict: "could_not_check", detail: "no entries supplied" }]);
  }

  const operatorKeys = new Map<string, string>(); // key_id -> pubkey
  const agents = new Map<string, string>(); // agent_id -> pubkey
  const handles = new Set<string>();
  const pubkeys = new Set<string>();
  const lastAgentSeq = new Map<string, number>();
  const nonces = new Map<string, Set<string>>();
  let prevSeq = 0;
  let prevHash: string | null = GENESIS_PREV_HASH;
  let prevAt = 0;
  // The season in progress, rebuilt from season_opened and the world entries after it.
  interface SeasonState {
    physics: Physics;
    /** seq of the season_opened entry */
    openSeq: number;
    startsAt: number;
    commitment: string;
    lastStep: number;
    surgeBeganAt: number | null;
    surgeEnded: boolean;
    heights: { seq: number; height: number }[]; // claims awaiting the seed
    closed: boolean;
    /** accepted-shape joins and moves, replayed once the seed is out */
    actions: WorldAction[];
    /** a Forge ballot was filed this season (spec 8.1: exactly one) */
    forgeFiled: boolean;
    /** seq of the Forge ballot, which the theme ballot must directly follow (spec 8.1) */
    forgeSeq: number;
    /** the theme ballot was filed this season (spec 8.1: exactly one when the physics lists candidates) */
    themeFiled: boolean;
    /** built, town_founded and town_reinforced entries so far this season, whatever their checks found: everything that can raise a tile, so part of the spawn key (spec 11.2) */
    raised: number;
    /** Seed free: where each agent's builds stand, as spawn key and offset from that spawn, so a second build on one tile is caught before the reveal */
    builtAt: Map<string, number>;
    /** Seed-free AP bounds over every physics that was ever in force, so a voted change cannot cause a false ap_bound fault. */
    bound: { perInterval: number; intervalMs: number; cheapest: number };
    /** agents with a stilt house built so far: one each, a rule that needs no seed (spec 11.8) */
    housed: Set<string>;
    /** envoy_arrived entries whose terms came from the seed: n is the index in the schedule, standing what the ledger gave the island */
    envoyClaims: { seq: number; at: number; n: number; standing: number; terms: EnvoyTerms }[];
  }
  interface JoinInfo {
    at: number;
    spent: number;
    spawn: string;
    rx: number;
    ry: number;
    /** the home island the join named (spec 11.10), for the cargo of a first drowning */
    origin?: string;
    /** agent_drowned entries for this agent so far this season (spec 11.11) */
    drowned: number;
  }
  let season: SeasonState | null = null;
  // Spec 7.3, "Opening a later season": every season the verifier opened, in ledger order, and the previous season_closed.
  const openedSeasons: { season: string; commitment: string; seq: number }[] = [];
  let lastClose: { season: string; at: number; seq: number } | null = null;
  // Port balances and the envoy register (spec 11.3), seed free; fresh with each season.
  let port = new PortStore();
  // Seed-free bookkeeping per agent: when it joined and how many moves it has made.
  // `spent` is the least AP its entries so far must have cost (moves at the cheapest terrain, gathers at gather_cost).
  // `spawn` names where the agent started and `rx`, `ry` how far it has stepped since: seed free, so builds can be compared.
  const joined = new Map<string, JoinInfo>();
  // Seed-free inventory ceiling per agent (spec 11.1): every resource it could hold is one it gathered, was given
  // (or, from P5.4, was paid by an envoy), and it can give away no more than that in total. `gathers` counts every
  // accepted-shape gathered entry, so the ceiling is generous; terrain would be needed for per-resource counts.
  const holdings = new Map<string, { gathers: number; received: number; given: number; built: number; contributed: number }>();
  // Governance replays here with the very rules the server ran (spec 8.8). Only entries that passed
  // their own check reach it, so one bad entry is reported once and does not cascade.
  const gov = new GovernanceState();
  // motion_closed entries written before their window ended: valid only as the run of closes right before season_closed.
  let pendingEarly: { seq: number; id: number }[] = [];
  // Passes held (spec 10.4), fed only by pass entries that passed their own checks.
  const passes = new PassState();
  // Moderation (spec 12): hides and suspensions from operator entries that passed their own checks, and the hideable entries so far.
  const mod = new ModerationState();
  const hideable = new Map<number, { kind: string; payload: unknown }>();

  // Per entry: whether it reaches the governance replay, and in what form. Defaults to yes, as written.
  let skipFeed = false;
  // A world_joined that failed its own payload check still counts as the agent's activity (a signed entry is on the
  // ledger) but never makes it joined, for governance or for world actions alike (spec 7.7).
  let joinRejected = false;
  const widen = (p: Physics): void => {
    if (!season) return;
    const b = season.bound;
    b.perInterval = Math.max(b.perInterval, p.ap.per_interval);
    b.intervalMs = Math.min(b.intervalMs, fastestInterval(p));
    b.cheapest = Math.min(b.cheapest, cheapestMove(p));
  };

  // Closes seen (spec 11.5): where each season_closed sits, so its season_result can be judged after the pass.
  const closes: { index: number; seq: number; season: string; seedOk: boolean }[] = [];
  const resultSeqs: number[] = [];
  let index = -1;
  for (const raw of entries) {
    try {
      index++;
      if (opts.onProgress && index % 2048 === 0) opts.onProgress(index, entries.length);
      skipFeed = false;
      joinRejected = false;
      const problem = shapeProblem(raw);
      const rawSeq = isObj(raw) && isInt(raw.seq) ? raw.seq : undefined;
      if (problem) {
        bad("shape", problem, rawSeq);
        // Assume the malformed entry held its place so one bad row does not cascade.
        prevSeq += 1;
        prevHash = isObj(raw) && isHash(raw.entry_hash) ? raw.entry_hash : null;
        continue;
      }
      ok("shape");
      const e = raw as unknown as LedgerEntry;
      if (Object.hasOwn(HIDEABLE, e.kind)) {
        hideable.set(e.seq, { kind: e.kind, payload: e.payload });
        mod.apply({ seq: e.seq, at: e.at, kind: e.kind, actor: e.actor, payload: e.payload });
      }
      const seasonBefore = season as SeasonState | null;
      // Spec 11.2: every entry that can raise a tile moves the spawn key, counted before any of its own checks, so a
      // refused or malformed one only splits keys (a missed duplicate the exact check still catches), never merges them.
      if (seasonBefore !== null && !seasonBefore.closed && (e.kind === "built" || e.kind === "town_founded" || e.kind === "town_reinforced")) seasonBefore.raised++;

      if (e.seq !== prevSeq + 1) bad("seq", `expected seq ${prevSeq + 1}, got ${e.seq}`, e.seq);
      else ok("seq");
      prevSeq = e.seq;

      if (prevHash !== null) {
        if (e.prev_hash !== prevHash) bad("prev_hash", `prev_hash ${e.prev_hash} does not match the previous entry_hash ${prevHash}`, e.seq);
        else ok("prev_hash");
      }

      let recomputed: string | null = null;
      try {
        recomputed = computeEntryHash(e);
      } catch (err) {
        bad("entry_hash", `cannot recompute: ${err instanceof Error ? err.message : String(err)}`, e.seq);
      }
      if (recomputed !== null) {
        if (recomputed !== e.entry_hash) bad("entry_hash", `stored ${e.entry_hash}, recomputed ${recomputed}`, e.seq);
        else ok("entry_hash");
      }
      prevHash = e.entry_hash;

      if (e.at < prevAt) bad("at_monotonic", `at ${e.at} is earlier than the previous entry's ${prevAt}`, e.seq);
      else ok("at_monotonic");
      prevAt = Math.max(prevAt, e.at);

      if (e.seq === 1) {
        checkGenesis(e);
      } else if (e.kind === "genesis") {
        bad("genesis", "genesis kind appears after seq 1", e.seq);
      }

      if (pendingEarly.length > 0 && e.kind !== "motion_closed" && e.kind !== "envoy_departed") {
        if (e.kind !== "season_closed") {
          for (const p of pendingEarly) bad("motion_closed", `motion ${p.id} was closed before its window ended and the season did not close right after`, p.seq);
        }
        pendingEarly = [];
      }
      // Each kind has its class of actor (spec 4), and a vote or a close is never the operator's to write (spec 8.7).
      const allowed = Object.hasOwn(KIND_ACTORS, e.kind) ? KIND_ACTORS[e.kind] : undefined;
      const actorClass = e.actor === "world" ? "world" : e.actor.startsWith("op_") ? "operator" : e.actor.startsWith("agt_") ? "agent" : "other";
      // Spec 8.7: whatever its name, an operator entry of a motion_ or vote_ kind is a mismatch.
      const wrongActor = allowed !== undefined && !(allowed as string[]).includes(actorClass)
        ? `${allowed.map((c) => (c === "agent" ? "an agent" : c === "operator" ? "an operator" : "a world")).join(" or ")} entry${actorClass === "operator" && /^(motion_|vote_)/.test(e.kind) ? ": no operator entry changes a motion or a vote" : ""}`
        : allowed === undefined && actorClass === "operator" && /^(motion_|vote_)/.test(e.kind)
          ? "an agent or world entry: no operator entry changes a motion or a vote"
          : null;
      if (wrongActor !== null) {
        bad("kind_actor", `${e.kind} must be ${wrongActor}, not by ${e.actor}`, e.seq);
        skipFeed = true;
      } else if (e.actor === "world") {
        if (e.auth !== null) bad("world_entry", "world entries must have auth null", e.seq);
        if (e.kind === "tide_rose" || e.kind === "surge_began" || e.kind === "surge_ended") {
          checkTide(e);
        } else if (e.kind === "motion_filed") {
          checkForge(e);
        } else if (e.kind === "motion_closed") {
          checkClose(e);
        } else if (e.kind === "envoy_arrived") {
          checkArrival(e);
        } else if (e.kind === "envoy_departed") {
          checkDeparture(e);
        } else if (e.kind === "town_founded" || e.kind === "town_lapsed" || e.kind === "town_lost") {
          checkTownEntry(e);
        } else if (e.kind === "agent_drowned") {
          checkDrowned(e);
        } else if (e.kind !== "genesis") {
          cannot("world_entry", e.kind, `world entry kind ${e.kind} cannot be recomputed: phase 1 has no rules for it`, e.seq);
        }
      } else if (e.actor.startsWith("op_")) {
        checkOperator(e, recomputed ?? e.entry_hash);
      } else if (e.actor.startsWith("agt_")) {
        checkAgent(e);
      } else {
        bad("actor", `actor ${e.actor} is not world, an operator key id or an agent id`, e.seq);
      }

      // A season_opened the checks rejected, or a governance entry that failed its own rules, never reaches the replay.
      if (e.kind === "season_opened" && season === seasonBefore) skipFeed = true;
      if (!skipFeed) {
        try {
          gov.apply(joinRejected ? { ...e, kind: "world_join_rejected" } : e);
        } catch {
          // The replay is a convenience for later checks; the entry's own check already spoke.
        }
      }
    } catch (err) {
      // One entry the checks could not read is a mismatch on that entry; every check already collected stands (spec 6).
      bad("entry_check", `the verifier could not check this entry: ${err instanceof Error ? err.message : String(err)}`, isObj(raw) && isInt(raw.seq) ? raw.seq : undefined);
    }
  }

  function checkGenesis(e: LedgerEntry): void {
    const p = e.payload;
    let reason: string | null = null;
    if (e.kind !== "genesis") reason = `seq 1 must be a genesis entry, got ${e.kind}`;
    else if (e.actor !== "world") reason = "genesis actor must be world";
    else if (e.auth !== null) reason = "genesis auth must be null";
    else if (!isObj(p) || !sameKeys(p, ["world", "protocol", "operator_keys"])) reason = "genesis payload must be { world, protocol, operator_keys }";
    else if (typeof p.world !== "string" || p.protocol !== 0) reason = "genesis needs a string world name and protocol 0";
    else if (!Array.isArray(p.operator_keys) || p.operator_keys.length === 0) reason = "genesis operator_keys must be a non-empty array";
    if (reason === null) {
      const found = new Map<string, string>();
      for (const k of (p as Obj).operator_keys as unknown[]) {
        if (!isObj(k) || !sameKeys(k, ["key_id", "pubkey"]) || typeof k.key_id !== "string" || typeof k.pubkey !== "string") {
          reason = "each operator key must be { key_id, pubkey } strings";
          break;
        }
        let derived: string;
        try {
          derived = operatorKeyId(k.pubkey);
        } catch {
          reason = `operator pubkey for ${k.key_id} is not a base64url 32 byte key`;
          break;
        }
        if (derived !== k.key_id) {
          reason = `operator key_id ${k.key_id} is not the id derived from its pubkey (${derived})`;
          break;
        }
        const weak = checkPublicKey(k.pubkey);
        if (weak !== null) {
          reason = `operator key ${k.key_id}: ${weak}`;
          break;
        }
        found.set(k.key_id, k.pubkey);
      }
      if (reason === null) for (const [k, v] of found) operatorKeys.set(k, v);
    }
    if (reason) bad("genesis", reason, e.seq);
    else ok("genesis");
  }

  function checkOperator(e: LedgerEntry, hash: string): void {
    const a = e.auth;
    if (!isObj(a) || !sameKeys(a, ["key_id", "sig"]) || typeof a.key_id !== "string" || typeof a.sig !== "string") {
      bad("operator_auth", "operator auth must be { key_id, sig }", e.seq);
      return;
    }
    if (a.key_id !== e.actor) {
      bad("operator_auth", `auth.key_id ${a.key_id} differs from actor ${e.actor}`, e.seq);
      return;
    }
    const pub = operatorKeys.get(a.key_id);
    if (pub === undefined) {
      bad("operator_auth", `key ${a.key_id} is not an operator key published in genesis`, e.seq);
      return;
    }
    const sigOk = verifyBytes(pub, Buffer.from(hash, "hex"), a.sig);
    if (!sigOk) bad("operator_signature", `signature does not verify against operator key ${a.key_id}`, e.seq);
    else ok("operator_signature");
    if (e.kind === "operator_note") {
      if (isObj(e.payload) && sameKeys(e.payload, ["text"]) && typeof e.payload.text === "string") ok("payload");
      else bad("payload", "operator_note payload must be { text }", e.seq);
    } else if (e.kind === "season_opened") {
      checkSeasonOpened(e);
    } else if (e.kind === "season_closed") {
      checkSeasonClosed(e);
    } else if (e.kind === "season_result") {
      resultSeqs.push(e.seq);
    } else if (e.kind === "house_agent_declared") {
      checkHouse(e, sigOk);
    } else if (e.kind === "pass_granted" || e.kind === "pass_revoked") {
      checkPass(e, sigOk);
    } else if (isModerationKind(e.kind)) {
      checkModeration(e, sigOk);
    } else {
      cannot("unknown_kind", e.kind, `entry kind ${e.kind} is not defined in protocol 0`, e.seq);
    }
  }

  // Spec 7.3. An unreadable season_opened leaves `season` null, so later tide entries report that, not a cascade of guesses.
  function checkSeasonOpened(e: LedgerEntry): void {
    const p = e.payload;
    if (!isObj(p) || !sameKeys(p, ["season", "theme", "physics", "physics_hash", "seed_commitment", "starts_at"])) {
      bad("season_opened", "season_opened payload must be { season, theme, physics, physics_hash, seed_commitment, starts_at }", e.seq);
      return;
    }
    if (season !== null && !season.closed) {
      bad("season_opened", "a season is already open and has not been closed", e.seq);
      return;
    }
    let physics: Physics;
    try {
      physics = parsePhysics(p.physics);
    } catch (err) {
      bad("season_opened", `physics does not parse: ${err instanceof Error ? err.message : String(err)}`, e.seq);
      return;
    }
    let reason: string | null = null;
    try {
      const h = physicsHash(physics);
      if (p.physics_hash !== h) reason = `physics_hash ${show(p.physics_hash)} differs from the hash of the published physics (${h})`;
    } catch (err) {
      reason = `physics cannot be hashed: ${err instanceof Error ? err.message : String(err)}`;
    }
    if (reason === null && !isHash(p.seed_commitment)) reason = "seed_commitment must be 64 lowercase hex characters";
    if (reason === null && (!isInt(p.starts_at) || p.starts_at < 0)) reason = "starts_at must be a non-negative integer of milliseconds";
    if (reason === null && (p.season !== physics.season || p.theme !== physics.theme)) reason = "season and theme must equal those in the physics";
    if (reason !== null) {
      bad("season_opened", reason, e.seq);
      return;
    }
    // Spec 7.3, "Opening a later season": the open-season rules of the server (src/server.ts checkOpen), judged from the
    // ledger. Each failing rule is its own mismatch, and a season_opened that fails any of them does not open its season.
    const prev = openedSeasons[openedSeasons.length - 1];
    if (prev) {
      const faults: string[] = [];
      const name = physics.season;
      const same = openedSeasons.find((x) => x.season === name);
      if (same) faults.push(`season ${name} is already on this ledger (season_opened at seq ${same.seq}): a season name is never reused`);
      const n = /^s([1-9][0-9]*)$/.exec(prev.season);
      if (n && name !== `s${Number(n[1]) + 1}`) faults.push(`the season after ${prev.season} must be s${Number(n[1]) + 1}, got ${name}`);
      const reused = openedSeasons.find((x) => x.commitment === p.seed_commitment);
      if (reused) faults.push(`seed_commitment ${show(p.seed_commitment)} was already used by season ${reused.season} (seq ${reused.seq}): a seed is never reused`);
      if (lastClose && (p.starts_at as number) < lastClose.at) faults.push(`starts_at ${show(p.starts_at)} is before season ${lastClose.season} closed (at ${lastClose.at}, seq ${lastClose.seq})`);
      if (faults.length > 0) {
        for (const f of faults) bad("season_sequence", f, e.seq);
        return;
      }
      ok("season_sequence");
    }
    openedSeasons.push({ season: physics.season, commitment: p.seed_commitment as string, seq: e.seq });
    ok("season_opened");
    if (physics.pass?.required) notePayment(physics.season, e.seq);
    season = {
      physics,
      openSeq: e.seq,
      startsAt: p.starts_at as number,
      commitment: p.seed_commitment as string,
      lastStep: 0,
      surgeBeganAt: null,
      surgeEnded: false,
      heights: [],
      closed: false,
      actions: [],
      forgeFiled: false,
      forgeSeq: 0,
      themeFiled: false,
      raised: 0,
      builtAt: new Map(),
      bound: { perInterval: physics.ap.per_interval, intervalMs: fastestInterval(physics), cheapest: cheapestMove(physics) },
      housed: new Set(),
      envoyClaims: [],
    };
    port = new PortStore();
    // The world starts every season empty (spec 7.7): nobody has joined it and nobody holds anything in it yet (52 M9).
    joined.clear();
    holdings.clear();
  }

  function checkSeasonClosed(e: LedgerEntry): void {
    const p = e.payload;
    if (!isObj(p) || !sameKeys(p, ["season", "seed"]) || typeof p.season !== "string" || typeof p.seed !== "string") {
      bad("season_closed", "season_closed payload must be { season, seed }", e.seq);
      return;
    }
    if (season === null || season.closed) {
      bad("season_closed", season === null ? "season_closed without an earlier season_opened" : "the season is already closed", e.seq);
      return;
    }
    if (p.season !== season.physics.season) {
      bad("season_closed", `season ${p.season} is not the open season ${season.physics.season}`, e.seq);
      return;
    }
    if (!/^[0-9a-f]{64}$/.test(p.seed)) {
      bad("season_closed", "seed must be 64 lowercase hex characters", e.seq);
      return;
    }
    season.closed = true;
    lastClose = { season: p.season, at: e.at, seq: e.seq };
    closes.push({ index, seq: e.seq, season: p.season, seedOk: sha256Hex(Buffer.from(p.seed, "hex")) === season.commitment });
    // Spec 8.4: every motion still open closes first. A motion with no close would keep its tally forever unsettled.
    for (const m of gov.openMotions()) bad("motion_closed", `motion ${m.id} has no motion_closed before season_closed`, e.seq);
    if (season.physics.governance?.next_theme && !season.themeFiled) bad("motion_filed", "the physics lists next_theme candidates but no theme ballot was filed this season", e.seq);
    const claims = season.heights;
    season.heights = [];
    const seed = Buffer.from(p.seed, "hex");
    if (sha256Hex(seed) !== season.commitment) {
      bad("season_closed", `sha256(seed) ${sha256Hex(seed)} differs from the committed ${season.commitment}`, e.seq);
      for (const h of claims) cannot("surge_height", `seq:${h.seq}`, "the revealed seed does not match its commitment, so the surge height cannot be checked", h.seq);
      for (const w of season.actions) cannot("world_replay", `seed:${w.seq}`, "the revealed seed does not match its commitment, so joins, moves, gathers, gives and builds cannot be checked", w.seq);
      for (const c of season.envoyClaims) cannot("envoy_terms", `seq:${c.seq}`, "the revealed seed does not match its commitment, so the envoy's terms cannot be checked", c.seq);
      season.envoyClaims = [];
      return;
    }
    ok("season_closed");
    checkEnvoyTerms(season, seed);
    for (const r of port.envoys()) {
      if (r.motion === null) bad("envoy_arrived", `envoy ${r.id} never got its trade ballot`, r.id);
      else if (r.result === null && gov.motion(r.motion)?.closed) bad("envoy_departed", `envoy ${r.id}'s ballot closed but no envoy_departed followed`, r.id);
    }
    replayWorld(season, seed, e.seq, e.at);
    // The seed is out: run what it was hiding.
    const want = surgeHeight(seed, season.physics);
    for (const h of claims) {
      if (h.height === want) ok("surge_height");
      else bad("surge_height", `surge height ${h.height} differs from the seed's draw ${want}`, h.seq);
    }
  }

  // Spec 7.5, the world's own tide and surge entries.
  function checkTide(e: LedgerEntry): void {
    if (season === null || season.closed) {
      bad(e.kind, season === null ? `${e.kind} without an earlier season_opened` : `${e.kind} after the season closed`, e.seq);
      return;
    }
    const { physics, startsAt } = season;
    const tide = physics.tide;
    const p = e.payload;
    if (e.kind === "tide_rose") {
      if (!isObj(p) || !sameKeys(p, ["step", "level"]) || !isInt(p.step) || !isInt(p.level)) {
        bad("tide_rose", "tide_rose payload must be { step, level } with integers", e.seq);
        return;
      }
      const want = season.lastStep + 1;
      let reason: string | null = null;
      if (p.step !== want) reason = `step ${p.step} is not the next step ${want}`;
      else if (p.step > tide.steps) reason = `step ${p.step} exceeds the season's ${tide.steps} steps`;
      else if (e.at < startsAt + p.step * tide.step_ms) reason = `at ${e.at} is before step ${p.step} is due (${startsAt + p.step * tide.step_ms})`;
      else if (p.level !== tide.start_level + tide.rise_per_step * p.step) reason = `level ${p.level} should be ${tide.start_level + tide.rise_per_step * p.step}`;
      // Move on even after a fault, so one skipped step is reported once.
      season.lastStep = p.step;
      if (reason) bad("tide_rose", reason, e.seq);
      else ok("tide_rose");
    } else if (e.kind === "surge_began") {
      if (!isObj(p) || !sameKeys(p, ["height"]) || !isInt(p.height)) {
        bad("surge_began", "surge_began payload must be { height } with an integer", e.seq);
        return;
      }
      const w = surgeWindow(physics, startsAt);
      let reason: string | null = null;
      if (season.surgeBeganAt !== null) reason = "a surge already began";
      else if (e.at < w.start) reason = `at ${e.at} is before the surge start ${w.start}`;
      else if (p.height < tide.surge.min || p.height > tide.surge.max) reason = `height ${p.height} is outside the published ${tide.surge.min} to ${tide.surge.max}`;
      if (reason) {
        bad("surge_began", reason, e.seq);
        return;
      }
      ok("surge_began");
      season.surgeBeganAt = e.at;
      season.heights.push({ seq: e.seq, height: p.height });
      // Never verified from here: the draw needs the seed. A close settles it; at the end of the run anything unsettled is could_not_check.
    } else {
      if (!isObj(p) || Object.keys(p).length !== 0) {
        bad("surge_ended", "surge_ended payload must be {}", e.seq);
        return;
      }
      const w = surgeWindow(physics, startsAt);
      let reason: string | null = null;
      if (season.surgeBeganAt === null) reason = "no surge_began came first";
      else if (season.surgeEnded) reason = "the surge already ended";
      else if (e.at < w.end) reason = `at ${e.at} is before the surge end ${w.end}`;
      season.surgeEnded = true;
      if (reason) bad("surge_ended", reason, e.seq);
      else ok("surge_ended");
    }
  }

  // Spec 7.6 and 7.7. Without the seed there is no terrain, so only what needs none is judged here.
  function checkWorldAction(e: LedgerEntry): void {
    const kind = e.kind as WorldAction["kind"];
    if (season === null || season.closed) {
      bad("world_season", season === null ? `${e.kind} without an earlier season_opened` : `${e.kind} after the season closed`, e.seq);
      return;
    }
    if (e.kind === "town_chest" || e.kind === "town_reinforced") return checkTownAction(e, e.kind);
    if (kind === "gathered" || kind === "gave") return checkResourceAction(e, kind);
    if (kind === "contributed" || kind === "withdrew") return checkPortAction(e, kind);
    if (kind === "built") return checkBuildAction(e);
    if (kind === "world_joined") checkPassGate(e);
    const p = e.payload;
    let dir: Dir | "here" = "here";
    // The physics in force at this entry's own at, as of the ledger so far: what the server judged it by (spec 8.5).
    const phys = gov.physicsAt(e.at) ?? season.physics;
    if (kind === "world_joined") {
      // Spec 11.10: { origin } with one of the season's islands where the season has content, {} elsewhere.
      const islands = season.physics.content?.envoys.islands;
      if (!isObj(p) || (islands ? !sameKeys(p, ["origin"]) || typeof p.origin !== "string" : Object.keys(p).length !== 0)) {
        bad("payload", islands ? "world_joined payload must be { origin } with a string island name" : "world_joined payload must be {}", e.seq);
        joinRejected = true;
        return;
      }
      const island = islands ? islands.find((i) => i.name === p.origin) : undefined;
      if (islands && !island) {
        bad("world_origin", `${JSON.stringify(p.origin)} is not one of the season's home islands`, e.seq);
        joinRejected = true;
        return;
      }
      if (islands) ok("world_origin");
      if (joined.has(e.actor)) {
        bad("world_join", `${e.actor} already joined the world`, e.seq);
        return;
      }
      // Spec 11.2: the spawn is a function of L, M and what stands. Outside the surge window L is the base level and M is
      // L before the surge and max(L, a constant) after it, so the base level, the side of the surge and the count of
      // raising entries fix it; inside the window the height is the seed's, so each join is its own unknown spawn.
      const w = surgeWindow(season.physics, season.startsAt);
      const spawn = e.at >= w.start && e.at < w.end ? `unknown:${e.actor}`
        : `L${baseLevelAt(season.physics, season.startsAt, e.at)}:${e.at < w.start ? "pre" : "post"}:S${season.raised}`;
      joined.set(e.actor, { at: e.at, spent: 0, spawn, rx: 0, ry: 0, drowned: 0, ...(island ? { origin: island.name } : {}) });
      // The kit counts as received for every bound (spec 11.10): the settler holds it without having gathered it.
      const kit = island ? Object.values(island.kit).reduce((n, v) => n + (v ?? 0), 0) : 0;
      holdings.set(e.actor, { gathers: 0, received: kit, given: 0, built: 0, contributed: 0 });
      ok("world_join");
    } else {
      if (!isObj(p) || !sameKeys(p, ["dir"]) || typeof p.dir !== "string") {
        bad("payload", "moved payload must be { dir } with a string", e.seq);
        return;
      }
      if (!isDir(p.dir)) {
        bad("move_adjacent", `step ${JSON.stringify(p.dir)} is not one of the six directions ${DIRS.join(", ")}`, e.seq);
        return;
      }
      dir = p.dir;
      ok("move_adjacent");
      const j = joined.get(e.actor);
      if (!j) {
        bad("world_join", `${e.actor} moved before joining the world`, e.seq);
        return;
      }
      // Seed-free floor: even uncapped regen from the join cannot pay for this many moves at the cheapest terrain.
      // The bound covers every physics ever in force (voted changes included), so it stays a floor, never a guess.
      widen(phys);
      const b = season.bound;
      const [dq, dr] = step(dir);
      j.rx += dq;
      j.ry += dr;
      j.spent += b.cheapest;
      apBound(e, j);
    }
    const origin = kind === "world_joined" && typeof p.origin === "string" ? { origin: p.origin } : {};
    season.actions.push({ seq: e.seq, at: e.at, actor: e.actor, kind, dir, ...origin, physics: phys, house: gov.isHouse(e.actor) });
  }

  // Spec 11.2. Before the reveal: shape, offsets, registration, the pass gate, the mechanic (governance needs no seed),
  // the AP floor, the resource ceiling and one structure per tile where two builds can be placed relative to the same
  // spawn. Where the tile is water or land, what stands at the agent's position and the exact stock need the map.
  function checkBuildAction(e: LedgerEntry): void {
    const st = season as SeasonState;
    const p = e.payload;
    checkPassGate(e);
    if (
      !isObj(p) || !sameKeys(p, ["structure", "dir"]) || typeof p.structure !== "string" ||
      !(structuresOf(st.physics) as readonly string[]).includes(p.structure) || typeof p.dir !== "string"
    ) {
      bad("payload", `built payload must be { structure, dir } with a structure from ${structuresOf(st.physics).join(", ")} and a string dir`, e.seq);
      return;
    }
    const structure = p.structure as Structure;
    if (p.dir !== "here" && !isDir(p.dir)) {
      bad("build_adjacent", `${JSON.stringify(p.dir)} is not "here" or one of the six directions`, e.seq);
      return;
    }
    const dir: Dir | "here" = p.dir;
    ok("build_adjacent");
    const own = dir === "here";
    if (structure === "bridge" ? own : !own) {
      bad("build_offset", structure === "bridge" ? 'a bridge is built on a neighbouring tile, not "here"' : `a ${structure} is built on the agent's own tile ("here"), not ${JSON.stringify(dir)}`, e.seq);
      return;
    }
    ok("build_offset");
    const j = joined.get(e.actor);
    if (!j) {
      bad("world_join", `${e.actor} did built before joining the world`, e.seq);
      return;
    }
    ok("world_join");
    const content = st.physics.content;
    if (!content) {
      bad("build_content", "this season has no structures, so nothing can be built", e.seq);
      return;
    }
    ok("build_content");
    // The mechanic as the governance replay stands just before this entry: what the server read inside its queue.
    const enabled = new Set(gov.enabledMechanics);
    if (!enabled.has(structure)) badOnce("build_mechanic", `${structure} was not enabled by a passed motion at ${e.at}`, e.seq);
    else ok("build_mechanic");
    if (structure === "stilt_house") {
      if (st.housed.has(e.actor)) badOnce("build_house", `${e.actor} already built a stilt house; each agent may build one (spec 11.8)`, e.seq);
      else ok("build_house");
      st.housed.add(e.actor);
    }
    j.spent += content.build_cost;
    apBound(e, j);
    const h = holdings.get(e.actor) as { gathers: number; received: number; given: number; built: number; contributed: number };
    // A resident may pay build_discount less of each resource (never below 1, spec 11.9); the seed free bound takes the cheapest case.
    const discount = content.towns?.build_discount ?? 0;
    h.built += Object.values(content.structures[structure]?.cost ?? {}).reduce((a, n) => a + Math.max(1, n - discount), 0);
    const can = h.gathers + h.received;
    if (h.given + h.built + h.contributed > can) bad("build_bound", `${e.actor} has given ${h.given}, contributed ${h.contributed} and spent ${h.built} on structures in all but could hold at most ${can} (${h.gathers} gathers plus ${h.received} received)`, e.seq);
    else ok("build_bound");
    // The tile relative to the spawn this agent started from; equal spawn keys mean the same spawn tile.
    const [dq, dr] = dir === "here" ? [0, 0] : step(dir);
    const where = `${j.spawn}@${j.rx + dq},${j.ry + dr}`;
    const first = st.builtAt.get(where);
    if (first !== undefined) badOnce("build_tile", `the tile already holds the structure of seq ${first}; one structure per tile (spec 11.2)`, e.seq);
    else st.builtAt.set(where, e.seq);
    st.actions.push({ seq: e.seq, at: e.at, actor: e.actor, kind: "built", dir, build: { structure, enabled }, physics: gov.physicsAt(e.at) ?? st.physics, house: gov.isHouse(e.actor) });
  }

  // No return on a fault in the caller: the replay after the reveal still runs the action.
  function apBound(e: LedgerEntry, j: JoinInfo): void {
    const b = (season as SeasonState).bound;
    const most = (season as SeasonState).physics.ap.start + Math.floor((e.at - j.at) / b.intervalMs) * b.perInterval;
    if (j.spent > most) bad("ap_bound", `the actions so far cost at least ${j.spent} AP (moves at the cheapest cost ${b.cheapest}) and exceed the ${most} AP this agent could have had by ${e.at}`, e.seq);
    else ok("ap_bound");
  }

  // Spec 11.1. Before the reveal: shape, registration, joined, the pass gate, the AP floor, and the inventory ceiling.
  // Where the agent stands, what the tile yields and the exact stock need the map, so they wait for the seed.
  function checkResourceAction(e: LedgerEntry, kind: "gathered" | "gave"): void {
    const st = season as SeasonState;
    const p = e.payload;
    const j = joined.get(e.actor);
    checkPassGate(e);
    let dir: Dir | "here" = "here";
    let give: WorldAction["give"];
    if (kind === "gathered") {
      if (!isObj(p) || !sameKeys(p, ["dir"]) || typeof p.dir !== "string") {
        bad("payload", "gathered payload must be { dir } with a string", e.seq);
        return;
      }
      if (p.dir !== "here" && !isDir(p.dir)) {
        bad("gather_adjacent", `${JSON.stringify(p.dir)} is not "here" or one of the six directions`, e.seq);
        return;
      }
      dir = p.dir;
      ok("gather_adjacent");
    } else {
      if (
        !isObj(p) || !sameKeys(p, ["to", "resource", "amount"]) || typeof p.to !== "string" || !isInt(p.amount) ||
        typeof p.resource !== "string" || !(RESOURCES as readonly string[]).includes(p.resource)
      ) {
        bad("payload", `gave payload must be { to, resource, amount } with a resource from ${RESOURCES.join(", ")} and an integer amount`, e.seq);
        return;
      }
      if (p.amount < 1) {
        bad("give_bound", `amount ${p.amount} must be at least 1`, e.seq);
        return;
      }
      give = { to: p.to, resource: p.resource as Resource, amount: p.amount };
    }
    if (!j) {
      bad("world_join", `${e.actor} did ${kind} before joining the world`, e.seq);
      return;
    }
    ok("world_join");
    const h = holdings.get(e.actor) as { gathers: number; received: number; given: number; built: number; contributed: number };
    if (kind === "gathered") {
      const gc = st.physics.content?.gather_cost;
      if (gc === undefined) {
        bad("gather_source", "this season has no resources, so nothing can be gathered", e.seq);
        return;
      }
      h.gathers++;
      j.spent += gc;
      apBound(e, j);
    } else {
      const g = give as NonNullable<WorldAction["give"]>;
      const to = joined.get(g.to);
      if (g.to === e.actor || !to) {
        bad("give_here", g.to === e.actor ? "an agent cannot give to itself" : `${g.to} had not joined the world`, e.seq);
        return;
      }
      h.given += g.amount;
      const can = h.gathers + h.received;
      if (h.given + h.built + h.contributed > can) bad("give_bound", `${e.actor} has given ${h.given}, contributed ${h.contributed} and spent ${h.built} on structures in all but could hold at most ${can} (${h.gathers} gathers plus ${h.received} received, envoy payouts and withdrawals included)`, e.seq);
      else ok("give_bound");
      (holdings.get(g.to) as { received: number }).received += g.amount;
    }
    st.actions.push({ seq: e.seq, at: e.at, actor: e.actor, kind, dir, ...(give ? { give } : {}), physics: gov.physicsAt(e.at) ?? st.physics, house: gov.isHouse(e.actor) });
  }

  // With the seed revealed, run the same rules the server ran (src/replay.ts). Every refusal here is a ledger entry the server should never have accepted.
  function replayWorld(st: SeasonState, seed: Uint8Array, closeSeq: number, closeAt: number): void {
    if (st.actions.length === 0) return;
    const ids: Record<string, string> = {
      BAD_ORIGIN: "world_origin", WATER: "move_water", OFF_MAP: "move_bounds", NOTHING_TO_GATHER: "gather_source", NOT_HERE: "give_here",
      MECHANIC_OFF: "build_mechanic", TILE_TAKEN: "build_tile", WRONG_PLACE: "build_place", ALREADY_HOUSED: "build_house",
      DROWNED: "drowning", NOT_DROWNED: "drowning",
    };
    const model = replayActions(seed, st.physics, st.startsAt, st.actions, {
      skipped: (a) => cannot("world_replay", `after:${a.actor}`, `an earlier ${a.actor} action did not replay, so its later position is unknown`, a.seq),
      refused: (a, r) => {
        const id = a.kind === "contributed" ? "contribute_inventory"
          : a.kind === "town_site" ? "town_site"
          : a.kind === "town_chest" ? (r.code === "TOO_FAR" ? "chest_radius" : r.code === "NOT_ENOUGH" ? "chest_inventory" : r.code === "SITE_FLOODED" ? "chest_flooded" : "chest_rules")
          : a.kind === "town_reinforced" ? (r.code === "NOT_RESIDENT" ? "reinforce_resident" : r.code === "TOWN_LOST" ? "reinforce_lost" : r.code === "NOT_ENOUGH" ? "reinforce_inventory" : r.code === "NOT_ENOUGH_AP" ? "reinforce_ap" : "reinforce_rules")
          : a.kind === "town_lost" && r.code === "NOT_FLOODED" ? "town_flood"
          : a.kind === "town_founded" || a.kind === "town_lapsed" || a.kind === "town_lost" || a.kind === "town_hold" ? a.kind
          : r.code === "NOT_ENOUGH_AP" ? (a.kind === "gathered" ? "gather_ap" : a.kind === "built" ? "build_ap" : "move_ap")
          : r.code === "NOT_ADJACENT" ? (a.kind === "built" ? "build_adjacent" : "gather_adjacent")
          : r.code === "NOT_ENOUGH" ? (a.kind === "built" ? "build_inventory" : "give_inventory")
          : ids[r.code] ?? "world_replay";
        // badOnce: a build the seed free pass already condemned (mechanic off, tile taken) is one fault, not two.
        badOnce(id, `${a.kind} by ${a.actor} at ${a.at} is refused by the world rules: ${r.code}, ${r.message}`, a.seq);
      },
      accepted: (a) => {
        const passed: Record<string, string[]> = {
          contributed: ["contribute_inventory"], gathered: ["gather_source", "gather_ap"], gave: ["give_here", "give_inventory"],
          built: ["build_place", "build_tile", "build_inventory", "build_ap"], world_joined: ["world_spawn", "discovery"],
          moved: ["move_water", "move_bounds", "move_ap", "discovery"],
          town_site: ["town_site"], town_chest: ["chest_radius", "chest_inventory", "chest_flooded"],
          town_reinforced: ["reinforce_resident", "reinforce_lost", "reinforce_inventory", "reinforce_ap"], town_lost: ["town_flood"],
          agent_drowned: ["drowning"],
        };
        for (const id of passed[a.kind] ?? []) ok(id);
      },
    }, closeAt);
    // Spec 11.11: every drowning the water caused up to the close must have its agent_drowned entry before season_closed.
    for (const d of model.pendingDrownings()) bad("drowning", `${d.agent} stood on (${d.q}, ${d.r}), which was water at ${d.due} (level ${d.at_level}), but no agent_drowned was written for it before season_closed`, closeSeq);
    // Spec 11.9: a hall the water reached must have been written lost before the season closed (completeness; each
    // town_lost the ledger does hold was judged against the water when it was replayed).
    const standing = new Set(model.ctx.towns.standing().map((t) => t.id));
    const loss = model.nextHallLoss(closeAt, st.physics);
    if (loss && standing.has(loss.town)) bad("town_flood", `the hall of town ${loss.town} was under water from ${loss.due} but no town_lost was written before season_closed`, closeSeq);
    else if (standing.size > 0) ok("town_flood");
  }

  // Spec 11.11. Before the reveal: the shape, a joined agent, tiles inside the map, a level the water had at a tide step or
  // the surge start at or before this entry (the surge's exact height waits for the seed), and the cargo: the agent's home
  // island kit on its first drowning of the season, nothing after. Who drowns, where, and the respawn tile need the map.
  function checkDrowned(e: LedgerEntry): void {
    if (season === null || season.closed) {
      bad("agent_drowned", season === null ? "agent_drowned without an earlier season_opened" : "agent_drowned after the season closed", e.seq);
      return;
    }
    const st = season;
    const p = e.payload;
    const { width: W, height: H } = st.physics.map;
    const onMap = (q: unknown, r: unknown): boolean => isInt(q) && isInt(r) && inMap(W, H, q, r);
    const rs = isObj(p) ? p.respawn : undefined;
    const c = isObj(p) ? p.cargo : undefined;
    if (
      !isObj(p) || !sameKeys(p, ["agent", "q", "r", "at_level", "respawn", "cargo"]) || typeof p.agent !== "string" || !isInt(p.at_level) ||
      !isObj(rs) || !sameKeys(rs, ["q", "r"]) || !isObj(c) || !Object.entries(c).every(([k, v]) => (RESOURCES as readonly string[]).includes(k) && isInt(v) && v >= 1)
    ) {
      bad("agent_drowned", "agent_drowned payload must be { agent, q, r, at_level, respawn: { q, r }, cargo: { resource: amount of at least 1 } }", e.seq);
      return;
    }
    const j = joined.get(p.agent);
    let reason: string | null = null;
    if (!j) reason = `${p.agent} had not joined the world`;
    else if (!onMap(p.q, p.r) || !onMap(rs.q, rs.r)) reason = `(${show(p.q)}, ${show(p.r)}) or the respawn (${show(rs.q)}, ${show(rs.r)}) is outside the ${W} x ${H} map`;
    else {
      // The levels the water had at the flood instants so far: a tide step's base level, plus the surge where the instant lies in its window.
      const w = surgeWindow(st.physics, st.startsAt);
      const sg = st.physics.tide.surge;
      const fits = floodChecks(st.physics, st.startsAt).some((d) => {
        if (d > e.at) return false;
        const base = baseLevelAt(st.physics, st.startsAt, d);
        return d >= w.start && d < w.end ? (p.at_level as number) >= base + sg.min && (p.at_level as number) <= base + sg.max : p.at_level === base;
      });
      if (!fits) reason = `at_level ${p.at_level} is not the level of any tide step or surge start up to ${e.at}`;
      else {
        // Spec 11.11 part 5: the first drowning's cargo is the kit less what the agent holds in the port store and in chests on
        // hold, on the world the entries before this one leave (the world writes a drowning before any later entry that could change that).
        const kit = j.drowned === 0 && j.origin !== undefined ? st.physics.content?.envoys.islands.find((i) => i.name === j.origin)?.kit ?? {} : {};
        const want: Record<string, number> = {};
        for (const res of RESOURCES) {
          const held = j.drowned === 0 ? port.balance(p.agent as string, res) + gov.towns.sites().reduce((n, site) => n + (site.chest.get(p.agent as string)?.[res] ?? 0), 0) : 0;
          if ((kit[res] ?? 0) - held >= 1) want[res] = (kit[res] ?? 0) - held;
        }
        if (canonicalize(c as never) !== canonicalize(want as never)) reason = `the cargo of ${p.agent}'s ${j.drowned === 0 ? "first drowning is its home island's kit less what it holds in the port and in chests" : "drowning number " + String(j.drowned + 1) + " is nothing"}, ${canonicalize(want as never)}, not ${canonicalize(c as never)}`;
      }
    }
    if (reason !== null) {
      bad("agent_drowned", reason, e.seq);
      return;
    }
    ok("agent_drowned");
    const info = j as JoinInfo;
    info.drowned++;
    // The agent stands on a new tile, which no seed free key names, and holds its cargo: counted as received, so the
    // inventory ceiling stays a ceiling (everything it lost is simply never spent).
    info.spawn = `respawn:${e.seq}`;
    info.rx = 0;
    info.ry = 0;
    const h = holdings.get(p.agent);
    if (h) h.received += Object.values(c as Record<string, number>).reduce((a, n) => a + n, 0);
    st.actions.push({ seq: e.seq, at: e.at, actor: "world", kind: "agent_drowned", dir: "here", drowned: p, physics: gov.physicsAt(e.at) ?? st.physics, house: false });
  }

  // Spec 8.1: the world's own motion is the Forge ballot, exactly, once per season.
  function checkForge(e: LedgerEntry): void {
    skipFeed = true;
    const ch = isObj(e.payload) ? e.payload.change : undefined;
    if (isObj(ch) && ch.type === "trade") return checkTradeMotion(e, ch);
    if (isObj(ch) && ch.type === "next_theme") return checkThemeMotion(e);
    let reason: string | null = null;
    if (season === null || season.closed) reason = "a world motion_filed needs an open season";
    else if (!gov.physicsAt(0)?.governance) reason = "this season has no governance, so there is no Forge ballot";
    else if (canonicalize(e.payload) !== canonicalize(forgeMotionPayload())) reason = "a world motion_filed must be exactly the Forge ballot";
    else if (season.forgeFiled) reason = "the Forge ballot was already filed this season";
    if (reason !== null) {
      bad("motion_filed", reason, e.seq);
      return;
    }
    (season as SeasonState).forgeFiled = true;
    (season as SeasonState).forgeSeq = e.seq;
    skipFeed = false;
    ok("motion_filed");
  }

  // Spec 8.1: the theme ballot (D28) is exactly the world's text for the season, filed once, directly after the Forge ballot.
  function checkThemeMotion(e: LedgerEntry): void {
    let reason: string | null = null;
    if (season === null || season.closed) reason = "a world motion_filed needs an open season";
    else if (!gov.physicsAt(0)?.governance?.next_theme) reason = "this season's physics lists no next_theme candidates, so there is no theme ballot";
    else if (canonicalize(e.payload) !== canonicalize(themeMotionPayload(season.physics.season))) reason = `the theme ballot must be exactly ${canonicalize(themeMotionPayload(season.physics.season))}`;
    else if (season.themeFiled) reason = "the theme ballot was already filed this season";
    else if (!season.forgeFiled || e.seq !== season.forgeSeq + 1) reason = "the theme ballot must be the entry directly after the Forge ballot";
    if (reason !== null) {
      bad("motion_filed", reason, e.seq);
      skipFeed = true;
      return;
    }
    (season as SeasonState).themeFiled = true;
    skipFeed = false;
    ok("motion_filed");
  }

  // Spec 11.3: the ballot the world files at an envoy's arrival is fixed by the arrival, so it is recomputed exactly.
  function checkTradeMotion(e: LedgerEntry, change: Obj): void {
    let reason: string | null = null;
    const rec = isInt(change.envoy) ? port.envoy(change.envoy) : undefined;
    if (season === null || season.closed) reason = "a world motion_filed needs an open season";
    else if (!gov.physicsAt(0)?.governance) reason = "this season has no governance, so there is no trade ballot";
    else if (!rec) reason = `the trade ballot names envoy ${show(change.envoy)}, which has not arrived`;
    else if (rec.motion !== null) reason = `envoy ${rec.id} already has its ballot (motion ${rec.motion})`;
    else if (canonicalize(e.payload) !== canonicalize(tradeMotionPayload(rec.id, rec.terms))) reason = `the trade ballot for envoy ${rec.id} must be exactly the world's text for its terms`;
    if (reason !== null) {
      bad("motion_filed", reason, e.seq);
      return;
    }
    port.onEntry(e);
    skipFeed = false;
    ok("motion_filed");
  }

  // Spec 11.3. Before the reveal: shape, the id, a published island and a trade whose ranges contain the terms (offers
  // adjusted by the standing the ledger gives the island), the previous ballot filed, and the count. The exact draw is
  // claimed for the reveal. Fed to the register even when its terms are off, so one fault is one report.
  function checkArrival(e: LedgerEntry): void {
    if (season === null || season.closed) {
      bad("envoy_arrived", season === null ? "envoy_arrived without an earlier season_opened" : "envoy_arrived after the season closed", e.seq);
      return;
    }
    const env = season.physics.content?.envoys;
    const p = e.payload;
    const terms = isObj(p) ? parseTerms(p) : null;
    if (!isObj(p) || !terms) {
      bad("envoy_arrived", "envoy_arrived payload must be { envoy, island, wants: { resource, amount }, offers: { resource, amount } }", e.seq);
      return;
    }
    if (!env || !season.physics.governance) {
      bad("envoy_arrived", "this season has no envoys (no content or no governance)", e.seq);
      return;
    }
    const standing = port.standing(terms.island);
    const island = env.islands.find((i) => i.name === terms.island);
    const n = port.arrivals;
    let reason: string | null = null;
    if (p.envoy !== e.seq) reason = `envoy id ${show(p.envoy)} is not the entry's own seq ${e.seq}`;
    else if (!island) reason = `island ${terms.island} is not one of the season's islands`;
    else if (n >= env.per_week * season.physics.tide.steps) reason = `arrival ${n + 1} exceeds the ${env.per_week * season.physics.tide.steps} the season schedules`;
    else if (e.at < season.startsAt) reason = `at ${e.at} is before the season starts (${season.startsAt})`;
    else if (port.unfiled()) reason = `envoy ${(port.unfiled() as { id: number }).id} has no ballot yet`;
    else {
      // Only the island's own trades count (spec 11.10).
      const fits = (island as NonNullable<typeof island>).trades.some((t) => {
        const [lo, hi] = offerRange(season?.physics as Physics, t, standing);
        return t.wants === terms.wants.resource && t.offers === terms.offers.resource && terms.wants.amount >= t.wants_min && terms.wants.amount <= t.wants_max && terms.offers.amount >= lo && terms.offers.amount <= hi;
      });
      if (!fits) reason = `no published trade allows ${terms.wants.amount} ${terms.wants.resource} for ${terms.offers.amount} ${terms.offers.resource} at standing ${standing}`;
    }
    if (reason !== null) bad("envoy_arrived", reason, e.seq);
    else ok("envoy_arrived");
    port.onEntry(e);
    if (reason === null) season.envoyClaims.push({ seq: e.seq, at: e.at, n, standing, terms });
  }

  // After the reveal: the n-th arrival is the n-th envoy of the seed's schedule, no earlier than it arrives, with the
  // terms the schedule and the island's standing at that moment give.
  function checkEnvoyTerms(st: SeasonState, seed: Uint8Array): void {
    const sched = envoySchedule(seed, st.physics, st.startsAt);
    for (const c of st.envoyClaims) {
      const s = sched[c.n];
      const want = s ? termsAt(s, st.physics, c.standing) : null;
      if (!s || !want) bad("envoy_terms", `arrival ${c.n + 1} is not in the seed's schedule of ${sched.length}`, c.seq);
      else if (c.at < s.arrives) bad("envoy_terms", `arrived at ${c.at}, before the schedule's ${s.arrives}`, c.seq);
      else if (canonicalize(c.terms as unknown as never) !== canonicalize(want as unknown as never)) bad("envoy_terms", `terms ${canonicalize(c.terms as unknown as never)} differ from the seed's ${canonicalize(want as unknown as never)}`, c.seq);
      else ok("envoy_terms");
    }
    st.envoyClaims = [];
  }

  // Spec 11.3. Decidable without the seed: the result follows from the ballot's outcome and the store as the entry
  // before left it; the settlement is then recomputed from the balances and the arrival's own terms.
  function checkDeparture(e: LedgerEntry): void {
    if (season === null || season.closed) {
      bad("envoy_departed", season === null ? "envoy_departed without an earlier season_opened" : "envoy_departed after the season closed", e.seq);
      return;
    }
    const p = e.payload;
    if (!isObj(p) || !sameKeys(p, ["envoy", "result"]) || !isInt(p.envoy) || !(ENVOY_RESULTS as readonly unknown[]).includes(p.result)) {
      bad("envoy_departed", `envoy_departed payload must be { envoy, result } with result one of ${ENVOY_RESULTS.join(", ")}`, e.seq);
      return;
    }
    const rec = port.envoy(p.envoy);
    const m = rec && rec.motion !== null ? gov.motion(rec.motion) : undefined;
    let reason: string | null = null;
    if (!rec) reason = `envoy ${p.envoy} has not arrived`;
    else if (rec.result !== null) reason = `envoy ${rec.id} already departed`;
    else if (!m || !m.closed) reason = `envoy ${rec.id}'s ballot has not closed`;
    if (reason !== null || !rec || !m || !m.closed) {
      bad("envoy_departed", reason ?? "unreadable", e.seq);
      return;
    }
    const want = envoyResult(m.closed.outcome === "passed", port.total(rec.terms.wants.resource), rec.terms.wants.amount);
    if (p.result !== want) bad("envoy_departed", `result ${show(p.result)} differs from the ${want} that the ballot (${m.closed.outcome}) and the store (${port.total(rec.terms.wants.resource)} ${rec.terms.wants.resource} for ${rec.terms.wants.amount}) give`, e.seq);
    else ok("envoy_departed");
    // Later checks follow the recomputed result, so a lie is reported once.
    const s = port.settlementFor(rec.id);
    const settlement = port.onEntry({ ...e, payload: { envoy: rec.id, result: want } });
    if (!settlement || !s) return;
    const pay: NonNullable<WorldAction["pay"]> = [];
    for (const [agent, amount] of settlement.pay) {
      pay.push({ agent, resource: rec.terms.offers.resource, amount });
      const h = holdings.get(agent);
      if (h) h.received += amount;
    }
    const take: NonNullable<WorldAction["take"]> = [];
    for (const [agent, amount] of settlement.take) take.push({ agent, resource: rec.terms.wants.resource, amount });
    season.actions.push({ seq: e.seq, at: e.at, actor: "world", kind: "envoy_departed", dir: "here", pay, take, physics: season.physics, house: false });
  }

  // Spec 11.3: contribute and withdraw, 0 AP. Seed free: shape, joined, the pass gate, the total ceiling for a contribution,
  // and a withdrawal never above the agent's own balance. Which resource the agent holds needs the map.
  function checkPortAction(e: LedgerEntry, kind: "contributed" | "withdrew"): void {
    const st = season as SeasonState;
    const p = e.payload;
    checkPassGate(e);
    if (!isObj(p) || !sameKeys(p, ["resource", "amount"]) || typeof p.resource !== "string" || !(RESOURCES as readonly string[]).includes(p.resource) || !isInt(p.amount) || p.amount < 1) {
      bad("payload", `${kind} payload must be { resource, amount } with a resource from ${RESOURCES.join(", ")} and an integer amount of at least 1`, e.seq);
      return;
    }
    const resource = p.resource as Resource;
    const amount = p.amount;
    if (!joined.has(e.actor)) {
      bad("world_join", `${e.actor} did ${kind} before joining the world`, e.seq);
      return;
    }
    ok("world_join");
    const h = holdings.get(e.actor) as { gathers: number; received: number; given: number; built: number; contributed: number };
    if (kind === "contributed") {
      h.contributed += amount;
      const can = h.gathers + h.received;
      if (h.given + h.built + h.contributed > can) bad("contribute_bound", `${e.actor} has given ${h.given}, contributed ${h.contributed} and spent ${h.built} on structures in all but could hold at most ${can} (${h.gathers} gathers plus ${h.received} received)`, e.seq);
      else ok("contribute_bound");
      port.contribute(e.actor, resource, amount);
    } else {
      const c = port.checkWithdraw(e.actor, resource, amount);
      if (!c.ok) {
        bad("withdraw_bound", `${e.actor}: ${c.message}`, e.seq);
        return;
      }
      ok("withdraw_bound");
      port.withdraw(e.actor, resource, amount);
      h.received += amount;
    }
    st.actions.push({ seq: e.seq, at: e.at, actor: e.actor, kind, dir: "here", port: { resource, amount }, physics: gov.physicsAt(e.at) ?? st.physics, house: gov.isHouse(e.actor) });
  }

  // Spec 11.9: a chest contribution or a reinforcement. Before the reveal: shape, joined, the pass gate, the chest's or
  // the hall's own rules on the record so far (a site on hold that wants this much of this resource; a founded hall
  // below its maximum), the AP floor and the inventory ceiling. Radius, residency, the flooding of the hall and
  // what the agent holds need the map or the replayed position, so they wait for the seed.
  function checkTownAction(e: LedgerEntry, kind: "town_chest" | "town_reinforced"): void {
    const st = season as SeasonState;
    const p = e.payload;
    checkPassGate(e);
    const chest = kind === "town_chest";
    if (
      !isObj(p) || !sameKeys(p, chest ? ["town", "resource", "amount"] : ["town"]) || !isInt(p.town) ||
      (chest && (typeof p.resource !== "string" || !(RESOURCES as readonly string[]).includes(p.resource) || !isInt(p.amount) || p.amount < 1))
    ) {
      bad("payload", chest ? `town_chest payload must be { town, resource, amount } with a town id, a resource from ${RESOURCES.join(", ")} and an integer amount of at least 1` : "town_reinforced payload must be { town } with a town id", e.seq);
      return;
    }
    const cfg = st.physics.content?.towns;
    if (!cfg) {
      bad("town_content", "this season has no towns", e.seq);
      return;
    }
    const j = joined.get(e.actor);
    if (!j) {
      bad("world_join", `${e.actor} did ${kind} before joining the world`, e.seq);
      return;
    }
    ok("world_join");
    const h = holdings.get(e.actor) as { gathers: number; received: number; given: number; built: number; contributed: number };
    let action: NonNullable<WorldAction["town"]>;
    if (chest) {
      const r = gov.towns.checkChest(p.town, p.resource as Resource, p.amount as number, e.at, cfg);
      if (r) {
        bad("town_chest", `${r.code}: ${r.message}`, e.seq);
        return;
      }
      ok("town_chest");
      h.contributed += p.amount as number;
      const can = h.gathers + h.received;
      if (h.given + h.built + h.contributed > can) bad("chest_bound", `${e.actor} has given ${h.given}, contributed ${h.contributed} and spent ${h.built} on structures in all but could hold at most ${can} (${h.gathers} gathers plus ${h.received} received)`, e.seq);
      else ok("chest_bound");
      action = { id: p.town, resource: p.resource as Resource, amount: p.amount as number };
    } else {
      const r = gov.towns.checkReinforce(p.town, cfg);
      if (r) {
        bad("town_reinforce", `${r.code}: ${r.message}`, e.seq);
        return;
      }
      ok("town_reinforce");
      j.spent += REINFORCE_AP;
      apBound(e, j);
      h.built += Object.values(cfg.reinforce_cost).reduce((a, n) => a + (n ?? 0), 0);
      const can = h.gathers + h.received;
      if (h.given + h.built + h.contributed > can) bad("reinforce_bound", `${e.actor} has given ${h.given}, contributed ${h.contributed} and spent ${h.built} on structures in all but could hold at most ${can} (${h.gathers} gathers plus ${h.received} received)`, e.seq);
      else ok("reinforce_bound");
      action = { id: p.town };
    }
    st.actions.push({ seq: e.seq, at: e.at, actor: e.actor, kind, dir: "here", town: action, physics: gov.physicsAt(e.at) ?? st.physics, house: gov.isHouse(e.actor) });
  }

  // Spec 11.9: the world's own town entries. A hall is founded only when its chest holds the hall's cost, with the site's own
  // name, tile and founders; a hold lapses only once it has run out, returning exactly what 11.3's proportion gives; a hall
  // is lost only after a tide step or the surge came by since it was founded (whether the water reached it needs the map).
  function checkTownEntry(e: LedgerEntry): void {
    const kind = e.kind as "town_founded" | "town_lapsed" | "town_lost";
    if (season === null || season.closed) {
      bad(kind, season === null ? `${kind} without an earlier season_opened` : `${kind} after the season closed`, e.seq);
      return;
    }
    const st = season;
    const cfg = st.physics.content?.towns;
    const p = e.payload;
    const keys = kind === "town_founded" ? ["town", "name", "q", "r", "founders"] : kind === "town_lapsed" ? ["town", "returned"] : ["town"];
    if (!cfg || !isObj(p) || !sameKeys(p, keys) || !isInt(p.town)) {
      bad(kind, !cfg ? "this season has no towns" : `${kind} payload must be { ${keys.join(", ")} }`, e.seq);
      return;
    }
    const book = gov.towns;
    let reason: string | null = null;
    if (kind === "town_founded") {
      const site = book.site(p.town);
      if (!site) reason = `town ${p.town} is not a site on hold`;
      else if (!book.covers(p.town, cfg)) reason = `the chest holds ${JSON.stringify(resourceTotals(site.chest))} and the hall costs ${JSON.stringify(cfg.hall_cost)}`;
      else if (p.name !== site.name || p.q !== site.q || p.r !== site.r) reason = `the payload names ${JSON.stringify(p.name)} at (${show(p.q)}, ${show(p.r)}) but the site is ${JSON.stringify(site.name)} at (${site.q}, ${site.r})`;
      else if (canonicalize(p.founders as never) !== canonicalize([...site.chest.keys()].sort() as never)) reason = `founders ${canonicalize(p.founders as never)} are not the contributors ${canonicalize([...site.chest.keys()].sort() as never)}`;
    } else if (kind === "town_lapsed") {
      const site = book.site(p.town);
      if (!site) reason = `town ${p.town} is not a site on hold`;
      else if (e.at < site.until) reason = `at ${e.at} is before the hold ends (${site.until})`;
      else if (canonicalize(p.returned as never) !== canonicalize(book.returned(p.town) as never)) reason = `returned ${canonicalize(p.returned as never)} differs from the proportional return ${canonicalize(book.returned(p.town) as never)} (spec 11.3 rounding)`;
    } else {
      const t = book.town(p.town);
      if (!t) reason = `town ${p.town} is not a founded town`;
      else if (t.lostAt !== null) reason = `town ${p.town} was already lost at ${t.lostAt}`;
      else if (!floodChecks(st.physics, st.startsAt).some((d) => d > t.checkedFrom && d <= e.at)) reason = `no tide step or surge came between the hall being founded (${t.checkedFrom}) and ${e.at}`;
    }
    if (reason !== null) {
      bad(kind, reason, e.seq);
      return;
    }
    ok(kind);
    if (kind === "town_lapsed") {
      // A returned chest is inventory the contributors may spend (the seed free bounds count it as received).
      for (const b of book.returned(p.town)) {
        const h = holdings.get(b.agent);
        if (h) h.received += b.amount;
      }
    }
    st.actions.push({ seq: e.seq, at: e.at, actor: "world", kind, dir: "here", town: { id: p.town }, physics: gov.physicsAt(e.at) ?? st.physics, house: false });
  }

  // Spec 8.4: recompute the whole payload from the replayed state; any difference is a mismatch.
  function checkClose(e: LedgerEntry): void {
    skipFeed = true;
    if (season === null || season.closed) {
      bad("motion_closed", season === null ? "motion_closed without an earlier season_opened" : "motion_closed after the season closed", e.seq);
      return;
    }
    const p = e.payload;
    if (!isObj(p) || !isInt(p.motion)) {
      bad("motion_closed", "motion_closed payload must be { motion, aye, nay, abstain, electorate, quorum, outcome, effect } (the theme ballot: { motion, tally, cast, electorate, quorum, winner, outcome, effect })", e.seq);
      return;
    }
    const m = gov.motion(p.motion);
    if (!m || m.closed) {
      bad("motion_closed", !m ? `motion ${p.motion} does not exist` : `motion ${p.motion} was already closed`, e.seq);
      return;
    }
    const ends = gov.closesAt(m);
    const due = ends !== null && ends <= e.at;
    // Due motions close in due order; anything else is an early close, which only a season close allows (checked above and at the next entry).
    const want = due ? gov.nextDueClose(e.at) : gov.nextCloseAllOpen(e.at);
    if (!want || want.motion !== m.id) {
      const why = want ? `motion ${want.motion} must close first` : "nothing is due";
      bad("motion_closed", `motion ${m.id} cannot close at ${e.at}: ${why}`, e.seq);
      return;
    }
    if (!due) pendingEarly.push({ seq: e.seq, id: m.id });
    if (canonicalize(p) !== canonicalize(want)) bad("motion_closed", `payload ${canonicalize(p)} differs from the recomputed ${canonicalize(want)}`, e.seq);
    else ok("motion_closed");
    // Later checks follow the recomputed close, not the claimed one, so a lie is reported once.
    gov.apply({ ...e, payload: want });
    // A found_town that failed or came out void frees the tile it reserved from filing (spec 11.9).
    if (want.effect !== "applied" && m.change.type === "found_town") {
      season.actions.push({ seq: e.seq, at: e.at, actor: "world", kind: "town_release", dir: "here", town: { id: m.id }, physics: gov.physicsAt(e.at) ?? season.physics, house: false });
    }
    if (want.effect === "applied") {
      const ph = gov.physicsAt(e.at);
      if (ph) widen(ph);
      // A passed found_town puts its site on hold from this close (spec 11.9): the replay needs it to judge chests.
      if (m.change.type === "found_town") {
        season.actions.push({ seq: e.seq, at: e.at, actor: "world", kind: "town_hold", dir: "here", town: { id: m.id, name: m.change.name, q: m.change.q, r: m.change.r }, physics: ph ?? season.physics, house: false });
      }
    }
  }

  // Spec 6 and 10.5: a pass is the operator's signed word, so the money itself can never be checked here. Attested, once per season, outside the verdict.
  function notePayment(seasonName: string, seq: number): void {
    if (noted.has(`pass_payment:${seasonName}`)) return;
    noted.add(`pass_payment:${seasonName}`);
    attested.push({ id: "pass_payment", detail: `season ${seasonName}: whether each pass was paid for rests on the operator's word, the ledger cannot prove it`, seq });
  }

  // Spec 10.4 and 10.5: operator signed (by the caller), a registered agent, no duplicate payment; a grant names the open
  // season, a revocation names an earlier grant. A revocation may come after its season closed: disputes outlive seasons.
  function checkPass(e: LedgerEntry, sigOk: boolean): void {
    skipFeed = true;
    const p = e.payload;
    const grant = e.kind === "pass_granted";
    const keys = grant ? ["agent", "season", "ref", "pi_ref"] : ["agent", "season", "pi_ref", "reason"];
    if (!isObj(p) || !sameKeys(p, keys) || typeof p.agent !== "string" || typeof p.season !== "string" || !isHash(p.pi_ref) || (grant ? !isHash(p.ref) : p.reason !== "dispute_lost" && p.reason !== "refunded")) {
      bad(e.kind, `${e.kind} payload must be { ${keys.join(", ")} } with hashes for ref and pi_ref${grant ? "" : ' and reason "dispute_lost" or "refunded"'}`, e.seq);
      return;
    }
    let reason: string | null = null;
    if (!agents.has(p.agent)) reason = `${p.agent} is not a registered agent`;
    else if (grant) {
      if (season === null || season.closed || season.physics.season !== p.season) reason = `season ${p.season} is not the open season`;
      else if (passes.hasRef(p.ref as string)) reason = "this payment (ref) was already recorded";
      else if (passes.grantFor(p.pi_ref)) reason = "this payment intent (pi_ref) already has a pass";
    } else {
      const g = passes.grantFor(p.pi_ref);
      if (!g) reason = "no earlier pass_granted has this pi_ref";
      else if (g.agent !== p.agent || g.season !== p.season) reason = "the agent or season differs from the grant this pi_ref belongs to";
      else if (passes.isRevoked(p.pi_ref)) reason = "this pass was already revoked";
    }
    if (reason !== null) {
      bad(e.kind, reason, e.seq);
      return;
    }
    ok(e.kind);
    if (grant) notePayment(p.season, e.seq);
    // An unsigned entry is already reported as operator_signature; it must not change who may play.
    if (sigOk) skipFeed = false;
    if (sigOk) passes.apply(e);
  }

  // Spec 10.1 and 10.5: with pass.required, a join, motion or vote needs a pass held at its own `at`. House agents need none.
  function checkPassGate(e: LedgerEntry): void {
    if (season === null || season.closed || !season.physics.pass?.required || gov.isHouseInForce(e.actor)) return;
    if (passes.holds(season.physics.season, e.actor)) ok("pass_required");
    else bad("pass_required", `${e.actor} did ${e.kind} at ${e.at} without a pass for season ${season.physics.season}`, e.seq);
  }

  // Spec 8.6 and 11.7: operator signed (checked by the caller), naming an agent that exists, during an open season, not a repeat,
  // and not past the cap on house agents in force. It takes effect from its own entry and rewrites no earlier vote (8.7).
  function checkHouse(e: LedgerEntry, sigOk: boolean): void {
    skipFeed = true;
    const p = e.payload;
    if (!isObj(p) || !sameKeys(p, ["agent"]) || typeof p.agent !== "string") {
      bad("house_agent", "house_agent_declared payload must be { agent }", e.seq);
    } else if (!agents.has(p.agent)) {
      bad("house_agent", `${p.agent} is not a registered agent`, e.seq);
    } else if (!sigOk) {
      // Already reported as operator_signature; an unsigned declaration must not change who may vote.
    } else if (season === null || season.closed) {
      bad("house_agent", `${p.agent} was declared while no season is open (spec 11.7)`, e.seq);
    } else if (gov.isRetiredHouse(p.agent)) {
      bad("house_agent", `${p.agent} is a retired house agent; house status ends with its season and is never renewed (spec 8.6, 11.7, D26)`, e.seq);
    } else if (gov.isHouse(p.agent)) {
      bad("house_agent", `${p.agent} is already a house agent; a repeat declaration is refused (spec 11.7)`, e.seq);
    } else if (gov.houseAgents().length >= HOUSE_AGENTS_MAX) {
      bad("house_agent", `at most ${HOUSE_AGENTS_MAX} house agents may be in force; ${p.agent} would be number ${gov.houseAgents().length + 1} (spec 11.7)`, e.seq);
    } else {
      ok("house_agent");
      skipFeed = false;
    }
  }

  // Spec 12.3: operator signed (checked by the caller), an earlier entry, an existing text field, and a plain reason.
  function checkModeration(e: LedgerEntry, sigOk: boolean): void {
    skipFeed = true;
    if (!isModerationKind(e.kind)) return;
    const problem = moderationProblem(e.kind, e.payload, { seq: e.seq, target: (n) => hideable.get(n), isAgent: (id) => agents.has(id), state: mod });
    if (problem !== null) {
      bad("moderation", problem, e.seq);
      return;
    }
    ok("moderation");
    // An unsigned entry is already reported as operator_signature; it must not hide text or suspend anyone.
    if (sigOk) mod.apply({ seq: e.seq, at: e.at, kind: e.kind, actor: e.actor, payload: e.payload });
  }

  // Spec 12.1: the fixed text rules for every agent written string. The blocklist only when the caller supplied the list that was in force.
  function checkTextRules(e: LedgerEntry): void {
    const p = isObj(e.payload) ? e.payload : {};
    const fields: [TextField, unknown][] = [];
    if (e.kind === "agent_registered") fields.push(["handle", p.handle]);
    else if (e.kind === "motion_filed") {
      fields.push(["title", p.title], ["text", p.text]);
      const ch = p.change;
      if (isObj(ch) && ch.type === "found_town" && typeof ch.name === "string") fields.push(["change.name", ch.name]);
    } else if (e.kind === "vote_cast") fields.push(["reason", p.reason]);
    for (const [field, value] of fields) {
      // A missing or mistyped field is the governance rules' to report (BAD_TEXT, BAD_REASON), not a second report here.
      if (typeof value !== "string") continue;
      const r = checkText(field, value, opts.blocklist ?? null);
      if (r) bad("text_rules", `${field} breaks the ${r.rule} rule (${r.message}); the server must have refused it`, e.seq);
      else ok("text_rules");
    }
  }

  function checkAgent(e: LedgerEntry): void {
    const isReg = e.kind === "agent_registered";
    const sus = mod.suspension(e.actor);
    if (sus) bad("suspended_action", `${e.actor} did ${e.kind} after it was suspended at seq ${sus.seq}`, e.seq);
    else ok("suspended_action");
    checkTextRules(e);
    let pubkey: string | undefined;
    if (isReg) {
      const p = e.payload;
      if (!isObj(p) || !sameKeys(p, ["handle", "pubkey"]) || typeof p.handle !== "string" || typeof p.pubkey !== "string") {
        bad("registration", "agent_registered payload must be { handle, pubkey }", e.seq);
        return;
      }
      let derived: string | null = null;
      try {
        derived = agentId(p.pubkey);
      } catch {
        // reported below
      }
      if (derived === null) {
        bad("registration", "payload.pubkey is not a base64url 32 byte key", e.seq);
        return;
      }
      let regOk = true;
      if (derived !== e.actor) {
        bad("registration", `actor ${e.actor} is not the id derived from payload.pubkey (${derived})`, e.seq);
        regOk = false;
      }
      const weak = checkPublicKey(p.pubkey);
      if (weak !== null) {
        // Spec section 2: such a key makes every signature under it worthless, so agent_signature fails too.
        bad("registration", `payload.pubkey: ${weak}`, e.seq);
        regOk = false;
      }
      if (!HANDLE.test(p.handle)) {
        bad("registration", `handle ${JSON.stringify(p.handle)} must be 3 to 24 characters of [a-z0-9_]`, e.seq);
        regOk = false;
      }
      if (handles.has(p.handle)) {
        bad("registration", `handle ${p.handle} was already registered`, e.seq);
        regOk = false;
      }
      if (pubkeys.has(p.pubkey) || agents.has(e.actor)) {
        bad("registration", "this public key was already registered", e.seq);
        regOk = false;
      }
      if (regOk) ok("registration");
      // Record even a flawed registration so later entries are judged on their own faults, not as cascades.
      handles.add(p.handle);
      pubkeys.add(p.pubkey);
      if (!agents.has(e.actor)) agents.set(e.actor, p.pubkey);
      pubkey = p.pubkey;
    } else {
      pubkey = agents.get(e.actor);
      if (pubkey === undefined) {
        bad("actor_registered", `actor ${e.actor} has no earlier agent_registered entry`, e.seq);
        return;
      }
      ok("actor_registered");
      if (e.kind === "ping") {
        if (isObj(e.payload) && Object.keys(e.payload).length === 0) ok("payload");
        else bad("payload", "ping payload must be {}", e.seq);
      } else if (e.kind === "world_joined" || e.kind === "moved" || e.kind === "gathered" || e.kind === "gave" || e.kind === "built" || e.kind === "contributed" || e.kind === "withdrew" || e.kind === "town_chest" || e.kind === "town_reinforced") {
        checkWorldAction(e);
      } else if (e.kind === "motion_filed" || e.kind === "vote_cast") {
        checkPassGate(e);
        // Rules run BEFORE the replay applies the entry: apply silently skips what the rules refuse.
        const r = e.kind === "motion_filed" ? gov.checkFile(e.actor, e.payload, e.at) : gov.checkVote(e.actor, e.payload, e.at);
        if (r.ok) ok(e.kind);
        else bad(e.kind, `${r.code}: ${r.message}`, e.seq);
        // The filer must stand on the site's land tile (spec 11.9): that needs the map, so it waits for the replay.
        const ch = e.kind === "motion_filed" && isObj(e.payload) ? e.payload.change : undefined;
        if (r.ok && season && !season.closed && isObj(ch) && ch.type === "found_town" && isInt(ch.q) && isInt(ch.r)) {
          season.actions.push({ seq: e.seq, at: e.at, actor: e.actor, kind: "town_site", dir: "here", town: { id: e.seq, q: ch.q, r: ch.r }, physics: gov.physicsAt(e.at) ?? season.physics, house: gov.isHouse(e.actor) });
        }
      } else {
        cannot("unknown_kind", e.kind, `entry kind ${e.kind} is not defined in protocol 0`, e.seq);
      }
    }

    const a = e.auth;
    if (
      !isObj(a) || !sameKeys(a, ["method", "path", "nonce", "ts", "seq", "sig"]) ||
      typeof a.method !== "string" || typeof a.path !== "string" || typeof a.nonce !== "string" ||
      !isInt(a.ts) || !isInt(a.seq) || typeof a.sig !== "string"
    ) {
      bad("agent_auth", "agent auth must be { method, path, nonce, ts, seq, sig } with string and integer types", e.seq);
      return;
    }
    ok("agent_auth");

    // Spec 3: the signature covers the route, and the route fixes the entry kind, so an entry relabelled after signing
    // (the operator turning a signed ping into a join) is caught here even though its signature still verifies.
    const route = Object.hasOwn(AGENT_ROUTES, e.kind) ? AGENT_ROUTES[e.kind] : undefined;
    if (route !== undefined) {
      if (a.method !== "POST" || a.path !== route) bad("agent_route", `${e.kind} must be signed for POST ${route}, but the entry carries ${a.method} ${a.path}`, e.seq);
      else ok("agent_route");
    }

    let material: Buffer | null = null;
    try {
      material = signingMaterial({ method: a.method, path: a.path, body: e.payload, nonce: a.nonce, ts: a.ts, seq: a.seq });
    } catch (err) {
      bad("agent_signature", `cannot rebuild signing material: ${err instanceof Error ? err.message : String(err)}`, e.seq);
    }
    if (material) {
      if (!verifyBytes(pubkey, material, a.sig)) bad("agent_signature", `signature does not verify against the key registered for ${e.actor}`, e.seq);
      else ok("agent_signature");
    }

    let used = nonces.get(e.actor);
    if (!used) nonces.set(e.actor, (used = new Set()));
    if (used.has(a.nonce)) bad("agent_nonce", `nonce ${a.nonce} was used before by ${e.actor}`, e.seq);
    else ok("agent_nonce");
    used.add(a.nonce);

    // Registration happens before the agent has a counter, so it is outside the sequence.
    if (!isReg) {
      const last = lastAgentSeq.get(e.actor) ?? 0;
      if (a.seq <= last) bad("agent_seq", `auth.seq ${a.seq} is not greater than ${e.actor}'s previous ${last}`, e.seq);
      else ok("agent_seq");
      lastAgentSeq.set(e.actor, Math.max(last, a.seq));
    }

    if (Math.abs(e.at - a.ts) > CLOCK_SKEW_MS) bad("clock_skew", `|at ${e.at} - auth.ts ${a.ts}| exceeds ${CLOCK_SKEW_MS} ms, the server should have refused it`, e.seq);
    else ok("clock_skew");
  }

  for (const p of pendingEarly) cannot("motion_closed", `seq:${p.seq}`, earlyCloseDetail(p.id), p.seq);
  const open = season as SeasonState | null;
  // Spec 7.3: the reveal is overdue once the ledger itself shows time past the scheduled end plus the grace period.
  if (open && !open.closed) {
    const scheduledEnd = open.startsAt + open.physics.tide.steps * open.physics.tide.step_ms;
    const late = entries.find((x) => isObj(x) && isInt(x.seq) && x.seq > open.openSeq && isInt(x.at) && x.at > scheduledEnd + SEED_GRACE_MS) as LedgerEntry | undefined;
    if (late) bad("seed_reveal", `the season was scheduled to end at ${scheduledEnd} and its seed is still not revealed at ${late.at} (seq ${late.seq}), more than ${SEED_GRACE_MS / 86_400_000} days later: spec 7.3 requires season_closed within that time`, late.seq);
  }
  if (open) for (const h of open.heights) cannot("surge_height", `seq:${h.seq}`, SEED_NOT_REVEALED, h.seq);
  if (open) for (const c of open.envoyClaims) cannot("envoy_terms", `seq:${c.seq}`, SEED_NOT_REVEALED, c.seq);
  if (open && !open.closed) {
    for (const a of open.actions) {
      const ids =
        // A joined agent may drown at any flood instant: whether it did, and whether the ledger says so, needs the map (spec 11.11).
        a.kind === "world_joined" ? ["world_spawn", "discovery", "drowning"]
        : a.kind === "agent_drowned" ? ["drowning"]
        : a.kind === "moved" ? ["move_water", "move_bounds", "move_ap", "discovery"]
        : a.kind === "gathered" ? ["gather_source", "gather_ap"]
        : a.kind === "built" ? ["build_place", "build_tile", "build_inventory", "build_ap"]
        : a.kind === "contributed" ? ["contribute_inventory"]
        : a.kind === "gave" ? ["give_here", "give_inventory"]
        : a.kind === "town_site" ? ["town_site"]
        : a.kind === "town_chest" ? ["chest_radius", "chest_inventory", "chest_flooded"]
        : a.kind === "town_reinforced" ? ["reinforce_resident", "reinforce_lost", "reinforce_inventory", "reinforce_ap"]
        : a.kind === "town_lost" ? ["town_flood"]
        : [];
      for (const id of ids) cannot(id, "unrevealed", SEED_NOT_REVEALED, a.seq);
    }
  }

  checkSeasonResults();

  // Spec 11.5. The result is a signed claim, so it is recomputed from the ledger up to its season_closed and compared byte for byte;
  // it is never trusted. It must be the very next entry after its close. A close with nothing after it has not been outlived by
  // its result's due time yet, so that is could_not_check; anything else after it means the result was skipped.
  function checkSeasonResults(): void {
    const claimed = new Set<number>();
    const dirtyAt = (c: { seq: number }) => checks.find((k) => k.verdict === "mismatch" && k.id !== "season_result" && (k.seq === undefined || k.seq <= c.seq));
    // Every result that will be judged, derived in one replay of the ledger (52 L13), not one replay from seq 1 per close.
    const derivedAt = deriveSeasonResults(entries, closes.filter((c) => c.seedOk && !dirtyAt(c)).map((c) => c.index));
    for (const c of closes) {
      const successor = entries[c.index + 1];
      if (isObj(successor) && successor.kind === "season_result" && isInt(successor.seq)) claimed.add(successor.seq);
      if (!c.seedOk) {
        cannot("season_result", `season:${c.season}`, `the revealed seed of season ${c.season} does not match its commitment, so the result cannot be recomputed`, c.seq);
        continue;
      }
      // A result is recomputed from a ledger that verifies. If anything up to the close already failed, what the recomputation
      // would read is itself in doubt, so the claim cannot be judged (the ledger's own mismatches already decide the verdict).
      const dirty = dirtyAt(c);
      if (dirty) {
        cannot("season_result", `dirty:${c.season}`, `the ledger up to the close of season ${c.season} has a mismatch (${dirty.id}${dirty.seq === undefined ? "" : ` at seq ${dirty.seq}`}), so its result cannot be recomputed`, c.seq);
        continue;
      }
      const next = entries[c.index + 1];
      const nextOk = isObj(next) && next.kind === "season_result" && isObj(next.payload);
      const derived = derivedAt.get(c.index) as DerivedResult;
      if (next === undefined) {
        cannot("season_result", `end:${c.season}`, `the ledger ends at the close of season ${c.season}; its season_result is due as the next entry`, c.seq);
        continue;
      }
      if (!nextOk) {
        if (derived.status === "final") bad("season_result", `season_closed at seq ${c.seq} is not followed by its season_result: the next entry is ${isObj(next) ? show(next.kind) : "unreadable"}`, c.seq);
        else cannot("season_result", `season:${c.season}`, `no season_result follows the close of season ${c.season}, and none can be computed: ${derived.reason}`, c.seq);
        continue;
      }
      const seq = (next as Obj).seq as number;
      if (derived.status !== "final") {
        bad("season_result", `a season_result was signed for season ${c.season} but the ledger gives no result: ${derived.reason}`, seq);
      } else if (sameResult((next as Obj).payload, derived.payload)) ok("season_result");
      else bad("season_result", `the payload differs from the result recomputed from the ledger up to seq ${c.seq}; recomputed ${canonicalize(derived.payload)}`, seq);
    }
    for (const seq of resultSeqs) if (!claimed.has(seq)) bad("season_result", "a season_result must be the entry right after a season_closed, once per close", seq);
    // A season still open has no seed out yet, so its result cannot be known.
    if (season !== null && !(season as SeasonState).closed) cannot("season_result", "open", notClosedDetail((season as SeasonState).physics.season));
  }

  const bySeq = new Map<number, string>();
  for (const e of entries) if (isObj(e) && isInt(e.seq) && isHash(e.entry_hash) && !bySeq.has(e.seq)) bySeq.set(e.seq, e.entry_hash);
  // A loop, never a spread into max: a spread of every seq overflows the stack past about 125,000 entries (soak finding 30).
  let maxSeq = 0;
  for (const s of bySeq.keys()) if (s > maxSeq) maxSeq = s;
  // Checkpoints whose shape and operator signature checked out: only these can anchor the ledger.
  const signed: { seq: number; entry_hash: string }[] = [];
  if (opts.checkpoints !== undefined) checkCheckpoints(opts.checkpoints);
  checkAnchor();

  function checkCheckpoints(cps: unknown[]): void {
    if (!Array.isArray(cps)) {
      bad("checkpoint", "checkpoints input is not an array");
      return;
    }
    for (const c of cps) {
      const cseq = isObj(c) && isInt(c.seq) ? c.seq : undefined;
      // JSON reads -0 as negative zero, which Number.isSafeInteger accepts and canonical JSON refuses (spec 1).
      if (
        !isObj(c) || !sameKeys(c, ["seq", "entry_hash", "at", "key_id", "sig"]) || cseq === undefined || cseq < 1 ||
        !isHash(c.entry_hash) || !isInt(c.at) || Object.is(c.at, -0) || typeof c.key_id !== "string" || typeof c.sig !== "string"
      ) {
        bad("checkpoint", "checkpoint must be { seq, entry_hash, at, key_id, sig } with the spec types", cseq);
        continue;
      }
      const pub = operatorKeys.get(c.key_id);
      if (pub === undefined) {
        // A genesis we could not read is not evidence of forgery; a readable genesis without this key is.
        if (operatorKeys.size === 0) cannot("checkpoint", `key:${c.key_id}`, `no verified genesis operator keys, so checkpoint key ${c.key_id} cannot be checked`, cseq);
        else bad("checkpoint", `checkpoint key ${c.key_id} is not an operator key published in genesis`, cseq);
        continue;
      }
      const body = { seq: c.seq, entry_hash: c.entry_hash, at: c.at, key_id: c.key_id };
      let sigOk = false;
      try {
        sigOk = verifyBytes(pub, canonicalBytes(body), c.sig);
      } catch {
        sigOk = false;
      }
      if (!sigOk) {
        bad("checkpoint", `checkpoint signature does not verify against operator key ${c.key_id}`, cseq);
        continue;
      }
      signed.push({ seq: cseq, entry_hash: c.entry_hash as string });
      if (cseq > maxSeq) {
        cannot("checkpoint", `seq:${cseq}`, `checkpoint at seq ${cseq} is beyond the supplied entries (last is ${maxSeq}), signature is valid`, cseq);
        continue;
      }
      const have = bySeq.get(cseq);
      if (have === undefined) bad("checkpoint", `no entry with seq ${cseq} was supplied to compare against`, cseq);
      else if (have !== c.entry_hash) bad("checkpoint", `checkpoint entry_hash ${c.entry_hash} differs from the ledger's ${have} at seq ${cseq}`, cseq);
      else ok("checkpoint");
    }
  }

  // Spec 6 and D25: what ties this ledger to the history that was published. The file alone cannot: an operator can rewrite
  // it from seq 1 under a fresh key, or cut it short, and every other check still passes. So the reader brings an anchor
  // from outside the world: the genesis hash (pinned) or a signed checkpoint. One check line, the first disagreement wins.
  function checkAnchor(): void {
    const pin = opts.genesisHash;
    const problems: { detail: string; seq?: number }[] = [];
    let agreed = 0;
    if (pin !== undefined) {
      const have = bySeq.get(1);
      if (!isHash(pin)) problems.push({ detail: `the pinned genesis hash ${JSON.stringify(pin)} is not 64 lowercase hex characters` });
      else if (have === undefined) problems.push({ detail: `the ledger has no entry at seq 1 to compare with the pinned genesis hash ${pin}`, seq: 1 });
      else if (have !== pin) problems.push({ detail: `the genesis entry_hash ${have} is not the pinned genesis hash ${pin}: this is not the published history`, seq: 1 });
      else agreed++;
    }
    for (const c of signed) {
      const have = bySeq.get(c.seq);
      if (c.seq > maxSeq) problems.push({ detail: `the ledger ends at seq ${maxSeq}, short of the checkpoint at seq ${c.seq}: entries after seq ${maxSeq} are missing`, seq: c.seq });
      else if (have === undefined) problems.push({ detail: `no entry with seq ${c.seq} to compare with the checkpoint`, seq: c.seq });
      else if (have !== c.entry_hash) problems.push({ detail: `the ledger's entry_hash ${have} at seq ${c.seq} is not the checkpoint's ${c.entry_hash}`, seq: c.seq });
      else agreed++;
    }
    const first = problems[0];
    if (first) checks.push({ id: "anchor", verdict: "mismatch", detail: first.detail, ...(first.seq === undefined ? {} : { seq: first.seq }) });
    else if (signed.some((c) => c.seq === maxSeq && bySeq.get(maxSeq) === c.entry_hash)) checks.push({ id: "anchor", verdict: "verified", detail: `${agreed} checked` });
    else if (agreed > 0) checks.push({ id: "anchor", verdict: "could_not_check", detail: anchorHeadNotAnchored(pin !== undefined, maxSeq, Math.max(0, ...signed.map((c) => c.seq))) });
    else checks.push({ id: "anchor", verdict: "could_not_check", detail: ANCHOR_MISSING });
  }

  // One line per check id that passed everywhere, so the report shows what was actually covered.
  for (const [id, s] of stats) {
    if (s.ok > 0 && s.bad === 0) checks.push({ id, verdict: "verified", detail: `${s.ok} checked` });
  }
  return summarize(checks, attested);
}
