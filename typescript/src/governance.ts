// Motions, ballots, quorum and the physics in force. Spec: spec/PROTOCOL.md section 8.
// Pure rules, shared by the server and the verifier so the two cannot disagree.
// Nothing here reads a clock or does I/O: every method takes the entry's `at`.
// State is built by feeding ledger entries in order with apply(); apply ignores
// an agent entry that the check methods would have refused, so replaying a
// ledger that contains a bad entry never corrupts the tally. Flagging that bad
// entry is the verifier's job: it calls the check method before apply.

import { inMap } from "./hex.ts";
import { parsePhysics, THEME_MIN_VOTES_DEFAULT, type Governance, type Physics, type Resource } from "./physics.ts";
import { PassState } from "./pass-state.ts";
import { TownBook, type TownRefusal } from "./towns.ts";
import { REASON_MAX, REASON_MIN, TEXT_MAX, TITLE_MAX } from "./textlimits.ts";

export const DAY_MS = 86_400_000;

export { REASON_MAX, REASON_MIN, TEXT_MAX, TITLE_MAX };
export const CHOICES = ["aye", "nay", "abstain"] as const;
export type Choice = (typeof CHOICES)[number];

export type GovCode =
  | "ALREADY_VOTED"
  | "NO_GOVERNANCE"
  | "NO_SEASON"
  | "NOT_IN_WORLD"
  | "HOUSE_AGENT"
  | "TOO_MANY_OPEN"
  | "FILING_LIMIT"
  | "BAD_CHANGE"
  | "BAD_TEXT"
  | "UNKNOWN_MOTION"
  | "NOT_IN_ELECTORATE"
  | "MOTION_CLOSED"
  | "BAD_REASON"
  | "BAD_CHOICE"
  // found_town (spec 11.9)
  | "TOO_CLOSE"
  | "TOWN_LIMIT";

export interface GovRefusal {
  ok: false;
  code: GovCode;
  message: string;
  next: string;
}
export interface GovOk {
  ok: true;
}

const refuse = (code: GovCode, message: string, next: string): GovRefusal => ({ ok: false, code, message, next });

export type Change =
  | { type: "set"; path: string; value: number }
  | { type: "enable"; mechanic: string }
  | { type: "none" }
  | { type: "forge" }
  // Choosing a town's site (spec 11.9). The filer must also stand on (q, r), which the world model checks.
  | { type: "found_town"; name: string; q: number; r: number }
  // Filed by the world for an envoy's arrival (spec 11.3); never by an agent.
  | { type: "trade"; envoy: number }
  // The standing theme ballot of D28 (spec 8.1), filed by the world at season open; never by an agent.
  | { type: "next_theme" };

export interface MotionPayload {
  title: string;
  text: string;
  change: Change;
}

export interface MotionClosedPayload {
  motion: number;
  aye: number;
  nay: number;
  abstain: number;
  electorate: number;
  quorum: number;
  outcome: "passed" | "failed";
  effect: "applied" | "void" | "none";
}

/** The close of the theme ballot (spec 8.4): the count per candidate and the winner. */
export interface ThemeClosedPayload {
  motion: number;
  /** a count for every candidate, listed or not voted for */
  tally: Record<string, number>;
  /** votes cast, which is the sum of the tally */
  cast: number;
  electorate: number;
  /** the physics' min_votes */
  quorum: number;
  winner: string;
  /** "decided" when cast >= quorum; "default" when the first listed candidate won for lack of votes */
  outcome: "decided" | "default";
  effect: "none";
}
export type ClosedPayload = MotionClosedPayload | ThemeClosedPayload;
export const isThemeClose = (c: ClosedPayload): c is ThemeClosedPayload => "winner" in c;

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** Control characters: C0 and C1 and DEL. In text, newline (0x0a) alone is allowed. */
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/;
const CONTROL_EXCEPT_NL = /[\u0000-\u0009\u000b-\u001f\u007f-\u009f]/;

/**
 * Length in Unicode code points, not UTF-16 units: an emoji is one character
 * for the limits, so the spec's "4000 characters" means the same in every
 * language. Bails out early so a huge string is not walked in full.
 */
function codePoints(s: string, limit: number): number {
  if (s.length > limit * 2) return limit + 1;
  let n = 0;
  for (const _ of s) n++;
  return n;
}

function checkString(v: unknown, what: string, min: number, max: number, allowNewline: boolean): string | null {
  if (typeof v !== "string") return `${what} must be a string`;
  if (!v.isWellFormed()) return `${what} contains a lone surrogate (not well-formed Unicode)`;
  if ((allowNewline ? CONTROL_EXCEPT_NL : CONTROL).test(v)) {
    return `${what} contains a control character${allowNewline ? " other than newline" : ""}`;
  }
  const n = codePoints(v, max);
  if (n < min || n > max) return `${what} must be ${min} to ${max} characters (counted as Unicode code points), got ${n > max ? `more than ${max}` : n}`;
  return null;
}

/** The physics with `value` applied at the dotted `path`, in a deep copy. */
export function applySet(physics: Physics, path: string, value: number): Physics {
  const copy = structuredClone(physics) as unknown as Record<string, unknown>;
  const parts = path.split(".");
  let node = copy;
  for (const p of parts.slice(0, -1)) node = node[p] as Record<string, unknown>;
  node[parts[parts.length - 1] as string] = value;
  return copy as unknown as Physics;
}

/** Shared by filing (spec 8.1) and closing (8.4, "no longer valid"): the change against a given physics and enabled set. */
export function validateChange(change: unknown, physics: Physics, enabled: ReadonlySet<string>, towns?: TownBook): GovOk | GovRefusal {
  const gov = physics.governance;
  if (!gov) return refuse("NO_GOVERNANCE", "this season has no governance", "motions are refused in this season");
  if (!isObj(change) || typeof change["type"] !== "string") {
    return refuse("BAD_CHANGE", "change must be an object with a type", 'use { "type": "set" | "enable" | "none" }');
  }
  const keys = (...k: string[]): boolean => Object.keys(change).length === k.length && k.every((x) => x in change);
  switch (change["type"]) {
    case "none":
      if (!keys("type")) return refuse("BAD_CHANGE", 'change of type "none" takes no other fields', 'send { "type": "none" }');
      return { ok: true };
    case "enable": {
      if (!keys("type", "mechanic")) return refuse("BAD_CHANGE", 'change of type "enable" needs exactly { type, mechanic }', 'send { "type": "enable", "mechanic": <name> }');
      const m = change["mechanic"];
      if (typeof m !== "string" || !gov.mechanics.includes(m)) {
        return refuse("BAD_CHANGE", `mechanic ${JSON.stringify(m)} is not in governance.mechanics`, `choose one of: ${gov.mechanics.join(", ") || "(none this season)"}`);
      }
      if (enabled.has(m)) return refuse("BAD_CHANGE", `mechanic ${m} is already enabled`, "choose a mechanic that is still off");
      return { ok: true };
    }
    case "set": {
      if (!keys("type", "path", "value")) return refuse("BAD_CHANGE", 'change of type "set" needs exactly { type, path, value }', 'send { "type": "set", "path": <votable path>, "value": <integer> }');
      const path = change["path"];
      if (typeof path !== "string" || !(gov.votable as string[]).includes(path)) {
        return refuse("BAD_CHANGE", `path ${JSON.stringify(path)} is not votable`, `choose one of: ${gov.votable.join(", ") || "(none this season)"}`);
      }
      const value = change["value"];
      if (!Number.isSafeInteger(value)) return refuse("BAD_CHANGE", `value must be an integer, got ${JSON.stringify(value)}`, "send a whole number");
      try {
        parsePhysics(applySet(physics, path, value as number));
      } catch (e) {
        return refuse("BAD_CHANGE", `the physics would no longer be valid: ${e instanceof Error ? e.message : String(e)}`, "pick a value the physics accepts");
      }
      return { ok: true };
    }
    case "found_town": {
      const cfg = physics.content?.towns;
      if (!cfg) return refuse("BAD_CHANGE", "this season has no towns", 'use "set", "enable" or "none"');
      if (!keys("type", "name", "q", "r")) return refuse("BAD_CHANGE", 'change of type "found_town" needs exactly { type, name, q, r }', 'send { "type": "found_town", "name": <3 to 32 letters, digits, spaces>, "q": <tile q>, "r": <tile r> }');
      const { name, q, r } = change;
      if (typeof name !== "string") return refuse("BAD_CHANGE", "name must be a string", "send a town name of 3 to 32 letters, digits and spaces");
      if (!Number.isSafeInteger(q) || !Number.isSafeInteger(r) || !inMap(physics.map.width, physics.map.height, q as number, r as number)) {
        return refuse("BAD_CHANGE", `(${JSON.stringify(q)}, ${JSON.stringify(r)}) is not a tile of the ${physics.map.width} x ${physics.map.height} map`, "send the axial q and r of the land tile you stand on (GET /v1/world/me)");
      }
      const bad: TownRefusal | null = (towns ?? new TownBook()).checkSite(cfg, name, q as number, r as number);
      return bad ? refuse(bad.code as GovCode, bad.message, bad.next) : { ok: true };
    }
    case "forge":
    case "trade":
    case "next_theme":
      return refuse("BAD_CHANGE", `change type "${change["type"]}" is reserved for the world's own ballots`, 'use "set", "enable", "found_town" or "none"');
    default:
      return refuse("BAD_CHANGE", `unknown change type ${JSON.stringify(change["type"])}`, 'use "set", "enable", "found_town" or "none"');
  }
}

/** Spec 8.1: title, text and change, against the physics in force and the mechanics already enabled. */
export function validateMotionPayload(payload: unknown, physicsInForce: Physics, enabledMechanics: ReadonlySet<string>, towns?: TownBook): GovOk | GovRefusal {
  if (!physicsInForce.governance) return refuse("NO_GOVERNANCE", "this season has no governance", "motions are refused in this season");
  if (!isObj(payload)) return refuse("BAD_TEXT", "body must be an object { title, text, change }", "send { title, text, change }");
  for (const k of Object.keys(payload)) {
    if (!["title", "text", "change"].includes(k)) return refuse("BAD_TEXT", `unknown field ${JSON.stringify(k)}`, "send only title, text and change");
  }
  const t = checkString(payload["title"], "title", 1, TITLE_MAX, false);
  if (t) return refuse("BAD_TEXT", t, "send a title of 1 to 120 characters on one line");
  const x = checkString(payload["text"], "text", 0, TEXT_MAX, true);
  if (x) return refuse("BAD_TEXT", x, "send text of at most 4000 characters, newlines only");
  return validateChange(payload["change"], physicsInForce, enabledMechanics, towns);
}

/** Spec 8.3: choice and reason. The reason follows the same character rules as motion text. */
export function validateVote(payload: unknown, themeIds?: readonly string[]): GovOk | GovRefusal {
  if (!isObj(payload)) return refuse("BAD_CHOICE", "body must be an object { motion, choice, reason }", "send { motion, choice, reason }");
  for (const k of Object.keys(payload)) {
    if (!["motion", "choice", "reason"].includes(k)) return refuse("BAD_CHOICE", `unknown field ${JSON.stringify(k)}`, "send only motion, choice and reason");
  }
  // The theme ballot's choice is a candidate id (spec 8.3); on every other ballot it is aye, nay or abstain.
  const bad = themeChoiceProblem(payload["choice"], themeIds);
  if (bad) return bad;
  const r = checkString(payload["reason"], "reason", REASON_MIN, REASON_MAX, true);
  if (r) return refuse("BAD_REASON", r, "give a reason of 10 to 1000 characters");
  return { ok: true };
}

/** Spec 8.3: the refusal for a choice that is not on the ballot, or null. With `themeIds` the ballot is the theme ballot. */
export function themeChoiceProblem(choice: unknown, themeIds?: readonly string[]): GovRefusal | null {
  if (themeIds) {
    return typeof choice === "string" && themeIds.includes(choice) ? null : refuse("BAD_CHOICE", `choice ${JSON.stringify(choice)} is not a candidate of the theme ballot`, `vote for one of: ${themeIds.join(", ")}`);
  }
  return (CHOICES as readonly unknown[]).includes(choice) ? null : refuse("BAD_CHOICE", `choice must be one of ${CHOICES.join(", ")}`, "vote aye, nay or abstain");
}

/** Spec 8.2. Integer ceil of E * pct / 100, never below quorum_min. Not capped at E (D77): an electorate smaller than quorum_min cannot reach quorum. */
export function quorumFor(electorate: number, gov: Governance, isForge: boolean): number {
  if (isForge) return gov.forge_min_votes;
  const pct = Math.floor((electorate * gov.quorum_pct + 99) / 100);
  return Math.max(gov.quorum_min, pct);
}

/** The world-filed Forge ballot of D1, spec 8.1. */
export function forgeMotionPayload(): MotionPayload {
  return { title: "Turn on code-writing legislation for Season 2", text: "", change: { type: "forge" } };
}

/** The world-filed theme ballot of D28, spec 8.1. `season` is the physics' season name: `s<N>` gives "Season N+1", anything else "the next season". */
export function themeMotionPayload(season: string): MotionPayload {
  const m = /^s([1-9][0-9]*)$/.exec(season);
  return { title: `Choose the theme for ${m ? `Season ${Number(m[1]) + 1}` : "the next season"}`, text: "", change: { type: "next_theme" } };
}

export interface Motion {
  id: number;
  filer: string;
  at: number;
  title: string;
  text: string;
  change: Change;
  forge: boolean;
  /** The theme ballot of D28 (spec 8.1). */
  theme: boolean;
  /** Frozen at filing. Null for the Forge and theme ballots: see electorateSize. */
  electorate: Electorate | null;
  /** Latest vote per agent: aye, nay or abstain, or on the theme ballot (one vote each) a candidate id. */
  votes: Map<string, string>;
  /** How many of `votes` hold each choice, kept as votes are cast, so a reader never walks the votes to count them (D53). */
  counts: Map<string, number>;
  closed: ClosedPayload | null;
}

/**
 * A motion's frozen electorate (spec 8.2): one bit per agent this state has ever indexed, instead of a Set entry per member.
 * Every ordinary motion freezes the agents active in the window before it, so with Sets the cost was motions times active
 * agents, which grew faster than the ledger and was the largest retainer of a soak-sized world (D52). `has`, `size` and
 * iteration answer exactly what the Set did; iteration runs in the order agents were first indexed, and every reader sorts.
 */
export class Electorate implements Iterable<string> {
  readonly #bits: Uint8Array;
  readonly #index: ReadonlyMap<string, number>;
  readonly #names: readonly string[];
  readonly size: number;
  constructor(bits: Uint8Array, size: number, index: ReadonlyMap<string, number>, names: readonly string[]) {
    this.#bits = bits;
    this.size = size;
    this.#index = index;
    this.#names = names;
  }
  has(agent: string): boolean {
    const i = this.#index.get(agent);
    return i !== undefined && i >> 3 < this.#bits.length && ((this.#bits[i >> 3] as number) & (1 << (i & 7))) !== 0;
  }
  *[Symbol.iterator](): Iterator<string> {
    for (let i = 0; i < this.#bits.length * 8; i++) if (((this.#bits[i >> 3] as number) & (1 << (i & 7))) !== 0) yield this.#names[i] as string;
  }
}

/** Which window a motion closes by (D72): the ordinary one, the trade ballot's, the Forge's (vote_ms, never due) or the theme ballot's (never due, always last). */
function closeClass(m: Motion): number {
  return m.theme ? 3 : m.forge ? 2 : m.change.type === "trade" ? 1 : 0;
}

export class GovernanceState {
  #published: Physics | null = null;
  #seasonOpen = false;
  #physics: Physics | null = null;
  #effects: { at: number; change: Change }[] = [];
  // Entry i is the physics after effects 0..i (an enable reuses the previous object), so physicsAt never replays a set (D63).
  // Shared and never mutated: nothing may write to a Physics it was handed.
  #effectPhysics: Physics[] = [];
  // False once an effect lands with an earlier `at` than its predecessor (a broken ledger the verifier may be reading).
  #effectsSorted = true;
  // False once an agent entry lands with an earlier `at` than that agent's previous one; the electorate scan then stays exhaustive.
  #activitySorted = true;
  #enabled = new Set<string>();
  // House agents in force: declared in the open season and not yet retired by its season_closed (spec 8.6, D26).
  #house = new Set<string>();
  // Retired house agents: every house agent a season_closed has retired. Barred for good (spec 8.6, D26).
  #retired = new Set<string>();
  // Agents that have ever filed a motion or cast a vote, in any season: the operator may not declare one a house agent (spec 8.6).
  #acted = new Set<string>();
  #joined = new Set<string>();
  // Passes held, fed by pass_granted and pass_revoked (spec 10.4), for the electorate of a season that requires one (H6).
  #passes = new PassState();
  // Joined agents that are not house agents, or null when #joined or the house sets changed since it was counted.
  #joinedNonHouse: number | null = null;
  // Every agent-entry time, for the activity window (8.2).
  #activity = new Map<string, number[]>();
  // Last agent-entry time per agent, in last-activity order (an agent is deleted and re-inserted on each entry), holding at
  // least every agent whose last entry is >= #recentFrom. Only kept while agent entries arrive in nondecreasing time (D69).
  #recent = new Map<string, number>();
  #recentFrom = -Infinity;
  // False once any agent entry lands earlier than the latest one so far: the order above is then not last-activity order.
  #activityGlobalSorted = true;
  #latestAgentAt = -Infinity;
  // The candidate electorate, live: the joined, non-house agents in #recent (D69). An agent that already has an index is a bit in
  // #live (the same index space the frozen electorates use); one that has none yet waits in #liveFresh and gets its index, in
  // joined order, the first time a filing freezes it. #liveCount counts both.
  #live = new Uint8Array(64);
  #liveBytes = 0;
  #liveFresh = new Set<string>();
  #liveCount = 0;
  // The position of each joined agent in #joined (a Set keeps insertion order), so new indices are assigned in that order.
  #joinSeq = new Map<string, number>();
  #joinCount = 0;
  #filings = new Map<string, number[]>();
  #motions = new Map<number, Motion>();
  // The open motions in filing order (a Map keeps insertion order, and a motion leaves it when it closes), and each filer's
  // count of them, so neither a filing nor a reader walks every motion this season has seen (D72). Reset with the season.
  #open = new Map<number, Motion>();
  #openBy = new Map<string, number>();
  // The same open motions in four queues by close class (ordinary, trade, Forge, theme), each in filing order. Inside a class
  // every motion has the same window, so while filings arrive in (at, id) order the head is the class's first close and a lookup
  // never walks the open motions. `#queueSorted` goes false for a class if a filing ever arrives out of order: that class is then scanned.
  #queues: Motion[][] = [[], [], [], []];
  #queueHead = [0, 0, 0, 0];
  #queueSorted = [true, true, true, true];
  // The motion ids in filing order (ascending: a motion's id is its seq), and per filer, so GET /v1/motions finds a page
  // without walking every motion (D53).
  #motionIds: number[] = [];
  #byFiler = new Map<string, number[]>();
  // A small number per agent, for the electorate bits: never reset, so an index means the same agent for the whole ledger.
  readonly #agentIndex = new Map<string, number>();
  readonly #agentNames: string[] = [];
  /**
   * Sites, chests and halls (spec 11.9), fed by every accepted entry, so that cap and spacing are judged on the same record
   * at filing and at close. It knows no terrain: where agents stand and what floods is the world model's.
   */
  readonly towns = new TownBook();
  /** Test instrumentation: agents examined while freezing electorates, over this state's life (D69). */
  electorateVisits = 0;

  get seasonOpen(): boolean {
    return this.#seasonOpen;
  }
  get enabledMechanics(): ReadonlySet<string> {
    return this.#enabled;
  }
  /** True for a house agent in force and for a retired one: both are house agents for every exclusion (spec 8.6, D26). */
  isHouse(agent: string): boolean {
    return this.#house.has(agent) || this.#retired.has(agent);
  }
  /**
   * Whether the agent counts toward an electorate (spec 8.2): not a house agent, and, in a season that requires a pass, holding
   * one as the ledger stands. A pass lost to a refund or a dispute takes the agent out of every later electorate, so agents that
   * keep themselves active for free cannot raise the quorum of votes they cannot cast (H6).
   */
  #counts(agent: string): boolean {
    if (this.isHouse(agent)) return false;
    const p = this.#published;
    return p?.pass?.required !== true || this.#passes.holds(p.season, agent);
  }
  /** True only for a house agent declared in the open season: the one who needs no pass (spec 10.5). */
  isHouseInForce(agent: string): boolean {
    return this.#house.has(agent);
  }
  /** True for a house agent a season_closed has retired: it can never be declared again or be a citizen (spec 8.6, D26). */
  isRetiredHouse(agent: string): boolean {
    return this.#retired.has(agent);
  }
  /** True once the agent has filed a motion or cast a vote on this ledger; such an agent cannot be declared a house agent (spec 8.6). */
  hasActedInGovernance(agent: string): boolean {
    return this.#acted.has(agent);
  }
  /** The house agents in force now, sorted: the set the cap of 10 counts (spec 11.7). Empty once a season closes. */
  houseAgents(): string[] {
    return [...this.#house].sort();
  }
  /** Every retired house agent, sorted (spec 11.7). */
  retiredHouseAgents(): string[] {
    return [...this.#retired].sort();
  }
  isJoined(agent: string): boolean {
    return this.#joined.has(agent);
  }
  motion(id: number): Motion | undefined {
    return this.#motions.get(id);
  }
  /** The open motions in filing order. The work is the open motions, never every motion filed (D72). */
  openMotions(): Motion[] {
    return [...this.#open.values()];
  }
  /** How many motions `agent` has open: the number checkFile limits (D72). */
  openCount(agent: string): number {
    return this.#openBy.get(agent) ?? 0;
  }
  closedMotions(): Motion[] {
    return [...this.#motions.values()].filter((m) => m.closed !== null);
  }
  /**
   * Up to `limit` motions with id above `after`, in id order, open or closed or both, and only `filer`'s when given; `more` is
   * true when another matches past the page. A binary search finds the start, so the work is the page plus the motions of the
   * other status skipped inside it, never a walk from the first motion (D53).
   */
  motionPage(opts: { after: number; limit: number; status: "open" | "closed" | null; filer: string | null }): { motions: Motion[]; more: boolean } {
    const ids = opts.filer === null ? this.#motionIds : (this.#byFiler.get(opts.filer) ?? []);
    let lo = 0;
    let hi = ids.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if ((ids[mid] as number) <= opts.after) lo = mid + 1;
      else hi = mid;
    }
    const motions: Motion[] = [];
    for (let i = lo; i < ids.length; i++) {
      const m = this.#motions.get(ids[i] as number) as Motion;
      if (opts.status !== null && (opts.status === "open") !== (m.closed === null)) continue;
      if (motions.length === opts.limit) return { motions, more: true };
      motions.push(m);
    }
    return { motions, more: false };
  }
  /** Whether any time in `times` lies in [from, to]. Newest first when every history is sorted, so the old times are never walked (D63). */
  #activeIn(times: number[] | undefined, from: number, to: number): boolean {
    if (!times) return false;
    if (!this.#activitySorted) return times.some((t) => t >= from && t <= to);
    for (let i = times.length - 1; i >= 0; i--) {
      const t = times[i] as number;
      if (t < from) return false; // ascending: everything before is older still
      if (t <= to) return true;
    }
    return false;
  }
  /** The published physics plus every applied effect with at <= t (spec 8.5). Null before a season opens. */
  physicsAt(t: number): Physics | null {
    if (!this.#published) return null;
    // The old rule: fold the effects in ledger order up to the first one with at > t. On a valid ledger `at` never decreases,
    // so that first one is found by bisection; on an out-of-order one (the verifier reads those) scan from the front as before.
    const ef = this.#effects;
    let n = 0;
    if (this.#effectsSorted) {
      let lo = 0, hi = ef.length;
      while (lo < hi) {
        const mid = (lo + hi) >> 1;
        if ((ef[mid] as { at: number }).at > t) hi = mid;
        else lo = mid + 1;
      }
      n = lo;
    } else {
      while (n < ef.length && (ef[n] as { at: number }).at <= t) n++;
    }
    return n === 0 ? this.#published : (this.#effectPhysics[n - 1] as Physics);
  }
  /** How long a motion's ballot stays open: `vote_ms`, or the envoy `ballot_ms` for a trade (spec 11.3). */
  windowOf(m: Motion): number {
    const gov = this.#physics?.governance;
    if (!gov) return 0;
    return m.change.type === "trade" ? (this.#physics?.content?.envoys.ballot_ms ?? gov.vote_ms) : gov.vote_ms;
  }
  /** When the ballot's window ends; null for the Forge and theme ballots, which only the season close ends. */
  closesAt(m: Motion): number | null {
    return m.forge || m.theme || !this.#physics?.governance ? null : m.at + this.windowOf(m);
  }
  /** Size of the electorate: frozen for ordinary motions; the Forge and theme ballots count joined non-house agents now (see the Forge note in apply). */
  electorateSize(m: Motion): number {
    if (m.electorate) return m.electorate.size;
    // Counted once per change of the joined or house sets, not per reader: the theme ballot is on every first page (D53).
    if (this.#joinedNonHouse === null) {
      let n = 0;
      for (const a of this.#joined) if (this.#counts(a)) n++;
      this.#joinedNonHouse = n;
    }
    return this.#joinedNonHouse;
  }
  /** Whether `agent` is in the motion's electorate (spec 8.2): the frozen one, or for the Forge and theme ballots the joined agents now. House agents never are. */
  inElectorate(m: Motion, agent: string): boolean {
    if (!this.#counts(agent)) return false;
    return m.electorate ? m.electorate.has(agent) : this.#joined.has(agent);
  }
  /** The motion's electorate as agent ids, sorted: the frozen one, or for the Forge and theme ballots the joined agents that are not house agents now. */
  electorateIds(m: Motion): string[] {
    const ids = m.electorate ? [...m.electorate] : [...this.#joined].filter((a) => this.#counts(a));
    return ids.sort();
  }
  /** Every house agent, in force or retired: the only agents whose votes a public tally leaves out (spec 8.6). At most a few. */
  houseAgentsEver(): Iterable<string> {
    return [...this.#house, ...this.#retired];
  }

  /** Adds `a` to the live candidate electorate if it is not in it. */
  #liveAdd(a: string): void {
    if (this.#liveFresh.has(a)) return;
    const i = this.#agentIndex.get(a);
    if (i === undefined) {
      this.#liveFresh.add(a);
      this.#liveCount++;
    } else if (this.#setBit(i)) this.#liveCount++;
  }
  /** Removes `a` from it if it is in it. */
  #liveDel(a: string): void {
    if (this.#liveFresh.delete(a)) {
      this.#liveCount--;
      return;
    }
    const i = this.#agentIndex.get(a);
    if (i !== undefined && i >> 3 < this.#liveBytes && ((this.#live[i >> 3] as number) & (1 << (i & 7))) !== 0) {
      this.#live[i >> 3] = (this.#live[i >> 3] as number) & ~(1 << (i & 7));
      this.#liveCount--;
    }
  }
  /** Sets bit `i` of #live; true when it was clear. */
  #setBit(i: number): boolean {
    const byte = i >> 3;
    if (byte >= this.#live.length) {
      const grown = new Uint8Array(Math.max(this.#live.length * 2, byte + 1));
      grown.set(this.#live);
      this.#live = grown;
    }
    if (byte >= this.#liveBytes) this.#liveBytes = byte + 1;
    const was = (this.#live[byte] as number) & (1 << (i & 7));
    this.#live[byte] = (this.#live[byte] as number) | (1 << (i & 7));
    return was === 0;
  }
  #liveClear(): void {
    this.#live.fill(0, 0, this.#liveBytes);
    this.#liveBytes = 0;
    this.#liveFresh.clear();
    this.#liveCount = 0;
  }

  /**
   * The electorate frozen at a filing at `at` (spec 8.2): the joined, non-house agents with an entry in [at - window, at].
   * The old loop asked every joined agent, then every agent active in the window; the live candidate set (D69) makes the
   * freeze a copy of a bitset plus the agents that expired or are indexed for the first time since the last one.
   * It is exact on a ledger whose agent entries never go back in time: an agent's last entry is then its latest, so "some entry
   * in [from, at]" is "last >= from" (and last <= at once `at` is not before any agent entry so far); #recent holds the agents
   * in last-activity order, so the ones older than `from` are the oldest end and are dropped, once each. Anything else (a
   * broken ledger the verifier may read, a world entry earlier than an agent's) takes the old exhaustive walk, which gives
   * the verdict the old code gave. New indices are handed out in joined order, as the old loop did, so the bits are the same bytes.
   */
  #freeze(from: number, at: number): Electorate {
    if (!this.#activitySorted || !this.#activityGlobalSorted || at < this.#latestAgentAt) {
      const members: number[] = [];
      for (const a of this.#joined) {
        this.electorateVisits++;
        if (!this.#counts(a)) continue;
        if (this.#activeIn(this.#activity.get(a), from, at)) members.push(this.#indexOf(a));
      }
      let top = -1;
      for (const i of members) if (i > top) top = i;
      const bits = new Uint8Array((top >> 3) + 1);
      for (const i of members) bits[i >> 3] = (bits[i >> 3] as number) | (1 << (i & 7));
      return new Electorate(bits, members.length, this.#agentIndex, this.#agentNames);
    }
    if (from < this.#recentFrom) {
      // The window reaches back past what #recent still holds (a ballot at an earlier time): rebuild both from the history.
      const all: [string, number][] = [];
      for (const [a, l] of this.#activity) all.push([a, l[l.length - 1] as number]);
      all.sort((x, y) => x[1] - y[1]);
      this.#recent = new Map(all);
      this.#liveClear();
      for (const a of this.#recent.keys()) if (this.#joined.has(a) && this.#counts(a)) this.#liveAdd(a);
    }
    for (const [a, t] of this.#recent) {
      if (t >= from) break;
      this.electorateVisits++;
      this.#recent.delete(a);
      this.#liveDel(a);
    }
    this.#recentFrom = from;
    if (this.#liveFresh.size > 0) {
      const fresh = [...this.#liveFresh];
      if (fresh.length > 1) fresh.sort((x, y) => (this.#joinSeq.get(x) as number) - (this.#joinSeq.get(y) as number));
      this.#liveFresh.clear();
      for (const a of fresh) {
        this.electorateVisits++;
        this.#setBit(this.#indexOf(a));
      }
    }
    let used = this.#liveBytes;
    while (used > 0 && this.#live[used - 1] === 0) used--;
    return new Electorate(this.#live.slice(0, used), this.#liveCount, this.#agentIndex, this.#agentNames);
  }

  #indexOf(agent: string): number {
    let i = this.#agentIndex.get(agent);
    if (i === undefined) {
      i = this.#agentNames.length;
      this.#agentIndex.set(agent, i);
      this.#agentNames.push(agent);
    }
    return i;
  }

  apply(e: { at: number; kind: string; actor: string; seq: number; payload: unknown }): void {
    if ((e.kind === "motion_filed" || e.kind === "vote_cast") && e.actor.startsWith("agt_")) this.#acted.add(e.actor);
    if (e.actor.startsWith("agt_")) {
      const l = this.#activity.get(e.actor);
      if (l) {
        if (e.at < (l[l.length - 1] as number)) this.#activitySorted = false;
        l.push(e.at);
      } else this.#activity.set(e.actor, [e.at]);
      if (e.at < this.#latestAgentAt) this.#activityGlobalSorted = false;
      else this.#latestAgentAt = e.at;
      if (this.#activityGlobalSorted) {
        this.#recent.delete(e.actor);
        this.#recent.set(e.actor, e.at);
        if (this.#joined.has(e.actor) && this.#counts(e.actor)) this.#liveAdd(e.actor);
      }
    }
    const p = isObj(e.payload) ? e.payload : {};
    switch (e.kind) {
      case "season_opened": {
        this.#published = parsePhysics(p["physics"]);
        this.#physics = this.#published;
        this.#seasonOpen = true;
        this.#effects = [];
        this.#effectPhysics = [];
        this.#effectsSorted = true;
        this.#enabled = new Set();
        this.#joined = new Set();
        this.#joinSeq = new Map();
        this.#liveClear();
        this.#joinedNonHouse = null;
        this.#filings = new Map();
        this.#motions = new Map();
        this.#open = new Map();
        this.#openBy = new Map();
        this.#queues = [[], [], [], []];
        this.#queueHead = [0, 0, 0, 0];
        this.#queueSorted = [true, true, true, true];
        this.#motionIds = [];
        this.#byFiler = new Map();
        this.towns.reset();
        break;
      }
      case "season_closed":
        this.#seasonOpen = false;
        // D26: the close retires every house agent in force. No entry records it: the close itself is the record.
        for (const a of this.#house) this.#retired.add(a);
        this.#house = new Set();
        this.#joinedNonHouse = null;
        break;
      case "world_joined":
        if (this.#seasonOpen) {
          if (!this.#joined.has(e.actor)) this.#joinSeq.set(e.actor, this.#joinCount++);
          this.#joined.add(e.actor);
          if (this.#activityGlobalSorted && this.#recent.has(e.actor) && this.#counts(e.actor)) this.#liveAdd(e.actor);
        }
        this.#joinedNonHouse = null;
        break;
      case "pass_granted":
      case "pass_revoked": {
        this.#passes.apply(e);
        const who = p["agent"];
        if (typeof who === "string" && this.#joined.has(who)) {
          // H6: the live candidate set follows the pass, so a revoked agent leaves it and a regranted one returns if it is still active.
          if (this.#counts(who)) {
            if (this.#activityGlobalSorted && this.#recent.has(who)) this.#liveAdd(who);
          } else this.#liveDel(who);
          this.#joinedNonHouse = null;
        }
        break;
      }
      case "house_agent_declared":
        if (typeof p["agent"] === "string" && !this.#retired.has(p["agent"])) {
          this.#house.add(p["agent"]);
          this.#liveDel(p["agent"]);
        }
        this.#joinedNonHouse = null;
        break;
      case "motion_filed": {
        const forge = e.actor === "world" && isObj(p["change"]) && p["change"]["type"] === "forge";
        // The theme ballot (D28) is the world's too, and only a season whose physics lists candidates has one.
        const theme = e.actor === "world" && isObj(p["change"]) && p["change"]["type"] === "next_theme" && this.#physics?.governance?.next_theme !== undefined;
        // A trade ballot (spec 11.3) is the world's, filed with a frozen electorate like any ordinary motion
        // but outside the agents' filing rules: the world has no inventory of open motions or daily quota.
        const trade = e.actor === "world" && isObj(p["change"]) && p["change"]["type"] === "trade" && Number.isSafeInteger(p["change"]["envoy"]) && this.#physics?.content !== undefined;
        if (!forge && !theme && !trade && !this.checkFile(e.actor, p, e.at).ok) return;
        if (!this.#seasonOpen) return;
        const gov = this.#physics?.governance;
        if (!gov) return;
        let electorate: Electorate | null = null;
        if (!forge && !theme) {
          // Frozen now. The filer's own entry is already in #activity, so the filer counts.
          electorate = this.#freeze(e.at - gov.active_window_ms, e.at);
          if (!trade) {
            const f = this.#filings.get(e.actor);
            if (f) f.push(e.at);
            else this.#filings.set(e.actor, [e.at]);
          }
        }
        // Forge and theme ballots: filed straight after season_opened, when nobody has joined, so a
        // frozen electorate would be empty and unvotable. Its electorate is instead every joined
        // non-house agent, evaluated when a vote is cast and when the ballot closes.
        if (p["change"] && (p["change"] as Change).type === "found_town") {
          const c = p["change"] as Extract<Change, { type: "found_town" }>;
          this.towns.reserve(e.seq, c.q, c.r);
        }
        const filed: Motion = {
          id: e.seq, filer: e.actor, at: e.at, title: String(p["title"]), text: String(p["text"]),
          change: p["change"] as Change, forge, theme, electorate, votes: new Map(), counts: new Map(), closed: null,
        };
        this.#motions.set(e.seq, filed);
        this.#open.set(e.seq, filed);
        const cls = closeClass(filed);
        const queue = this.#queues[cls] as Motion[];
        const tail = queue[queue.length - 1];
        if (tail && (tail.at > filed.at || (tail.at === filed.at && tail.id > filed.id))) this.#queueSorted[cls] = false;
        queue.push(filed);
        this.#openBy.set(e.actor, (this.#openBy.get(e.actor) ?? 0) + 1);
        this.#motionIds.push(e.seq);
        const mine = this.#byFiler.get(e.actor);
        if (mine) mine.push(e.seq);
        else this.#byFiler.set(e.actor, [e.seq]);
        break;
      }
      case "vote_cast": {
        if (!this.checkVote(e.actor, p, e.at).ok) return;
        const m = this.#motions.get(p["motion"] as number);
        if (!m) break;
        const was = m.votes.get(e.actor);
        const choice = p["choice"] as string;
        if (was !== undefined) m.counts.set(was, (m.counts.get(was) as number) - 1);
        m.votes.set(e.actor, choice);
        m.counts.set(choice, (m.counts.get(choice) ?? 0) + 1);
        break;
      }
      case "motion_closed": {
        const m = typeof p["motion"] === "number" ? this.#motions.get(p["motion"]) : undefined;
        if (!m || m.closed) return;
        m.closed = p as unknown as ClosedPayload;
        // The one place a motion becomes closed: every ballot, ordinary, Forge, theme or trade, and a season close's, comes through here.
        this.#open.delete(m.id);
        const left = (this.#openBy.get(m.filer) ?? 1) - 1;
        if (left > 0) this.#openBy.set(m.filer, left);
        else this.#openBy.delete(m.filer);
        this.towns.release(m.id);
        if (!isThemeClose(m.closed) && m.closed.effect === "applied") {
          const last = this.#effects[this.#effects.length - 1];
          if (last && e.at < last.at) this.#effectsSorted = false;
          this.#effects.push({ at: e.at, change: m.change });
          if (m.change.type === "set" && this.#physics) this.#physics = applySet(this.#physics, m.change.path, m.change.value);
          this.#effectPhysics.push((this.#physics ?? this.#published) as Physics);
          if (m.change.type === "enable") this.#enabled.add(m.change.mechanic);
          // The site goes on hold from the close (spec 11.9); the motion's id is the town's id.
          const cfg = this.#physics?.content?.towns;
          if (m.change.type === "found_town" && cfg) this.towns.hold(m.id, m.change.name, m.change.q, m.change.r, e.at, cfg);
        }
        break;
      }
      case "town_chest":
      case "town_reinforced":
      case "town_founded":
      case "town_lapsed":
      case "town_lost":
        this.#applyTown(e, p);
        break;
    }
  }

  /** Spec 11.9 entries, judged on the seed free record: an entry the rules would refuse changes nothing here. */
  #applyTown(e: { at: number; kind: string; actor: string; seq: number }, p: Record<string, unknown>): void {
    const cfg = this.#physics?.content?.towns;
    if (!this.#seasonOpen || !cfg || !Number.isSafeInteger(p["town"])) return;
    const id = p["town"] as number;
    const agent = e.actor.startsWith("agt_");
    if (e.kind === "town_chest" && agent) {
      if (!this.#joined.has(e.actor) || typeof p["resource"] !== "string" || !Number.isSafeInteger(p["amount"])) return;
      if (this.towns.checkChest(id, p["resource"] as Resource, p["amount"] as number, e.at, cfg)) return;
      this.towns.contribute(id, e.actor, p["resource"] as Resource, p["amount"] as number, e.at);
    } else if (e.kind === "town_reinforced" && agent) {
      if (this.#joined.has(e.actor) && !this.towns.checkReinforce(id, cfg)) this.towns.reinforce(id, e.at, cfg);
    } else if (e.actor === "world") {
      if (e.kind === "town_founded") {
        if (this.towns.covers(id, cfg)) this.towns.found(id, e.at);
      } else if (e.kind === "town_lapsed") {
        const s = this.towns.site(id);
        if (s && e.at >= s.until) this.towns.lapse(id);
      } else if (this.towns.town(id)) this.towns.lose(id, e.at);
    }
  }

  #gate(agent: string): GovOk | GovRefusal {
    if (!this.#seasonOpen || !this.#physics) return refuse("NO_SEASON", "no season is open", "wait for a season to open");
    if (!this.#physics.governance) return refuse("NO_GOVERNANCE", "this season has no governance", "motions and votes are refused in this season");
    if (this.isHouse(agent)) return refuse("HOUSE_AGENT", this.#retired.has(agent) ? "a retired house agent never files or votes" : "house agents never file or vote", "house agents keep the world alive; they never decide its law, and a retired one never becomes a citizen (D26)");
    return { ok: true };
  }

  /** Spec 8.1 filing rules for an agent at time `at`. */
  checkFile(agent: string, payload: unknown, at: number): GovOk | GovRefusal {
    const g = this.#gate(agent);
    if (!g.ok) return g;
    if (!this.#joined.has(agent)) return refuse("NOT_IN_WORLD", "join the season before filing a motion", "POST /v1/world/join first");
    const gov = (this.#physics as Physics).governance as Governance;
    const open = this.openCount(agent);
    if (open >= gov.max_open_per_agent) {
      return refuse("TOO_MANY_OPEN", `you already have ${open} open motions (limit ${gov.max_open_per_agent})`, "wait for one of your motions to close");
    }
    // The 24 hours before `at`, both ends inclusive, like the activity window.
    const recent = (this.#filings.get(agent) ?? []).filter((t) => t >= at - DAY_MS && t <= at).length;
    if (recent >= gov.filings_per_day) {
      return refuse("FILING_LIMIT", `you filed ${recent} motions in the last 24 hours (limit ${gov.filings_per_day})`, "try again once your oldest filing is more than 24 hours old");
    }
    return validateMotionPayload(payload, this.physicsAt(at) as Physics, this.#enabled, this.towns);
  }

  /** Spec 8.3: eligibility, window and payload of a vote cast at `at`. */
  checkVote(agent: string, payload: unknown, at: number): GovOk | GovRefusal {
    const g = this.#gate(agent);
    if (!g.ok) return g;
    const id = isObj(payload) ? payload["motion"] : undefined;
    const m = typeof id === "number" ? this.#motions.get(id) : undefined;
    if (!m) return refuse("UNKNOWN_MOTION", `no motion ${JSON.stringify(id)}`, "read GET /v1/ledger for motion_filed entries; a motion id is its seq");
    // The Forge and theme ballots run the whole season (D1, D28): only the season close ends them.
    const ends = this.closesAt(m);
    if (m.closed || (ends !== null && at >= ends)) {
      return refuse("MOTION_CLOSED", m.forge || m.theme ? `the ${m.forge ? "Forge" : "theme"} ballot closed with the season` : `motion ${m.id} closed at ${ends}`, "the ballot window is over; file a new motion");
    }
    const member = m.electorate ? m.electorate.has(agent) : this.#joined.has(agent);
    if (!member) {
      return refuse("NOT_IN_ELECTORATE", `you are not in the electorate of motion ${m.id}`, "only agents active in the window before the filing may vote; file your own motion");
    }
    // One vote each on the theme ballot (spec 8.3): a second vote, even for the same candidate, is refused.
    if (m.theme && m.votes.has(agent)) return refuse("ALREADY_VOTED", `you already voted on the theme ballot (motion ${m.id})`, "a theme vote cannot be changed; one agent, one vote");
    return validateVote(payload, m.theme ? this.themeCandidates() : undefined);
  }

  /** The candidate ids of this season's theme ballot, in the listed order (spec 7.1); empty when it has none. */
  themeCandidates(): string[] {
    return (this.#physics?.governance?.next_theme?.candidates ?? []).map((c) => c.id);
  }

  #tally(m: Motion): { aye: number; nay: number; abstain: number } {
    const t = { aye: 0, nay: 0, abstain: 0 };
    // Every vote cast counts: a house declaration takes effect from its own entry and never rewrites an earlier vote (spec 8.7).
    for (const c of m.votes.values()) t[c as Choice]++;
    return t;
  }

  /** Spec 8.4, the theme ballot: a count per candidate, then the winner by plurality, a tie to the candidate listed first, the first listed under min_votes. */
  #themeClose(m: Motion): ThemeClosedPayload {
    const nt = (this.#physics as Physics).governance?.next_theme as NonNullable<Governance["next_theme"]>;
    const tally: Record<string, number> = {};
    for (const c of nt.candidates) tally[c.id] = 0;
    for (const c of m.votes.values()) if (c in tally) tally[c] = (tally[c] as number) + 1;
    const cast = Object.values(tally).reduce((a, b) => a + b, 0);
    const quorum = nt.min_votes ?? THEME_MIN_VOTES_DEFAULT;
    let winner = (nt.candidates[0] as { id: string }).id;
    if (cast >= quorum) {
      for (const c of nt.candidates) if ((tally[c.id] as number) > (tally[winner] as number)) winner = c.id;
    }
    return { motion: m.id, tally, cast, electorate: this.electorateSize(m), quorum, winner, outcome: cast >= quorum ? "decided" : "default", effect: "none" };
  }

  #closePayload(m: Motion, gov: Governance, physics: Physics, enabled: ReadonlySet<string>, towns: TownBook): MotionClosedPayload {
    // The motion's own reservation must not count against itself when it is judged again.
    towns.release(m.id);
    const { aye, nay, abstain } = this.#tally(m);
    const E = this.electorateSize(m);
    const quorum = quorumFor(E, gov, m.forge);
    // Abstentions count toward quorum but never toward the majority.
    const passed = aye + nay + abstain >= quorum && aye > nay;
    let effect: MotionClosedPayload["effect"] = "none";
    if (passed && (m.change.type === "set" || m.change.type === "enable" || m.change.type === "found_town")) {
      effect = validateChange(m.change, physics, enabled, towns).ok ? "applied" : "void";
    }
    return { motion: m.id, aye, nay, abstain, electorate: E, quorum, outcome: passed ? "passed" : "failed", effect };
  }

  /**
   * The order a batch closes in. The Forge ballot has no window of its own; it sorts as if it had vote_ms (it has no effect, so
   * its place changes nothing). The theme ballot (D28) always sorts after every other motion: it is the last close before season_closed.
   */
  #closeOrder = (a: Motion, b: Motion): number => Number(a.theme) - Number(b.theme) || a.at + this.windowOf(a) - (b.at + this.windowOf(b)) || a.id - b.id;

  /** Closes a batch in order, letting each applied effect shape the validity of the next. */
  #closeBatch(ms: Motion[]): ClosedPayload[] {
    if (!this.#physics) return [];
    const gov = this.#physics.governance as Governance;
    let physics = this.#physics;
    const enabled = new Set(this.#enabled);
    // Cap and spacing at close see the sites that earlier closes in this batch put on hold.
    const towns = this.towns.clone();
    ms.sort(this.#closeOrder);
    const out: ClosedPayload[] = [];
    for (const m of ms) {
      if (m.theme) {
        out.push(this.#themeClose(m));
        continue;
      }
      const c = this.#closePayload(m, gov, physics, enabled, towns);
      if (c.effect === "applied") {
        if (m.change.type === "set") physics = applySet(physics, m.change.path, m.change.value);
        if (m.change.type === "enable") enabled.add(m.change.mechanic);
        const cfg = physics.content?.towns;
        if (m.change.type === "found_town" && cfg) towns.hold(m.id, m.change.name, m.change.q, m.change.r, 0, cfg);
      }
      out.push(c);
    }
    return out;
  }

  /** The motion_closed payloads due by t (window end at m.at + vote_ms), by due time then motion id. */
  dueCloses(t: number): ClosedPayload[] {
    if (!this.#physics?.governance || !this.#seasonOpen) return [];
    return this.#closeBatch(this.openMotions().filter((m) => !m.forge && !m.theme && m.at + this.windowOf(m) <= t));
  }

  /**
   * `dueCloses(t)[0]`, computed alone (D72). The first payload of a batch sees the unmodified state, so it is the payload of the
   * first motion in the batch's order judged on its own: one pass finds that motion by the same order, one payload is computed.
   */
  nextDueClose(t: number): ClosedPayload | undefined {
    if (!this.#physics?.governance || !this.#seasonOpen) return undefined;
    return this.#firstClose((m) => !m.forge && !m.theme && m.at + this.windowOf(m) <= t);
  }

  /** `closeAllOpen(t)[0]`, computed alone: the first open motion in the batch's order (D72). */
  nextCloseAllOpen(_t: number): ClosedPayload | undefined {
    return this.#firstClose(() => true);
  }

  #firstClose(want: (m: Motion) => boolean): ClosedPayload | undefined {
    if (!this.#physics) return undefined;
    let first: Motion | undefined;
    const consider = (m: Motion): void => {
      if (want(m) && (first === undefined || this.#closeOrder(m, first) < 0)) first = m;
    };
    for (let c = 0; c < 4; c++) {
      const queue = this.#queues[c] as Motion[];
      let head = this.#queueHead[c] as number;
      while (head < queue.length && (queue[head] as Motion).closed !== null) head++;
      this.#queueHead[c] = head;
      if (this.#queueSorted[c]) {
        // One window per class and filings in (at, id) order: the first open one closes first, and if it is not wanted none after it is.
        if (head < queue.length) consider(queue[head] as Motion);
      } else {
        for (let i = head; i < queue.length; i++) if ((queue[i] as Motion).closed === null) consider(queue[i] as Motion);
      }
    }
    return first === undefined ? undefined : this.#closeBatch([first])[0];
  }

  /** Season close: every open motion, with the votes so far. `_t` is the close time; unused because votes are already at most t. */
  closeAllOpen(_t: number): ClosedPayload[] {
    return this.#closeBatch(this.openMotions());
  }
}
