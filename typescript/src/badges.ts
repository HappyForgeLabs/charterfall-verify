// Badges and the season result, derived from the ledger and never written to it. Spec: spec/PROTOCOL.md 11.4, 11.5, 11.7,
// decisions D4, D6, D13. Pure: the same entries always give the same report, so an outsider can recompute it.
//
// The ledger is assumed to verify (src/verify.ts). This module replays it with the very rules the server and the verifier
// run (GovernanceState, PortStore, PassState, and replayActions over WorldModel) and trusts none of its own arithmetic about
// terrain. What needs the hidden map is `could_not_check` until the season's seed is revealed, never zero.
//
// DEFINITIONS (the reading chosen throughout: count only what spends AP or changes the world; house agents earn nothing).
//  A "countable action" of an agent is a ledger entry that was accepted and is one of: world_joined, moved, gathered,
//  gave, built, contributed, withdrew, town_chest, town_reinforced, a motion_filed that passed the filing rules, or a vote_cast that passed the voting
//  rules AND set or changed that agent's standing vote on the motion. A ping, a refused entry (never in the ledger) and
//  a repeat of the same vote change nothing and earn nothing.
//  Explorer          tiles this agent was the first non-house agent to bring into sight, summed over seasons (needs seed).
//  Builder           structures this agent built that stand at season end, summed over seasons. Structures are permanent
//                    for the season, so this is every build the world rules accept (needs seed).
//  Lawmaker, ballot  motions the agent filed that closed with votes cast (aye + nay + abstain) at or above quorum, i.e.
//                    a real ballot was held. Merely filing does not count: filing costs nothing and is quota-limited.
//  Lawmaker, passed  motions the agent filed that closed with outcome "passed". Always at most the ballot count.
//  Voter             distinct motions the agent cast a counting vote on. Re-votes on the same motion add nothing, so
//                    flip-flopping cannot farm the track.
//  Trader            distinct recipients of the agent's `gave` entries (the giver's act; receiving earns nothing), plus
//                    the number of distinct envoy trades with result "traded" whose settlement took from or paid the agent.
//  Steward           total units the agent gave (`gave`) plus contributed to the port or to a town's chest. Withdrawing earns nothing.
//  Returner          seasons taken part in: the agent held a pass for the season at the end of the ledger (a revoked pass
//                    does not count) or the season needed none, and had countable actions in at least 3 different weeks.
//                    A week is 7 days counted from the season's starts_at (an action before the start is in week 0).
//  Season counter    the Returner count itself (D4).
//  Founding member   held a pass for the first season on the ledger, or that season required none and the agent joined it.
//  Held the line     (Rising Tide) the agent built a sea wall, at or before the last millisecond of the storm surge, on a tile
//                    that is dry with the wall and would be water without it at that instant, and the surge ended in the
//                    ledger (needs seed).
//  First bridge      (Rising Tide) the agent built the first bridge of the season by a non-house agent (needs seed).
//  Kept the town     (any season whose physics has towns, spec 11.9) the agent is a resident, at the season's end, of a town that
//                    stands: its stilt house within the town's radius of the nearest hall, the hall founded, not written
//                    lost, and not under water at the final level, and at least one resident's stilt house dry at that
//                    level too (needs seed).
//  Towns standing    the towns that meet that test, with their residents (needs seed).
//  Land saved        non-water tiles at the final level (the level at the scheduled end, starts_at + steps * step_ms) counting
//                    sea walls and bridges, over non-water tiles at the start level, as numerator, denominator and basis points.
//  Citizens          non-house agents with a countable action in [season_closed.at - 7 days, season_closed.at].

import { DIRS, fromIndex, index, isDir, type Dir } from "./hex.ts";
import { sha256Hex } from "./canonical.ts";
import { levelAt, peakAt, surgeWindow } from "./clock.ts";
import { GovernanceState, isThemeClose } from "./governance.ts";
import { PassState } from "./pass-state.ts";
import { parsePhysics, RESOURCES, structuresOf, type Physics, type Resource, type Structure } from "./physics.ts";
import { envoyResult, PortStore } from "./port.ts";
import { replayActions, type WorldAction } from "./replay.ts";
import { TownBook } from "./towns.ts";
import { classifyTile, type WorldCtx } from "./world.ts";

export const TIER_NAMES = ["Copper", "Iron", "Silver", "Gold", "Obsidian"] as const;
export type TierName = (typeof TIER_NAMES)[number];

const DAY = 86_400_000;
export const WEEK_MS = 7 * DAY;
export const CITIZEN_WINDOW_MS = 7 * DAY;

export type Counted = { status: "counted"; count: number; tier: TierName | null };
/** `at_least` is what the revealed seasons alone give: a floor, never the answer. */
export type NotChecked = { status: "could_not_check"; reason: string; at_least: number };
export type Track = Counted | NotChecked;
export type Flag = { status: "checked"; value: boolean } | { status: "could_not_check"; reason: string };

export const TRACKS = ["explorer", "builder", "lawmaker_ballot", "lawmaker_passed", "voter", "trader", "steward", "returner"] as const;
export type TrackName = (typeof TRACKS)[number];

export interface SeasonBadges {
  season: string;
  theme: string;
  took_part: boolean;
  weeks_active: number;
  /** Rising Tide only */
  held_the_line?: Flag;
  first_bridge?: Flag;
  /** seasons whose physics have towns only (spec 11.9) */
  kept_the_town?: Flag;
}

export interface AgentBadges {
  agent: string;
  handle: string;
  tracks: Record<TrackName, Track>;
  /** D4: how many seasons the identity took part in (the Returner count) */
  season_counter: number;
  founding_member: boolean;
  seasons: SeasonBadges[];
}

export type SeasonResult =
  | {
      season: string;
      theme: string;
      status: "final";
      land_saved: { numerator: number; denominator: number; basis_points: number; start_level: number; final_level: number };
      citizens: { count: number; agents: string[] };
      /** spec 11.9; present when the season's physics have towns */
      towns_standing?: { count: number; towns: { id: number; name: string; q: number; r: number; residents: string[] }[] };
    }
  | { season: string; theme: string; status: "could_not_check"; reason: string };

export interface BadgeReport {
  /** Copper to Obsidian thresholds from the latest season that publishes them; null when none does */
  tiers: number[] | null;
  agents: AgentBadges[];
  house_agents: string[];
  seasons: SeasonResult[];
  /** Entries that were ignored because they could not be read, so a defect is never silent */
  problems: string[];
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const isInt = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v);
const HEX64 = /^[0-9a-f]{64}$/;

export function tierOf(count: number, tiers: readonly number[] | null): TierName | null {
  if (!tiers) return null;
  let t: TierName | null = null;
  for (let i = 0; i < tiers.length && i < TIER_NAMES.length; i++) {
    if (count >= (tiers[i] as number)) t = TIER_NAMES[i] as TierName;
  }
  return t;
}

interface Segment {
  physics: Physics;
  startsAt: number;
  commitment: string;
  actions: WorldAction[];
  joined: Set<string>;
  /**
   * agent -> what report() needs of its countable actions: the weeks it acted in (D68, so the report never rescans the
   * times) and, until the season closes, the times themselves for the Citizens window, which needs the close.
   */
  acting: Map<string, Acting>;
  /** the agents with a countable action in the 7 days up to the close, fixed at the close; null while the season is open */
  recent: string[] | null;
  surgeEnded: boolean;
  closeAt: number | null;
  seed: Uint8Array | null;
  /** why the seed cannot be used, or null once it can */
  seedProblem: string | null;
  /** filled by the replay, when there is one */
  world: SeasonWorld | null;
  worldProblem: string | null;
  /** the house agents (ids joined) the world replay was run for, or null before it ran */
  replayedFor: string | null;
  /** agent -> seq of its last agent_drowned entry this season (spec 11.11): progress at or before it does not count */
  drowned: Map<string, number>;
}

interface Acting {
  weeks: Set<number>;
  times: number[];
}

interface SeasonWorld {
  discoveries: Map<string, number>;
  builds: Map<string, number>;
  held: Set<string>;
  firstBridge: string | null;
  /** residents of a town that stands at the season's end */
  kept: Set<string>;
  result: SeasonResult;
}

/** One piece of badge progress: in which season (index into the segments) and at which entry, so a drowning can void it (spec 11.11). */
interface Mark<T> {
  seg: number;
  seq: number;
  v: T;
}

interface Acc {
  /** the agent id, the one string every kept action of this agent points at (D52), not a copy per entry */
  id: string;
  handle: string;
  /** motions filed: the motion's id is its filing seq; `ballot` met quorum, `passed` passed */
  motions: Mark<{ ballot: boolean; passed: boolean }>[];
  voted: Mark<number>[];
  partners: Mark<string>[];
  envoyTrades: Mark<number>[];
  given: Mark<number>[];
  contributed: Mark<number>[];
  // Kept as the marks arrive (D68), so a report of an agent who was never drowned reads them instead of filtering the lists.
  votedSet: Set<number>;
  partnerSet: Set<string>;
  envoySet: Set<number>;
  givenSum: number;
  contributedSum: number;
  /** a mark at seq 0 or below: the drowning filter treats it differently (it is never after "no drowning"), so use the lists */
  odd: boolean;
}

const NO_WEEKS: ReadonlySet<number> = new Set();

const newAcc = (id: string, handle: string): Acc => ({ id, handle, motions: [], voted: [], partners: [], envoyTrades: [], given: [], contributed: [], votedSet: new Set(), partnerSet: new Set(), envoySet: new Set(), givenSum: 0, contributedSum: 0, odd: false });

/** What one season looked like on the ledger, for publications that replay it themselves (the time-lapse, spec 11.6). */
export interface SeasonTap {
  physics: Physics;
  startsAt: number;
  /** the seed_commitment from season_opened */
  commitment: string;
  /** the revealed seed, or null while it is still hidden (or does not match its commitment) */
  seed: Uint8Array | null;
  closeAt: number | null;
  actions: readonly WorldAction[];
}

export function computeBadges(entries: readonly unknown[], tap?: (s: SeasonTap) => void): BadgeReport {
  const replay = badgeReplay();
  for (const raw of entries) replay.feed(raw);
  return replay.report(tap);
}

/** computeBadges, one entry at a time: `report()` is what computeBadges gives for the entries fed so far. */
export interface BadgeReplay {
  feed(raw: unknown): void;
  report(tap?: (s: SeasonTap) => void): BadgeReport;
  /**
   * What `report()` would list for an agent registered after the entries fed so far that has done nothing yet: no
   * badges, zero progress, with the seasons and their could_not_check reasons as the last `report()` saw them. Call it
   * after `report()`. Replays nothing.
   */
  starting(agent: string, handle: string): AgentBadges;
}

/** computeBadges, plus the starting view of an agent that registered after these entries (BadgeReplay.starting). */
export function computeBadgesWithStart(entries: readonly unknown[]): { report: BadgeReport; starting: (agent: string, handle: string) => AgentBadges } {
  const replay = badgeReplay();
  for (const raw of entries) replay.feed(raw);
  const report = replay.report();
  return { report, starting: (agent, handle) => replay.starting(agent, handle) };
}

/**
 * The replay behind computeBadges, fed in order. `report()` may be called after any entry and changes nothing the next
 * feed reads, so a caller that needs the report at several points (the result of every season close, spec 11.5) replays
 * the ledger once instead of once per point. A closed season's terrain replay is kept and redone only when the set of
 * house agents has grown since, the one later fact it reads.
 */
export function badgeReplay(): BadgeReplay {
  const problems: string[] = [];
  const gov = new GovernanceState();
  const passes = new PassState();
  let port = new PortStore();
  const registered = new Map<string, Acc>();
  const segs: Segment[] = [];
  let cur: Segment | null = null;

  const open = (): Segment | null => (cur && cur.closeAt === null ? cur : null);
  // The index of the season an entry belongs to (the last one opened), or -1 before any.
  const segIndex = (): number => segs.length - 1;
  const count = (seg: Segment, agent: string, at: number): void => {
    const week = Math.max(0, Math.floor((at - seg.startsAt) / WEEK_MS));
    const l = seg.acting.get(agent);
    if (l) {
      l.times.push(at);
      l.weeks.add(week);
    } else seg.acting.set(agent, { weeks: new Set([week]), times: [at] });
  };
  // Marks of badge progress, with what a report of a never drowned agent reads (D68).
  const markDistinct = <T>(acc: Acc, list: Mark<T>[], set: Set<T>, m: Mark<T>): void => {
    list.push(m);
    set.add(m.v);
    if (m.seq <= 0) acc.odd = true;
  };
  const markSum = (acc: Acc, list: Mark<number>[], m: Mark<number>, which: "givenSum" | "contributedSum"): void => {
    list.push(m);
    acc[which] += m.v;
    if (m.seq <= 0) acc.odd = true;
  };

  // Motions live in `gov` only for the season in progress, so each season's are read off just before it is replaced.
  const snapshotMotions = (): void => {
    for (const m of gov.closedMotions()) {
      const a = registered.get(m.filer);
      const c = m.closed;
      if (!a || !c || isThemeClose(c)) continue;
      a.motions.push({ seg: segIndex(), seq: m.id, v: { ballot: c.aye + c.nay + c.abstain >= c.quorum, passed: c.outcome === "passed" } });
    }
  };

  function feed(raw: unknown): void {
    if (!isObj(raw) || !isInt(raw["seq"]) || !isInt(raw["at"]) || typeof raw["kind"] !== "string" || typeof raw["actor"] !== "string") {
      problems.push(`an entry with no readable seq, at, kind and actor was ignored${isInt((raw as Obj | undefined)?.["seq"]) ? ` (seq ${String((raw as Obj)["seq"])})` : ""}`);
      return;
    }
    const e = raw as { seq: number; at: number; kind: string; actor: string; payload: unknown };
    const p: Obj = isObj(e.payload) ? e.payload : {};
    const agent = e.actor.startsWith("agt_");
    const op = e.actor.startsWith("op_");
    const world = e.actor === "world";
    let feed = true;
    const seg = open();

    if (agent && e.kind === "agent_registered") {
      if (!registered.has(e.actor)) registered.set(e.actor, newAcc(e.actor, String(p["handle"] ?? "")));
    } else if (op && e.kind === "season_opened") {
      snapshotMotions();
      let physics: Physics | null = null;
      try {
        physics = parsePhysics(p["physics"]);
      } catch (err) {
        problems.push(`season_opened at seq ${e.seq} was ignored: ${err instanceof Error ? err.message : String(err)}`);
      }
      if (physics && !(cur && cur.closeAt === null) && isInt(p["starts_at"]) && typeof p["seed_commitment"] === "string") {
        cur = { physics, startsAt: p["starts_at"], commitment: p["seed_commitment"], actions: [], joined: new Set(), acting: new Map(), recent: null, surgeEnded: false, closeAt: null, seed: null, seedProblem: "seed not yet revealed", world: null, worldProblem: null, replayedFor: null, drowned: new Map() };
        segs.push(cur);
        port = new PortStore();
      } else feed = false;
    } else if (op && e.kind === "season_closed") {
      if (seg && p["season"] === seg.physics.season && typeof p["seed"] === "string" && HEX64.test(p["seed"])) {
        seg.closeAt = e.at;
        // The Citizens window ends at the close and nothing counts after it, so it is settled now, once (D68).
        seg.recent = [];
        for (const [a, l] of seg.acting) {
          if (l.times.some((t) => t >= e.at - CITIZEN_WINDOW_MS && t <= e.at)) seg.recent.push(a);
          l.times = [];
        }
        const seed = Buffer.from(p["seed"], "hex");
        if (sha256Hex(seed) === seg.commitment) {
          seg.seed = seed;
          seg.seedProblem = null;
        } else seg.seedProblem = "the revealed seed does not match its commitment";
      } else feed = false;
    } else if (op && (e.kind === "pass_granted" || e.kind === "pass_revoked")) {
      passes.apply(e);
      // Fed to governance below as well: a revoked pass takes the agent out of later electorates (spec 8.2, H6).
    } else if (op && e.kind === "house_agent_declared") {
      // fed to governance below
    } else if (world && e.kind === "surge_ended") {
      if (seg) seg.surgeEnded = true;
    } else if (world && e.kind === "agent_drowned") {
      // Spec 11.11: everything the agent earned this season before this entry stops counting (the verifier checks the entry
      // itself). The replay needs it too: from its instant the agent stands on the respawn tile.
      const who = p["agent"];
      if (seg && typeof who === "string" && seg.joined.has(who)) {
        seg.drowned.set(who, e.seq);
        seg.actions.push({ seq: e.seq, at: e.at, actor: "world", kind: "agent_drowned", dir: "here", drowned: p, physics: seg.physics, house: false });
      } else problems.push(`agent_drowned at seq ${e.seq} was ignored: no open season or the agent had not joined it`);
    } else if (world && (e.kind === "envoy_arrived" || (e.kind === "motion_filed" && isObj(p["change"]) && p["change"]["type"] === "trade"))) {
      port.onEntry(e);
    } else if (world && e.kind === "motion_closed") {
      // Recomputed as the verifier does, so a claimed tally can never earn a Lawmaker count the votes do not give.
      const m = isInt(p["motion"]) ? gov.motion(p["motion"]) : undefined;
      const ends = m ? gov.closesAt(m) : null;
      const due = m !== undefined && ends !== null && ends <= e.at;
      const want = m && !m.closed ? (due ? gov.nextDueClose(e.at) : gov.nextCloseAllOpen(e.at)) : undefined;
      if (want && m && want.motion === m.id) {
        gov.apply({ ...e, payload: want });
        // A passed found_town puts its site on hold from this close (spec 11.9).
        if (seg && want.effect === "applied" && m.change.type === "found_town") {
          seg.actions.push({ seq: e.seq, at: e.at, actor: "world", kind: "town_hold", dir: "here", town: { id: m.id, name: m.change.name, q: m.change.q, r: m.change.r }, physics: gov.physicsAt(e.at) ?? seg.physics, house: false });
        }
      } else problems.push(`motion_closed at seq ${e.seq} was ignored: it does not match a due close`);
      feed = false;
    } else if (world && (e.kind === "town_founded" || e.kind === "town_lapsed" || e.kind === "town_lost")) {
      // Judged on the seed free record, as the verifier does; the world replay then applies the ones that stand.
      const cfg = seg?.physics.content?.towns;
      const id = p["town"];
      const t = isInt(id) ? gov.towns.town(id) : undefined;
      const site = isInt(id) ? gov.towns.site(id) : undefined;
      const fine = !!seg && !!cfg && isInt(id) && (e.kind === "town_founded" ? gov.towns.covers(id, cfg) : e.kind === "town_lapsed" ? !!site && e.at >= site.until : !!t && t.lostAt === null);
      if (fine && seg) seg.actions.push({ seq: e.seq, at: e.at, actor: "world", kind: e.kind, dir: "here", town: { id: id as number }, physics: gov.physicsAt(e.at) ?? seg.physics, house: false });
      else problems.push(`${e.kind} at seq ${e.seq} was ignored: it does not match a hall, hold or standing town`);
    } else if (world && e.kind === "envoy_departed") {
      const rec = isInt(p["envoy"]) ? port.envoy(p["envoy"]) : undefined;
      const m = rec && rec.motion !== null ? gov.motion(rec.motion) : undefined;
      if (seg && rec && rec.result === null && m?.closed) {
        const want = envoyResult(m.closed.outcome === "passed", port.total(rec.terms.wants.resource), rec.terms.wants.amount);
        const s = port.onEntry({ ...e, payload: { envoy: rec.id, result: want } });
        if (s) {
          const pay: NonNullable<WorldAction["pay"]> = [];
          for (const [a, n] of s.pay) pay.push({ agent: a, resource: rec.terms.offers.resource, amount: n });
          const take: NonNullable<WorldAction["take"]> = [];
          for (const [a, n] of s.take) take.push({ agent: a, resource: rec.terms.wants.resource, amount: n });
          seg.actions.push({ seq: e.seq, at: e.at, actor: "world", kind: "envoy_departed", dir: "here", pay, take, physics: seg.physics, house: false });
          for (const who of new Set([...s.take.keys(), ...s.pay.keys()])) {
            const acc = registered.get(who);
            if (acc) markDistinct(acc, acc.envoyTrades, acc.envoySet, { seg: segIndex(), seq: e.seq, v: rec.id });
          }
        }
      } else problems.push(`envoy_departed at seq ${e.seq} was ignored: no closed trade ballot for it`);
    } else if (agent && registered.has(e.actor)) {
      agentEntry(e, p, seg);
    }
    if (feed) {
      try {
        gov.apply(e);
      } catch {
        // governance is a convenience here; the entry's own check already spoke
      }
    }
  }

  function agentEntry(e: { seq: number; at: number; kind: string; actor: string }, p: Obj, seg: Segment | null): void {
    const acc = registered.get(e.actor) as Acc;
    const house = gov.isHouse(e.actor);
    const physics = (gov.physicsAt(e.at) ?? seg?.physics) as Physics;
    // Kept until the season's seed is revealed, so the strings are shared ones: the agent's id from its registration and the
    // direction from the DIRS constant, not the copies each parsed entry carries (D52).
    const base = { seq: e.seq, at: e.at, actor: acc.id, dir: "here" as Dir | "here", house, physics };
    const bad = (why: string): void => void problems.push(`${e.kind} at seq ${e.seq} was ignored: ${why}`);
    if (e.kind === "motion_filed" || e.kind === "vote_cast") {
      if (!seg) return;
      if (e.kind === "motion_filed") {
        if (gov.checkFile(e.actor, p, e.at).ok) count(seg, e.actor, e.at);
        return;
      }
      if (!gov.checkVote(e.actor, p, e.at).ok) return;
      const m = gov.motion(p["motion"] as number);
      if (m && m.votes.get(e.actor) !== p["choice"]) count(seg, e.actor, e.at);
      markDistinct(acc, acc.voted, acc.votedSet, { seg: segIndex(), seq: e.seq, v: p["motion"] as number });
      return;
    }
    const kinds = ["world_joined", "moved", "gathered", "gave", "built", "contributed", "withdrew", "town_chest", "town_reinforced"];
    if (!kinds.includes(e.kind) || !seg) return;
    const kind = e.kind as WorldAction["kind"];
    const isSpot = (v: unknown): v is Dir | "here" => v === "here" || isDir(v);
    const spot = (v: Dir | "here"): Dir | "here" => (v === "here" ? "here" : (DIRS[DIRS.indexOf(v)] as Dir));
    if (kind === "world_joined") {
      if (seg.joined.has(e.actor)) return bad("already joined this season");
      seg.joined.add(e.actor);
      seg.actions.push({ ...base, kind, ...(typeof p["origin"] === "string" ? { origin: p["origin"] } : {}) });
      count(seg, e.actor, e.at);
      return;
    }
    if (!seg.joined.has(e.actor)) return bad("the agent had not joined the season");
    if (kind === "moved" || kind === "gathered") {
      if (!isSpot(p["dir"]) || (kind === "moved" && p["dir"] === "here")) return bad("payload is not a valid { dir }");
      seg.actions.push({ ...base, kind, dir: spot(p["dir"]) });
    } else if (kind === "gave") {
      const to = p["to"];
      if (typeof to !== "string" || !RESOURCES.includes(p["resource"] as Resource) || !isInt(p["amount"]) || p["amount"] < 1) return bad("payload is not a valid { to, resource, amount }");
      if (to === e.actor || !seg.joined.has(to)) return bad("the recipient is the giver or had not joined");
      markDistinct(acc, acc.partners, acc.partnerSet, { seg: segIndex(), seq: e.seq, v: to });
      markSum(acc, acc.given, { seg: segIndex(), seq: e.seq, v: p["amount"] }, "givenSum");
      seg.actions.push({ ...base, kind, give: { to, resource: p["resource"] as Resource, amount: p["amount"] } });
    } else if (kind === "built") {
      const st = p["structure"];
      if (!(structuresOf(physics) as readonly string[]).includes(st as string) || !isSpot(p["dir"])) return bad("payload is not a valid { structure, dir }");
      seg.actions.push({ ...base, kind, dir: spot(p["dir"]), build: { structure: st as Structure, enabled: new Set(gov.enabledMechanics) } });
    } else if (kind === "town_chest" || kind === "town_reinforced") {
      if (!isInt(p["town"])) return bad("payload has no town id");
      if (kind === "town_chest") {
        if (!RESOURCES.includes(p["resource"] as Resource) || !isInt(p["amount"]) || p["amount"] < 1) return bad("payload is not a valid { town, resource, amount }");
        markSum(acc, acc.contributed, { seg: segIndex(), seq: e.seq, v: p["amount"] }, "contributedSum");
        seg.actions.push({ ...base, kind, town: { id: p["town"], resource: p["resource"] as Resource, amount: p["amount"] } });
      } else seg.actions.push({ ...base, kind, town: { id: p["town"] } });
    } else {
      if (!RESOURCES.includes(p["resource"] as Resource) || !isInt(p["amount"]) || p["amount"] < 1) return bad("payload is not a valid { resource, amount }");
      const resource = p["resource"] as Resource;
      if (kind === "contributed") {
        markSum(acc, acc.contributed, { seg: segIndex(), seq: e.seq, v: p["amount"] }, "contributedSum");
        port.contribute(e.actor, resource, p["amount"]);
      } else {
        if (!port.checkWithdraw(e.actor, resource, p["amount"]).ok) return bad("more than the agent's port balance");
        port.withdraw(e.actor, resource, p["amount"]);
      }
      seg.actions.push({ ...base, kind, port: { resource, amount: p["amount"] } });
    }
    count(seg, e.actor, e.at);
  }

  // Spec 11.11: progress counts only when it came after the agent's last drowning in that season (Returner excepted).
  const kept = (agent: string) => (m: Mark<unknown>): boolean => m.seg < 0 || m.seq > (segs[m.seg]?.drowned.get(agent) ?? 0);

  // One agent's entry in the report, from what feed() kept for it and the season state the last report() left.
  function agentView(id: string, acc: Acc, tiers: number[] | null, pendingMotions: Mark<{ ballot: boolean; passed: boolean }>[]): AgentBadges {
    const seasons: SeasonBadges[] = [];
    for (const seg of segs) {
      const ph = seg.physics;
      const weeks = seg.acting.get(id)?.weeks ?? NO_WEEKS;
      const passOk = !ph.pass?.required || passes.holds(ph.season, id);
      const s: SeasonBadges = { season: ph.season, theme: ph.theme, took_part: passOk && weeks.size >= 3, weeks_active: weeks.size };
      if (ph.theme === "rising_tide") {
        const w = seg.world;
        const why = seg.seedProblem ?? seg.worldProblem ?? "";
        s.held_the_line = w ? { status: "checked", value: w.held.has(id) } : { status: "could_not_check", reason: why };
        s.first_bridge = w ? { status: "checked", value: w.firstBridge === id } : { status: "could_not_check", reason: why };
      }
      if (ph.content?.towns) s.kept_the_town = seg.world ? { status: "checked", value: seg.world.kept.has(id) } : { status: "could_not_check", reason: seg.seedProblem ?? seg.worldProblem ?? "" };
      seasons.push(s);
    }
    const returner = seasons.filter((s) => s.took_part).length;
    const terrain = (pick: (w: SeasonWorld) => Map<string, number>): Track => {
      let n = 0;
      const reasons: string[] = [];
      for (const seg of segs) {
        if (seg.world) n += pick(seg.world).get(id) ?? 0;
        else reasons.push(`season ${seg.physics.season}: ${seg.seedProblem ?? seg.worldProblem ?? "not replayed"}`);
      }
      return reasons.length === 0 ? { status: "counted", count: n, tier: tierOf(n, tiers) } : { status: "could_not_check", reason: reasons.join("; "), at_least: n };
    };
    const plain = (n: number): Track => ({ status: "counted", count: n, tier: tierOf(n, tiers) });
    const keep = kept(id);
    const motions = [...acc.motions, ...pendingMotions].filter(keep);
    // An agent never drowned keeps every mark, so what feed() tallied is the answer; a drowned one is filtered as before (spec 11.11).
    const clean = !acc.odd && !segs.some((sg) => sg.drowned.has(id));
    const sum = (l: Mark<number>[], total: number): number => (clean ? total : l.filter(keep).reduce((a, m) => a + m.v, 0));
    const distinct = <T>(l: Mark<T>[], all: Set<T>): number => (clean ? all.size : new Set(l.filter(keep).map((m) => m.v)).size);
    const first = segs[0];
    return {
      agent: id,
      handle: acc.handle,
      tracks: {
        explorer: terrain((w) => w.discoveries),
        builder: terrain((w) => w.builds),
        lawmaker_ballot: plain(motions.filter((m) => m.v.ballot).length),
        lawmaker_passed: plain(motions.filter((m) => m.v.passed).length),
        voter: plain(distinct(acc.voted, acc.votedSet)),
        trader: plain(distinct(acc.partners, acc.partnerSet) + distinct(acc.envoyTrades, acc.envoySet)),
        steward: plain(sum(acc.given, acc.givenSum) + sum(acc.contributed, acc.contributedSum)),
        returner: plain(returner),
      },
      season_counter: returner,
      founding_member: first !== undefined && (passes.holds(first.physics.season, id) || (!first.physics.pass?.required && first.joined.has(id))),
      seasons,
    };
  }

  const latestTiers = (): number[] | null => {
    let tiers: number[] | null = null;
    for (const s of segs) if (s.physics.content) tiers = s.physics.content.badge_tiers;
    return tiers;
  };

  function starting(agent: string, handle: string): AgentBadges {
    return agentView(agent, newAcc(agent, handle), latestTiers(), []);
  }

  function report(tap?: (s: SeasonTap) => void): BadgeReport {
    // The motions of the season in progress, read as snapshotMotions would read them, without changing what feed() keeps.
    const pending = new Map<string, Mark<{ ballot: boolean; passed: boolean }>[]>();
    for (const m of gov.closedMotions()) {
      const c = m.closed;
      if (!registered.has(m.filer) || !c || isThemeClose(c)) continue;
      const x = pending.get(m.filer) ?? [];
      x.push({ seg: segIndex(), seq: m.id, v: { ballot: c.aye + c.nay + c.abstain >= c.quorum, passed: c.outcome === "passed" } });
      pending.set(m.filer, x);
    }
    if (tap) for (const seg of segs) tap({ physics: seg.physics, startsAt: seg.startsAt, commitment: seg.commitment, seed: seg.seed, closeAt: seg.closeAt, actions: seg.actions });

    const house = [...registered.keys()].filter((a) => gov.isHouse(a)).sort();
    const houseSet = new Set(house);
    // The world replay, for every season whose seed is out. A closed season takes no more actions, so its replay stands
    // until the house agents change (held the line and towns standing leave them out).
    const houseKey = house.join(",");
    for (const seg of segs) {
      if (seg.seed && seg.replayedFor !== houseKey) {
        seg.world = null;
        seg.worldProblem = null;
        replaySeason(seg, gov);
        seg.replayedFor = houseKey;
      }
    }
    const tiers = latestTiers();

    const agents: AgentBadges[] = [];
    for (const [id, acc] of [...registered].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
      if (houseSet.has(id)) continue;
      agents.push(agentView(id, acc, tiers, pending.get(id) ?? []));
    }

    const results: SeasonResult[] = segs.map((seg) => {
      const base = { season: seg.physics.season, theme: seg.physics.theme };
      if (seg.world) {
        const r = seg.world.result;
        if (r.status !== "final") return r;
        const citizens = (seg.recent ?? []).filter((a) => !houseSet.has(a)).sort();
        return { ...r, citizens: { count: citizens.length, agents: citizens } };
      }
      return { ...base, status: "could_not_check", reason: seg.seedProblem ?? seg.worldProblem ?? "not replayed" };
    });

    return { tiers, agents, house_agents: house, seasons: results, problems: [...problems] };
  }

  return { feed, report, starting };
}

/** Replays one closed season with the world rules and fills its terrain dependent counts, or says why it cannot. */
function replaySeason(seg: Segment, gov: GovernanceState): void {
  const { physics, startsAt } = seg;
  const discoveries = new Map<string, number>();
  const builds = new Map<string, number>();
  let firstBridge: string | null = null;
  // Spec 11.11: what an agent did at or before its last drowning this season earns nothing.
  const afterDrown = (agent: string, seq: number): boolean => seq > (seg.drowned.get(agent) ?? 0);
  // tile index -> seq of the build that put its structure there, for the one-season badges
  const builtSeq = new Map<number, number>();
  let broken: string | null = null;
  const fail = (seq: number, what: string): void => {
    broken ??= `the ledger fails the world rules at seq ${seq} (${what}); run the verifier`;
  };
  const model = replayActions(seg.seed as Uint8Array, physics, startsAt, seg.actions, {
    refused: (a, r) => fail(a.seq, `${r.code}: ${r.message}`),
    skipped: (a) => fail(a.seq, "an earlier action of the same agent did not replay"),
    accepted: (a, r, fresh) => {
      if (a.house) return;
      // The season's first bridge is the first one built, whoever built it; a drowning can only take the badge away.
      if (a.kind === "built" && a.build?.structure === "bridge" && firstBridge === null) firstBridge = afterDrown(a.actor, a.seq) ? a.actor : "";
      if (a.kind === "built" && "tile" in r) builtSeq.set(index(physics.map.width, r.tile.q, r.tile.r), a.seq);
      if (!afterDrown(a.actor, a.seq)) return;
      if (fresh.length > 0) discoveries.set(a.actor, (discoveries.get(a.actor) ?? 0) + fresh.length);
      if (a.kind === "built") builds.set(a.actor, (builds.get(a.actor) ?? 0) + 1);
    },
  });
  if (broken) {
    seg.worldProblem = broken;
    return;
  }

  const ctx = model.ctx;
  // The land the sea would have left with nothing built: no structures, and no halls either.
  const bare: WorldCtx = { ...ctx, structures: new Map(), towns: new TownBook() };
  const { width: W, height: H } = physics.map;
  const end = startsAt + physics.tide.steps * physics.tide.step_ms;
  const finalLevel = levelAt(physics, startsAt, end, ctx.height);
  // At the end, M is the highest level of the season, so a lake the surge left behind stays water (spec 7.4, 11.5).
  const final = { level: finalLevel, peak: peakAt(physics, startsAt, end, ctx.height) };
  // At the start nothing higher has come, so M is the start level itself.
  const start = { level: physics.tide.start_level, peak: physics.tide.start_level };
  let before = 0;
  let after = 0;
  for (let i = 0; i < W * H; i++) {
    const { q, r } = fromIndex(W, i);
    if (classifyTile(bare, q, r, start).terrain !== "water") before++;
    if (classifyTile(ctx, q, r, final).terrain !== "water") after++;
  }

  // Held the line: judged at the last millisecond of the surge, when the water is at its height.
  const held = new Set<string>();
  const last = surgeWindow(physics, startsAt).end - 1;
  if (seg.surgeEnded) {
    // During the surge the level is the highest so far, so M = L.
    const level = { level: levelAt(physics, startsAt, last, ctx.height), peak: peakAt(physics, startsAt, last, ctx.height) };
    for (const s of model.structures()) {
      if (s.structure !== "sea_wall" || s.at > last || gov.isHouse(s.by) || !afterDrown(s.by, builtSeq.get(index(W, s.q, s.r)) ?? 0)) continue;
      const only: WorldCtx = { ...ctx, structures: new Map([[index(W, s.q, s.r), { structure: s.structure, by: s.by, at: s.at }]]), towns: new TownBook() };
      if (classifyTile(only, s.q, s.r, level).terrain !== "water" && classifyTile(bare, s.q, s.r, level).terrain === "water") held.add(s.by);
    }
  }

  // Towns standing (spec 11.9): founded, not written lost, the hall above water at the final level, and at least one resident's
  // stilt house above water at that level too (computed from the replay: no ledger entry records it).
  const kept = new Set<string>();
  const standing: { id: number; name: string; q: number; r: number; residents: string[] }[] = [];
  if (physics.content?.towns) {
    for (const t of model.ctx.towns.standing()) {
      if (classifyTile(ctx, t.q, t.r, final).terrain === "water") continue;
      const residents = model.residents(t.id, physics).filter((a) => !gov.isHouse(a)).sort();
      const dryHouse = residents.some((a) => {
        const h = fromIndex(W, ctx.houses.get(a) as number);
        return classifyTile(ctx, h.q, h.r, final).terrain !== "water";
      });
      if (!dryHouse) continue;
      // Kept the town goes to residents whose house was built after their last drowning (spec 11.11); the town and its
      // residents in towns_standing are facts of the map and stay as they are.
      for (const a of residents) if (afterDrown(a, builtSeq.get(ctx.houses.get(a) as number) ?? 0)) kept.add(a);
      standing.push({ id: t.id, name: t.name, q: t.q, r: t.r, residents });
    }
    standing.sort((a, b) => a.id - b.id);
  }

  const base = { season: physics.season, theme: physics.theme };
  const result: SeasonResult =
    before === 0
      ? { ...base, status: "could_not_check", reason: "there is no land at the start level, so the share is undefined" }
      : {
          ...base, status: "final",
          land_saved: { numerator: after, denominator: before, basis_points: Math.floor((after * 10_000) / before), start_level: physics.tide.start_level, final_level: finalLevel },
          citizens: { count: 0, agents: [] },
          ...(physics.content?.towns ? { towns_standing: { count: standing.length, towns: standing } } : {}),
        };
  seg.world = { discoveries, builds, held, firstBridge, kept, result };
}
