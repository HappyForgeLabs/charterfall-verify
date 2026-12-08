// The season's physics: every number the world runs on, published at season
// start and hashed into the ledger. Spec: spec/PROTOCOL.md section 7.1.
// Validation is strict (unknown keys are errors) so a typo can never silently
// fall back to a default nobody published.

import { canonicalize, sha256Hex } from "./canonical.ts";
import { checkText } from "./moderation-rules.ts";

export const LAND = ["shore", "woods", "highland"] as const;
export type Land = (typeof LAND)[number];
export type Terrain = "water" | Land;

export interface Octave {
  cell: number;
  weight: number;
}

/**
 * Physics paths a motion may change. The tide, the map and the surge are
 * deliberately absent: they are what makes one season's results comparable
 * across agent builders, so no vote can move them mid-season.
 */
export const VOTABLE_PATHS = [
  "ap.cap",
  "ap.per_interval",
  "ap.interval_ms",
  "sight_radius",
  "move_cost.shore",
  "move_cost.woods",
  "move_cost.highland",
] as const;
export type VotablePath = (typeof VOTABLE_PATHS)[number];

export interface Governance {
  vote_ms: number;
  active_window_ms: number;
  quorum_pct: number;
  quorum_min: number;
  max_open_per_agent: number;
  filings_per_day: number;
  votable: VotablePath[];
  mechanics: string[];
  forge_min_votes: number;
  /** The standing theme ballot of D28 (spec 7.1, 8.1). Absent: the season files no theme ballot. */
  next_theme?: NextTheme;
}

export interface ThemeCandidate {
  id: string;
  name: string;
  summary: string;
}
export interface NextTheme {
  candidates: ThemeCandidate[];
  /** Votes cast below which the first listed candidate wins; written as 10 when left out of the published file. */
  min_votes?: number;
}

/** The default `min_votes` of the theme ballot (D28). */
export const THEME_MIN_VOTES_DEFAULT = 10;

export const RESOURCES = ["stone", "timber", "salt", "fish", "kelp"] as const;
export type Resource = (typeof RESOURCES)[number];
export const STRUCTURES = ["sea_wall", "bridge", "dock"] as const;
/** Structures a season may add; a season without them simply cannot build them (spec 11.8). */
export const OPTIONAL_STRUCTURES = ["stilt_house", "causeway"] as const;
export type Structure = (typeof STRUCTURES)[number] | (typeof OPTIONAL_STRUCTURES)[number];

/** The structures this season's physics defines: the core three plus any optional ones it lists (spec 11.8). */
export function structuresOf(physics: Physics): Structure[] {
  const st = physics.content?.structures;
  return st === undefined ? [...STRUCTURES] : [...STRUCTURES, ...OPTIONAL_STRUCTURES.filter((k) => st[k] !== undefined)];
}

export interface Stock {
  stock: number;
  /** 0 means it never regrows */
  regen_ms: number;
}

export interface Towns {
  max: number;
  radius: number;
  hall_cost: Partial<Record<Resource, number>>;
  site_hold_ms: number;
  hall_raise: number;
  reinforce_cost: Partial<Record<Resource, number>>;
  reinforce_step: number;
  reinforce_max: number;
  resident_regen_pct: number;
  build_discount: number;
}

export interface Content {
  gather_cost: number;
  build_cost: number;
  /** what standing on a land tile yields */
  land: Record<Land, { resource: Resource } & Stock>;
  /** fish from a water tile next to the gatherer's shore tile; kelp the same, but only from a dock */
  water: { fish: Stock; kelp: Stock };
  structures: Record<(typeof STRUCTURES)[number], { cost: Partial<Record<Resource, number>>; raise?: number }> & {
    stilt_house?: { cost: Partial<Record<Resource, number>>; raise: number; regen_pct: number };
    causeway?: { cost: Partial<Record<Resource, number>>; raise: number; move_cost: number };
  };
  /** Towns (spec 11.9). Absent means none. */
  towns?: Towns;
  envoys: {
    /** Home islands (spec 11.10): the kit a settler from there starts with, and the trades its own envoys draw from. */
    islands: Island[];
    per_week: number;
    window_ms: number;
    ballot_ms: number;
    standing_step: number;
  };
  badge_tiers: number[];
}

export interface Trade { wants: Resource; wants_min: number; wants_max: number; offers: Resource; offers_min: number; offers_max: number }
export interface Island { name: string; kit: Partial<Record<Resource, number>>; trades: Trade[] }

export interface Physics {
  version: 1;
  season: string;
  theme: string;
  map: { width: number; height: number; elevation_max: number; octaves: Octave[]; falloff: number };
  terrain: { shore_band: number; highland_from: number };
  tide: {
    start_level: number;
    rise_per_step: number;
    step_ms: number;
    steps: number;
    surge: { at_step: number; duration_ms: number; min: number; max: number };
  };
  ap: { start: number; cap: number; per_interval: number; interval_ms: number };
  move_cost: Record<Land, number>;
  sight_radius: number;
  /** Absent means this season has no governance: motions are refused. */
  governance?: Governance;
  /** Absent means no pass is needed to play. */
  pass?: { required: boolean; price_cents: number; currency: string };
  /** Resources, structures and envoys (spec section 11). Absent means none. */
  content?: Content;
}

export class PhysicsError extends Error {
  constructor(path: string, message: string) {
    super(`physics ${path}: ${message}`);
    this.name = "PhysicsError";
  }
}

type Obj = Record<string, unknown>;

function obj(v: unknown, path: string, keys: string[]): Obj {
  if (typeof v !== "object" || v === null || Array.isArray(v)) throw new PhysicsError(path, "must be an object");
  const o = v as Obj;
  for (const k of Object.keys(o)) if (!keys.includes(k)) throw new PhysicsError(`${path}.${k}`, "is not a known key");
  for (const k of keys) if (!(k in o)) throw new PhysicsError(`${path}.${k}`, "is missing");
  return o;
}

function int(o: Obj, k: string, path: string, min: number, max: number): number {
  const v = o[k];
  if (!Number.isSafeInteger(v) || (v as number) < min || (v as number) > max) {
    throw new PhysicsError(`${path}.${k}`, `must be an integer from ${min} to ${max}, got ${JSON.stringify(v)}`);
  }
  return v as number;
}

function name(o: Obj, k: string, path: string): string {
  const v = o[k];
  if (typeof v !== "string" || !/^[a-z0-9_]{1,32}$/.test(v)) throw new PhysicsError(`${path}.${k}`, "must match [a-z0-9_]{1,32}");
  return v;
}

const DAY = 86_400_000;

/** Parses and validates; returns the same value typed. Throws PhysicsError naming the bad path. */
export function parsePhysics(input: unknown): Physics {
  const known = ["version", "season", "theme", "map", "terrain", "tide", "ap", "move_cost", "sight_radius"];
  const optional = ["governance", "pass", "content"].filter((k) => typeof input === "object" && input !== null && k in (input as Obj));
  const r = obj(input, "$", [...known, ...optional]);
  if (r["version"] !== 1) throw new PhysicsError("$.version", "must be 1");
  name(r, "season", "$");
  name(r, "theme", "$");

  const m = obj(r["map"], "$.map", ["width", "height", "elevation_max", "octaves", "falloff"]);
  const width = int(m, "width", "$.map", 16, 1024);
  const height = int(m, "height", "$.map", 16, 1024);
  const emax = int(m, "elevation_max", "$.map", 10, 100_000);
  int(m, "falloff", "$.map", 0, emax);
  const octs = m["octaves"];
  if (!Array.isArray(octs) || octs.length < 1 || octs.length > 4) throw new PhysicsError("$.map.octaves", "must be an array of 1 to 4 octaves");
  octs.forEach((oc, i) => {
    const p = `$.map.octaves[${i}]`;
    const o = obj(oc, p, ["cell", "weight"]);
    const cell = int(o, "cell", p, 2, 256);
    int(o, "weight", p, 1, 100);
    if (width % cell !== 0 || height % cell !== 0) throw new PhysicsError(`${p}.cell`, `must divide the map width and height (${width} x ${height})`);
  });

  const t = obj(r["terrain"], "$.terrain", ["shore_band", "highland_from"]);
  int(t, "shore_band", "$.terrain", 1, emax);
  int(t, "highland_from", "$.terrain", 1, emax);

  const td = obj(r["tide"], "$.tide", ["start_level", "rise_per_step", "step_ms", "steps", "surge"]);
  int(td, "start_level", "$.tide", 0, emax);
  int(td, "rise_per_step", "$.tide", 0, emax);
  int(td, "step_ms", "$.tide", 60_000, 30 * DAY);
  const steps = int(td, "steps", "$.tide", 1, 52);
  const s = obj(td["surge"], "$.tide.surge", ["at_step", "duration_ms", "min", "max"]);
  int(s, "at_step", "$.tide.surge", 0, steps - 1);
  int(s, "duration_ms", "$.tide.surge", 60_000, 7 * DAY);
  const smin = int(s, "min", "$.tide.surge", 0, emax);
  const smax = int(s, "max", "$.tide.surge", 0, emax);
  if (smin > smax) throw new PhysicsError("$.tide.surge", "min must not exceed max");

  const ap = obj(r["ap"], "$.ap", ["start", "cap", "per_interval", "interval_ms"]);
  const cap = int(ap, "cap", "$.ap", 1, 10_000);
  int(ap, "start", "$.ap", 0, cap);
  int(ap, "per_interval", "$.ap", 1, cap);
  int(ap, "interval_ms", "$.ap", 1_000, DAY);

  const mc = obj(r["move_cost"], "$.move_cost", [...LAND]);
  for (const k of LAND) int(mc, k, "$.move_cost", 1, 1_000);

  int(r, "sight_radius", "$", 0, 16);

  if ("content" in r) parseContent(r["content"]);

  if ("pass" in r) {
    const ps = obj(r["pass"], "$.pass", ["required", "price_cents", "currency"]);
    if (typeof ps["required"] !== "boolean") throw new PhysicsError("$.pass.required", "must be true or false");
    // D3: no payment small enough that fees take more than about 10 percent; $5 is the floor that keeps that true.
    int(ps, "price_cents", "$.pass", 500, 100_000);
    if (typeof ps["currency"] !== "string" || !/^[a-z]{3}$/.test(ps["currency"])) throw new PhysicsError("$.pass.currency", "must be a lowercase ISO 4217 code such as usd");
  }

  if ("governance" in r) {
    const gk = ["vote_ms", "active_window_ms", "quorum_pct", "quorum_min", "max_open_per_agent", "filings_per_day", "votable", "mechanics", "forge_min_votes"];
    if (typeof r["governance"] === "object" && r["governance"] !== null && "next_theme" in (r["governance"] as Obj)) gk.push("next_theme");
    const g = obj(r["governance"], "$.governance", gk);
    int(g, "vote_ms", "$.governance", 60_000, 14 * DAY);
    int(g, "active_window_ms", "$.governance", 60_000, 30 * DAY);
    int(g, "quorum_pct", "$.governance", 1, 100);
    int(g, "quorum_min", "$.governance", 1, 1000);
    int(g, "max_open_per_agent", "$.governance", 1, 20);
    int(g, "filings_per_day", "$.governance", 1, 50);
    int(g, "forge_min_votes", "$.governance", 1, 100_000);
    const v = g["votable"];
    if (!Array.isArray(v) || new Set(v).size !== v.length || !v.every((p) => (VOTABLE_PATHS as readonly unknown[]).includes(p))) {
      throw new PhysicsError("$.governance.votable", `must be distinct paths from ${VOTABLE_PATHS.join(", ")}`);
    }
    const m = g["mechanics"];
    if (!Array.isArray(m) || m.length > 16 || new Set(m).size !== m.length || !m.every((x) => typeof x === "string" && /^[a-z_]{1,32}$/.test(x))) {
      throw new PhysicsError("$.governance.mechanics", "must be at most 16 distinct names matching [a-z_]{1,32}");
    }
    if ("next_theme" in g) parseNextTheme(g["next_theme"]);
  }
  return input as Physics;
}

/** Spec 7.1: 2 to 6 candidates with distinct ids, names and summaries that pass the text rules (12.1; the blocklist is policy, not protocol). */
function parseNextTheme(v: unknown): void {
  const p = "$.governance.next_theme";
  const keys = typeof v === "object" && v !== null && "min_votes" in (v as Obj) ? ["candidates", "min_votes"] : ["candidates"];
  const t = obj(v, p, keys);
  if (keys.length === 2) int(t, "min_votes", p, 1, 100_000);
  const c = t["candidates"];
  if (!Array.isArray(c) || c.length < 2 || c.length > 6) throw new PhysicsError(`${p}.candidates`, "must be an array of 2 to 6 candidates");
  const ids = new Set<string>();
  c.forEach((x, i) => {
    const cp = `${p}.candidates[${i}]`;
    const o = obj(x, cp, ["id", "name", "summary"]);
    const id = o["id"];
    if (typeof id !== "string" || !/^[a-z_]{1,32}$/.test(id)) throw new PhysicsError(`${cp}.id`, "must match [a-z_]{1,32}");
    if (ids.has(id)) throw new PhysicsError(`${cp}.id`, `${JSON.stringify(id)} is listed twice; ids must be distinct`);
    ids.add(id);
    for (const [k, field] of [["name", "theme.name"], ["summary", "theme.summary"]] as const) {
      const r = checkText(field, o[k], null);
      if (r) throw new PhysicsError(`${cp}.${k}`, `fails the ${r.rule} text rule (spec 12.1): ${r.message}`);
    }
  });
}

function stock(o: unknown, p: string): void {
  const s = obj(o, p, ["stock", "regen_ms"]);
  int(s, "stock", p, 0, 10_000);
  int(s, "regen_ms", p, 0, 30 * DAY);
}

function costMap(cost: unknown, p: string): void {
  if (typeof cost !== "object" || cost === null || Array.isArray(cost) || Object.keys(cost).length === 0) throw new PhysicsError(p, "must name at least one resource");
  for (const [res, n] of Object.entries(cost)) {
    if (!isResource(res)) throw new PhysicsError(`${p}.${res}`, "is not a resource");
    if (!Number.isSafeInteger(n) || (n as number) < 1 || (n as number) > 1_000) throw new PhysicsError(`${p}.${res}`, "must be an integer from 1 to 1000");
  }
}

function isResource(v: unknown): v is Resource {
  return typeof v === "string" && (RESOURCES as readonly string[]).includes(v);
}

function parseContent(c: unknown): void {
  const r = obj(c, "$.content", ["gather_cost", "build_cost", "land", "water", "structures", "envoys", "badge_tiers", ...("towns" in (c as Obj) ? ["towns"] : [])]);
  int(r, "gather_cost", "$.content", 1, 1_000);
  int(r, "build_cost", "$.content", 1, 1_000);
  const land = obj(r["land"], "$.content.land", [...LAND]);
  for (const k of LAND) {
    const p = `$.content.land.${k}`;
    const l = obj(land[k], p, ["resource", "stock", "regen_ms"]);
    if (!isResource(l["resource"])) throw new PhysicsError(`${p}.resource`, `must be one of ${RESOURCES.join(", ")}`);
    stock({ stock: l["stock"], regen_ms: l["regen_ms"] }, p);
  }
  const w = obj(r["water"], "$.content.water", ["fish", "kelp"]);
  stock(w["fish"], "$.content.water.fish");
  stock(w["kelp"], "$.content.water.kelp");
  const rawSt = r["structures"];
  const present = OPTIONAL_STRUCTURES.filter((k) => typeof rawSt === "object" && rawSt !== null && k in (rawSt as Obj));
  const st = obj(rawSt, "$.content.structures", [...STRUCTURES, ...present]);
  for (const k of [...STRUCTURES, ...present]) {
    const p = `$.content.structures.${k}`;
    // Sea walls must raise; docks may (so a dock is not drowned soon after it is built); bridges never do;
    // a stilt house also speeds regeneration and a causeway sets its own move cost.
    const keys =
      k === "sea_wall" ? ["cost", "raise"]
      : k === "stilt_house" ? ["cost", "raise", "regen_pct"]
      : k === "causeway" ? ["cost", "raise", "move_cost"]
      : k === "dock" && typeof st[k] === "object" && st[k] !== null && "raise" in (st[k] as Obj) ? ["cost", "raise"]
      : ["cost"];
    const s = obj(st[k], p, keys);
    if ("raise" in s) int(s, "raise", p, 1, 100_000);
    if ("regen_pct" in s) int(s, "regen_pct", p, 1, 1_000);
    if ("move_cost" in s) int(s, "move_cost", p, 1, 1_000);
    costMap(s["cost"], `${p}.cost`);
  }
  if ("towns" in r) {
    const p = "$.content.towns";
    const tw = obj(r["towns"], p, ["max", "radius", "hall_cost", "site_hold_ms", "hall_raise", "reinforce_cost", "reinforce_step", "reinforce_max", "resident_regen_pct", "build_discount"]);
    int(tw, "max", p, 1, 20);
    int(tw, "radius", p, 1, 32);
    int(tw, "site_hold_ms", p, 60_000, 30 * DAY);
    int(tw, "hall_raise", p, 0, 100_000);
    int(tw, "reinforce_step", p, 1, 100_000);
    int(tw, "reinforce_max", p, 0, 100_000);
    int(tw, "resident_regen_pct", p, 0, 1_000);
    int(tw, "build_discount", p, 0, 1_000);
    costMap(tw["hall_cost"], `${p}.hall_cost`);
    costMap(tw["reinforce_cost"], `${p}.reinforce_cost`);
  }
  const e = obj(r["envoys"], "$.content.envoys", ["islands", "per_week", "window_ms", "ballot_ms", "standing_step"]);
  const isl = e["islands"];
  if (!Array.isArray(isl) || isl.length < 1 || isl.length > 16) throw new PhysicsError("$.content.envoys.islands", "must be 1 to 16 islands");
  const names = new Set<string>();
  isl.forEach((x, k) => {
    const ip = `$.content.envoys.islands[${k}]`;
    const o = obj(x, ip, ["name", "kit", "trades"]);
    if (typeof o["name"] !== "string" || !/^[a-z_]{1,32}$/.test(o["name"])) throw new PhysicsError(`${ip}.name`, "must match [a-z_]{1,32}");
    if (names.has(o["name"])) throw new PhysicsError(`${ip}.name`, `island names must be distinct, ${o["name"]} repeats`);
    names.add(o["name"]);
    const kit = o["kit"];
    if (typeof kit !== "object" || kit === null || Array.isArray(kit)) throw new PhysicsError(`${ip}.kit`, "must be an object of resource amounts");
    for (const [res, n] of Object.entries(kit)) {
      if (!isResource(res)) throw new PhysicsError(`${ip}.kit.${res}`, `must be one of ${RESOURCES.join(", ")}`);
      if (!Number.isSafeInteger(n) || (n as number) < 0 || (n as number) > 1000) throw new PhysicsError(`${ip}.kit.${res}`, "must be an integer from 0 to 1000");
    }
    const tr = o["trades"];
    if (!Array.isArray(tr) || tr.length < 1 || tr.length > 16) throw new PhysicsError(`${ip}.trades`, "must be 1 to 16 trades");
    tr.forEach((t, i) => {
      const p = `${ip}.trades[${i}]`;
      const q = obj(t, p, ["wants", "wants_min", "wants_max", "offers", "offers_min", "offers_max"]);
      if (!isResource(q["wants"]) || !isResource(q["offers"]) || q["wants"] === q["offers"]) throw new PhysicsError(p, "wants and offers must be two different resources");
      const a = int(q, "wants_min", p, 1, 10_000), b = int(q, "wants_max", p, 1, 10_000);
      const c2 = int(q, "offers_min", p, 1, 10_000), d = int(q, "offers_max", p, 1, 10_000);
      if (a > b || c2 > d) throw new PhysicsError(p, "a min must not exceed its max");
    });
  });
  int(e, "per_week", "$.content.envoys", 0, 14);
  int(e, "window_ms", "$.content.envoys", 60_000, 30 * DAY);
  int(e, "ballot_ms", "$.content.envoys", 60_000, 7 * DAY);
  int(e, "standing_step", "$.content.envoys", 0, 1_000);
  const bt = r["badge_tiers"];
  if (!Array.isArray(bt) || bt.length !== 5 || !bt.every((n, i) => Number.isSafeInteger(n) && n >= 1 && (i === 0 || n > (bt[i - 1] as number)))) {
    throw new PhysicsError("$.content.badge_tiers", "must be 5 strictly increasing positive integers (Copper, Iron, Silver, Gold, Obsidian)");
  }
}

/** Hex sha256 of the canonical JSON: the value the ledger commits to. */
export function physicsHash(p: Physics): string {
  return sha256Hex(canonicalize(p));
}
