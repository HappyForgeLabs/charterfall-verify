// Joining, moving, action points and discovery. Spec: spec/PROTOCOL.md 7.4, 7.6, 7.7.
// Pure rules, shared by the server and the verifier so the two cannot disagree.
// Nothing here reads a clock: every function takes the entry's `at` as `t`.

import { floodChecks, levelAt, peakAt, surgeHeight } from "./clock.ts";
import { RESOURCES, structuresOf, type Land, type Physics, type Resource, type Stock, type Structure, type Terrain, type Towns } from "./physics.ts";
import { elevationMap, isWater, landTerrain, spawnTile, spillHeights, visibleTiles } from "./terrain.ts";
import { REINFORCE_AP, TownBook, type Site, type TownRec } from "./towns.ts";
import { DIRS, fromIndex, hexDistance, inMap, index, isDir, neighbour, neighbours, type Dir, type Hex } from "./hex.ts";

export interface AgentState {
  q: number;
  r: number;
  ap: number;
  anchor: number;
}

/** A structure standing on a tile (spec 11.2): permanent for the season, one per tile. */
export interface StructureRec {
  structure: Structure;
  by: string;
  at: number;
}

/** What the rules need: terrain is derived from the elevation map, the structures and the level at t. */
export interface WorldCtx {
  physics: Physics;
  elev: Int32Array;
  /** tile index (hex.ts `index`) -> its structure; shared by reference with the model, so a build is seen by every rule */
  structures: Map<number, StructureRec>;
  /** Sites, halls and chests (spec 11.9). A hall is a structure on its tile too: it raises the tile and takes it. */
  towns: TownBook;
  /** agent -> tile index of its stilt house, for residency (spec 11.9) */
  houses: Map<string, number>;
  startsAt: number;
  /** the exact surge height from the seed */
  height: number;
}

/** The water at one instant (spec 7.4): the level `L` now, and `M`, the highest level the water has reached so far this season. */
export interface Water {
  level: number;
  peak: number;
}

/** L and M at t (spec 7.4, 7.5) from the seed's surge height. Every rule that judges water at an action's `at` asks this. */
export function waterFor(ctx: WorldCtx, t: number): Water {
  return { level: levelAt(ctx.physics, ctx.startsAt, t, ctx.height), peak: peakAt(ctx.physics, ctx.startsAt, t, ctx.height) };
}

/** What a structure adds to its tile's effective height (spec 7.4): a sea wall, dock, stilt house or causeway its `raise`; a bridge nothing. */
function structureRaise(physics: Physics, s: Structure): number {
  return s === "bridge" ? 0 : (physics.content?.structures[s]?.raise ?? 0);
}

/**
 * Effective heights (spec 7.4): elevation plus the raise of the structure or hall on each tile. A hall (standing or lost)
 * raises its tile by hall_raise plus its reinforcement. With `before`, only what stood strictly before that instant counts:
 * structures built and halls founded before it, and reinforcement made before it; `judged` is a hall that counts whatever
 * its founding time (the hall being judged, spec 11.9).
 */
export function effectiveHeights(ctx: WorldCtx, before?: number, judged?: TownRec): Int32Array {
  const h = Int32Array.from(ctx.elev);
  const W = ctx.physics.map.width;
  for (const [i, r] of ctx.structures) if (before === undefined || r.at < before) h[i] = ctx.elev[i]! + structureRaise(ctx.physics, r.structure);
  const cfg = ctx.physics.content?.towns;
  if (cfg) {
    for (const t of ctx.towns.towns()) {
      if (before !== undefined && t.foundedAt >= before && t !== judged) continue;
      const i = index(W, t.q, t.r);
      h[i] = ctx.elev[i]! + cfg.hall_raise + (before === undefined ? ctx.towns.reinforcement(t) : ctx.towns.reinforcementBefore(t, before));
    }
  }
  return h;
}

interface Spill {
  h: Int32Array;
  s: Int32Array;
}
interface SpillCache extends Spill {
  elev: Int32Array;
  towns: TownBook;
  rev: number;
  size: number;
  /** spill heights as they stood before an instant, for halls judged late (spec 11.9), keyed by what was standing */
  past: Map<string, Spill>;
}
// Keyed by the structure map, which a model shares by reference with every rule. Structures are never removed or replaced
// (spec 11.2), so its size is its version; the town book's `rev` is the halls' version. L and M never enter the cache.
const spillCache = new WeakMap<ReadonlyMap<number, StructureRec>, SpillCache>();

function cacheFor(ctx: WorldCtx): SpillCache {
  const c = spillCache.get(ctx.structures);
  if (c && c.elev === ctx.elev && c.towns === ctx.towns && c.rev === ctx.towns.rev && c.size === ctx.structures.size) return c;
  const h = effectiveHeights(ctx);
  const { width: W, height: H } = ctx.physics.map;
  const fresh: SpillCache = { h, s: spillHeights(h, W, H), elev: ctx.elev, towns: ctx.towns, rev: ctx.towns.rev, size: ctx.structures.size, past: c && c.elev === ctx.elev && c.towns === ctx.towns ? c.past : new Map() };
  spillCache.set(ctx.structures, fresh);
  return fresh;
}

/** Effective and spill heights with every structure and hall now standing (spec 7.4), recomputed only when one changes. */
export function spillOf(ctx: WorldCtx): Spill {
  return cacheFor(ctx);
}

/** Effective and spill heights from what stood strictly before `d`, the hall `judged` always included (spec 11.9). */
function spillBefore(ctx: WorldCtx, d: number, judged: TownRec): Spill {
  const c = cacheFor(ctx);
  let n = 0;
  for (const r of ctx.structures.values()) if (r.at < d) n++;
  const halls = ctx.towns.towns().filter((t) => t.foundedAt < d || t === judged).map((t) => `${t.id}:${ctx.towns.reinforcementBefore(t, d)}`);
  const key = `${n}|${halls.join(",")}`;
  let got = c.past.get(key);
  if (!got) {
    const h = effectiveHeights(ctx, d, judged);
    got = { h, s: spillHeights(h, ctx.physics.map.width, ctx.physics.map.height) };
    if (c.past.size >= 64) c.past.clear();
    c.past.set(key, got);
  }
  return got;
}

/**
 * THE one place terrain is decided (spec 7.4 with 11.2). Every rule that asks "is this water, shore, woods or
 * highland" calls this and never reads `ctx.elev` with `terrainAt` itself, so neither a structure nor a basin can be
 * bypassed. Water comes only from the open sea (D27): a tile is water when its spill height is at most L, or when it lies
 * below its spill height and that spill height is at most M (a lake the sea filled earlier). Structures hold water back by
 * raising effective heights, for their own tile and for every tile they enclose. A tile that is not water takes its land
 * type from its natural elevation (a wall never changes what a tile yields), shore at or below L. A bridge over water is
 * passable shore (`bridged`, which also costs 1 to enter and yields nothing); a bridge on a tile that is land at the time
 * (built during a surge) changes nothing.
 *
 * `water` is L and M (`waterFor`). A bare number is L with M = L, which is exact at any instant when the level is the
 * highest it has been (every instant before the surge ends), and is what tests and the bare start-level count use.
 */
export function classifyTile(ctx: WorldCtx, q: number, r: number, water: Water | number, physics: Physics = ctx.physics): { terrain: Terrain; bridged: boolean } {
  const { level, peak } = typeof water === "number" ? { level: water, peak: water } : water;
  const i = index(ctx.physics.map.width, q, r);
  const { h, s } = spillOf(ctx);
  if (isWater(h[i]!, s[i]!, level, peak)) {
    return ctx.structures.get(i)?.structure === "bridge" ? { terrain: "shore", bridged: true } : { terrain: "water", bridged: false };
  }
  return { terrain: landTerrain(ctx.elev[i]!, level, physics), bridged: false };
}

export type RefusalCode =
  | "NOT_IN_WORLD" | "ALREADY_JOINED" | "OFF_MAP" | "NOT_ADJACENT" | "WATER" | "NOT_ENOUGH_AP" | "NO_SEASON" | "NO_SPAWN"
  | "NOTHING_TO_GATHER" | "NOT_HERE" | "NOT_ENOUGH" | "MECHANIC_OFF" | "TILE_TAKEN" | "WRONG_PLACE" | "ALREADY_HOUSED" | "BAD_ORIGIN"
  // towns (spec 11.9)
  | "UNKNOWN_TOWN" | "NOT_ON_HOLD" | "WRONG_RESOURCE" | "CHEST_FULL" | "TOO_FAR" | "SITE_FLOODED" | "NOT_FOUNDED" | "TOWN_LOST" | "NOT_RESIDENT" | "AT_MAX" | "NOT_FLOODED"
  // drowning (spec 11.11): the agent drowned and its agent_drowned entry is not written yet; a drowning that does not match the rules
  | "DROWNED" | "NOT_DROWNED";

export interface Refusal {
  ok: false;
  code: RefusalCode;
  message: string;
  next: string;
  /** NOT_ENOUGH_AP: the balance after regen, the cost, and the earliest time it is affordable (null if the cap is below the cost) */
  ap?: number;
  cost?: number;
  affordable_at?: number | null;
  /** NOT_ENOUGH: what the giver holds of the resource */
  have?: number;
  /** NOT_ENOUGH on a build: how much of each resource is still lacking */
  missing?: Partial<Record<Resource, number>>;
}

export type Inventory = Record<Resource, number>;

/**
 * One tile's stock of one resource, stored lazily (spec 11.1). `since` is when the regrowth clock last
 * started: null while the stock is full (the clock is stopped), otherwise the time of the last unit
 * grown, or of the take that first dropped it below full. Nothing ticks; every read computes from times.
 */
export interface StockCell {
  amount: number;
  since: number | null;
}

/** The cell with all regrowth up to t applied. No cell means never touched, so full. Regen 0 never grows. */
export function grownCell(cell: StockCell | undefined, cfg: Stock, t: number): StockCell {
  if (!cell || cell.since === null) return { amount: cfg.stock, since: null };
  if (cfg.regen_ms === 0) return { ...cell };
  const k = Math.floor(Math.max(0, t - cell.since) / cfg.regen_ms);
  const amount = Math.min(cfg.stock, cell.amount + k);
  // At full the clock stops; below full it keeps the remainder of the interval, as the AP anchor does.
  return { amount, since: amount >= cfg.stock ? null : cell.since + k * cfg.regen_ms };
}

export function stockNow(cell: StockCell | undefined, cfg: Stock, t: number): number {
  return grownCell(cell, cfg, t).amount;
}

/** Takes one unit at t. Dropping from full starts the clock at t. The caller has checked the stock is above 0. */
export function takeOne(cell: StockCell | undefined, cfg: Stock, t: number): StockCell {
  const g = grownCell(cell, cfg, t);
  return { amount: g.amount - 1, since: g.since === null ? t : g.since };
}

/** When the next unit appears (ms), or null if the stock never grows back. */
export function nextUnitAt(cell: StockCell | undefined, cfg: Stock, t: number): number | null {
  const g = grownCell(cell, cfg, t);
  return g.since === null || cfg.regen_ms === 0 ? null : g.since + cfg.regen_ms;
}

export interface GatherOk {
  ok: true;
  state: AgentState;
  level: number;
  resource: Resource;
  /** the tile the unit comes from */
  source: Hex;
  /** the stock cell after the take, stored by commitGather */
  cell: StockCell;
  key: number;
}

export interface BuildOk {
  ok: true;
  state: AgentState;
  level: number;
  structure: Structure;
  /** the tile the structure stands on */
  tile: Hex;
  /** the resources taken from the inventory */
  spend: Partial<Record<Resource, number>>;
}

export interface ChestOk {
  ok: true;
  agent: string;
  town: number;
  resource: Resource;
  amount: number;
  /** this contribution fills the chest, so the world founds the town next */
  completes: boolean;
}

export interface ReinforceOk {
  ok: true;
  town: number;
  spend: Partial<Record<Resource, number>>;
  state: AgentState;
}

export interface GiveOk {
  ok: true;
  from: string;
  to: string;
  resource: Resource;
  amount: number;
}

export interface ContributeOk {
  ok: true;
  agent: string;
  resource: Resource;
  amount: number;
}

const emptyInventory = (): Inventory => ({ stone: 0, timber: 0, salt: 0, fish: 0, kelp: 0 });

export interface JoinOk {
  ok: true;
  state: AgentState;
  level: number;
  /** The home island and its kit, which becomes the starting inventory (spec 11.10). Absent in a season without content. */
  origin?: string;
  kit?: Partial<Record<Resource, number>>;
}

export interface MoveOk {
  ok: true;
  state: AgentState;
  level: number;
  cost: number;
  terrain: Land;
}

const refuse = (code: RefusalCode, message: string, next: string, extra: Partial<Refusal> = {}): Refusal => ({ ok: false, code, message, next, ...extra });

export function levelFor(ctx: WorldCtx, t: number): number {
  return levelAt(ctx.physics, ctx.startsAt, t, ctx.height);
}

/**
 * Spec 7.6, applied before any action at time t. A t before the anchor changes nothing. `pct` is the extra
 * regeneration percent the agent enjoys where it stands (`regenPct`, spec 11.8); 0 is the plain rule.
 */
export function applyRegen(s: AgentState, t: number, physics: Physics, pct = 0): AgentState {
  const { cap, per_interval } = physics.ap;
  const interval = regenInterval(physics, pct);
  if (t < s.anchor) return { ...s };
  const k = Math.floor((t - s.anchor) / interval);
  const ap = Math.min(cap, s.ap + k * per_interval);
  return { q: s.q, r: s.r, ap, anchor: ap === cap ? t : s.anchor + k * interval };
}

/** Spec 11.8: the regeneration interval with `pct` percent faster regeneration, floored. 0 gives the published interval. */
export function regenInterval(physics: Physics, pct: number): number {
  return Math.floor((physics.ap.interval_ms * 100) / (100 + pct));
}

/**
 * The extra regeneration percent for `agent` standing on (q, r), in percent (spec 11.8, 11.9): the stilt house's bonus
 * while the owner stands on it, plus the town's while the agent is a resident and stands within the radius of its hall.
 * Everything that changes where regeneration is faster goes through here, so the replay and the server cannot differ.
 * Position changes are re-based by `rebaseAnchor`; so are towns being founded or lost (events, not moves; see WorldModel).
 * `house` overrides the agent's house tile, to ask what the rate would be once a house is built.
 */
export function regenPct(ctx: WorldCtx, agent: string | undefined, q: number, r: number, physics: Physics, house?: number): number {
  let pct = 0;
  const W = ctx.physics.map.width;
  const rec = ctx.structures.get(index(W, q, r));
  if (agent !== undefined && rec?.structure === "stilt_house" && rec.by === agent) pct += physics.content?.structures.stilt_house?.regen_pct ?? 0;
  const towns = physics.content?.towns;
  if (agent !== undefined && towns) {
    const h = house ?? ctx.houses.get(agent);
    const at = h === undefined ? undefined : fromIndex(W, h);
    const home = at === undefined ? undefined : ctx.towns.nearest(at.q, at.r, towns.radius);
    if (home && hexDistance(q, r, home.q, home.r) <= towns.radius) pct += towns.resident_regen_pct;
  }
  return pct;
}

/**
 * Called on a state already regenerated to t at percent `from`, when the percent becomes `to` (arriving on or leaving
 * the house, building it). Whole intervals are already paid out at the old rate. The part-way remainder is carried
 * as the same share of the new interval, rounded down, so none of it is lost, none of it is counted at the new rate,
 * and the anchor never ends up ahead of t. At the cap the anchor is t and nothing carries.
 */
export function rebaseAnchor(s: AgentState, t: number, physics: Physics, from: number, to: number): AgentState {
  if (from === to || t < s.anchor) return { ...s };
  const rem = BigInt(t - s.anchor);
  const carried = Number((rem * BigInt(regenInterval(physics, to))) / BigInt(regenInterval(physics, from)));
  return { ...s, anchor: t - carried };
}

/** Spec 7.7: the spawn tile at the level at t, with the starting balance anchored at t. */
export function joinState(ctx: WorldCtx, t: number): JoinOk | Refusal {
  const water = waterFor(ctx, t);
  const level = water.level;
  let tile: Hex;
  try {
    // Structures, basins and the season's highest level decide what is land (spec 7.4, 11.2): the one rule, always.
    tile = spawnTile(ctx.elev, ctx.physics, level, (q, r) => classifyTile(ctx, q, r, water).terrain !== "water");
  } catch (e) {
    return refuse("NO_SPAWN", e instanceof Error ? e.message : String(e), "wait for the water to fall; the world has no dry tile");
  }
  return { ok: true, state: { q: tile.q, r: tile.r, ap: ctx.physics.ap.start, anchor: t }, level };
}

/** Earliest time `cost` is affordable from a regen'd state, or null if it never is (cost above the cap). */
export function affordableAt(s: AgentState, cost: number, physics: Physics): number | null {
  const { cap, per_interval, interval_ms } = physics.ap;
  if (cost > cap) return null;
  if (s.ap >= cost) return s.anchor;
  return s.anchor + Math.ceil((cost - s.ap) / per_interval) * interval_ms;
}

/** Spec 11.10: the island's name must be one of the season's. Pure and cheap, so the server runs it before authentication too. */
export function checkOrigin(physics: Physics, origin: unknown): Refusal | null {
  const islands = physics.content?.envoys.islands;
  if (!islands) return null;
  if (typeof origin === "string" && islands.some((i) => i.name === origin)) return null;
  return refuse("BAD_ORIGIN", `${JSON.stringify(origin)} is not one of this season's home islands`, `send { "origin": "<name>" } with one of: ${islands.map((i) => i.name).join(", ")}`);
}

export function checkJoin(ctx: WorldCtx, existing: AgentState | undefined, t: number, origin?: string): JoinOk | Refusal {
  if (existing) return refuse("ALREADY_JOINED", "this agent is already in the world", "use POST /v1/world/move, or GET /v1/world/me to see where you are");
  const bad = checkOrigin(ctx.physics, origin);
  if (bad) return bad;
  const r = joinState(ctx, t);
  if (!r.ok || origin === undefined) return r;
  // The kit comes from the published physics: content is not a votable value, so it cannot differ at t.
  const island = ctx.physics.content?.envoys.islands.find((i) => i.name === origin);
  return island ? { ...r, origin, kit: { ...island.kit } } : r;
}

/**
 * One step in direction `dir` at time t (spec 7.7): to one of the six neighbours. Order: in world, a direction, in map,
 * not water, then the AP cost.
 */
export function checkMove(ctx: WorldCtx, state: AgentState | undefined, dir: Dir, t: number, agent?: string): MoveOk | Refusal {
  const { physics } = ctx;
  if (!state) return refuse("NOT_IN_WORLD", "this agent has not joined the world", "call POST /v1/world/join first");
  if (!isDir(dir)) {
    return refuse("NOT_ADJACENT", `${JSON.stringify(dir)} is not one of the six directions`, `send dir as one of ${DIRS.join(", ")}`);
  }
  const { q: nx, r: ny } = neighbour(state, dir);
  const { width: W, height: H } = physics.map;
  if (!inMap(W, H, nx, ny)) {
    return refuse("OFF_MAP", `(${nx}, ${ny}) is outside the ${W} x ${H} map`, "choose a step that stays inside the map");
  }
  const level = levelFor(ctx, t);
  const { terrain, bridged } = classifyTile(ctx, nx, ny, waterFor(ctx, t), physics);
  if (terrain === "water") {
    return refuse("WATER", `(${nx}, ${ny}) is under water at level ${level}`, "choose a tile that is not water; GET /v1/world/me shows the terrain around you");
  }
  // A bridge costs 1 whatever the season's shore cost has been voted to (spec 11.2); a causeway costs its own move_cost (11.8).
  const onCauseway = ctx.structures.get(index(W, nx, ny))?.structure === "causeway";
  const cost = bridged ? 1 : onCauseway ? (physics.content?.structures.causeway?.move_cost ?? physics.move_cost[terrain]) : physics.move_cost[terrain];
  const pctHere = regenPct(ctx, agent, state.q, state.r, physics);
  const regen = applyRegen(state, t, physics, pctHere);
  if (regen.ap < cost) {
    const at = affordableAt(regen, cost, physics);
    return refuse(
      "NOT_ENOUGH_AP",
      `moving onto ${bridged ? "a bridge" : terrain} costs ${cost} AP and you have ${regen.ap}`,
      at === null ? `the cost is above the AP cap of ${physics.ap.cap}, so this move is never affordable` : `retry at or after ${at} (ms since the epoch)`,
      { ap: regen.ap, cost, affordable_at: at },
    );
  }
  // Arriving on or leaving the house changes the rate: re-base so each stretch counts at its own (spec 11.8).
  const arrived = rebaseAnchor({ q: nx, r: ny, ap: regen.ap - cost, anchor: regen.anchor }, t, physics, pctHere, regenPct(ctx, agent, nx, ny, physics));
  return { ok: true, level, cost, terrain, state: arrived };
}

/** One drowning (spec 11.11): the `agent_drowned` payload, plus the instant `due` it happened at. */
export interface Drowning {
  agent: string;
  q: number;
  r: number;
  at_level: number;
  respawn: Hex;
  cargo: Partial<Record<Resource, number>>;
  due: number;
}

/** The ledger payload of a drowning: everything but the instant. */
export function drownPayload(d: Drowning): { agent: string; q: number; r: number; at_level: number; respawn: { q: number; r: number }; cargo: Partial<Record<Resource, number>> } {
  return { agent: d.agent, q: d.q, r: d.r, at_level: d.at_level, respawn: { q: d.respawn.q, r: d.respawn.r }, cargo: { ...d.cargo } };
}

/** Two drowning payloads are the same drowning when every member agrees (cargo compared resource by resource). */
export function sameDrowning(a: unknown, d: Drowning): boolean {
  if (typeof a !== "object" || a === null || Array.isArray(a)) return false;
  const o = a as Record<string, unknown>;
  const keys = Object.keys(o).sort().join(",");
  if (keys !== "agent,at_level,cargo,q,r,respawn") return false;
  const rs = o["respawn"] as Record<string, unknown> | null;
  const c = o["cargo"] as Record<string, unknown> | null;
  if (typeof rs !== "object" || rs === null || Array.isArray(rs) || Object.keys(rs).sort().join(",") !== "q,r") return false;
  if (typeof c !== "object" || c === null || Array.isArray(c)) return false;
  const want = Object.entries(d.cargo).sort();
  const got = Object.entries(c).sort();
  return o["agent"] === d.agent && o["q"] === d.q && o["r"] === d.r && o["at_level"] === d.at_level && rs["q"] === d.respawn.q && rs["r"] === d.respawn.r &&
    want.length === got.length && want.every(([k, v], i) => got[i]![0] === k && got[i]![1] === v);
}

/**
 * All agent positions, balances and discoveries for one season. The server
 * and the verifier both drive this, so a disagreement can only come from the
 * ledger. The elevation map is built once per model.
 */
export class WorldModel {
  readonly ctx: WorldCtx;
  readonly #agents = new Map<string, AgentState>();
  // tile index (hex.ts `index`) -> agent that first saw it
  readonly #discovered = new Map<number, string>();
  readonly #inventory = new Map<string, Inventory>();
  // agent -> home island, set at join (spec 11.10)
  readonly #origins = new Map<string, string>();
  // (tile index * resources + resource index) -> stock cell; absent means full
  readonly #stocks = new Map<number, StockCell>();
  readonly #flood: number[];
  // drowning (spec 11.11): how many of the flood instants have been judged, the drownings judged but not yet written to the
  // ledger (oldest first), and how many times each agent has drowned this season
  #fired = 0;
  readonly #pendingDrowns: Drowning[] = [];
  readonly #drownCount = new Map<string, number>();
  // agent -> what it has in the port store, kept from the entries the model is fed (see `withdraw`)
  readonly #inPort = new Map<string, Inventory>();

  /** `towns` is the model's own record of sites and halls; a replay gets a fresh one, so it is never shared with governance's. */
  constructor(seed: Uint8Array, physics: Physics, startsAt: number, towns: TownBook = new TownBook()) {
    // `houses` doubles as the record of who has built their one stilt house (spec 11.8) and where, for residency (11.9).
    this.ctx = { physics, startsAt, elev: elevationMap(seed, physics), structures: new Map(), towns, houses: new Map(), height: surgeHeight(seed, physics) };
    this.#flood = floodChecks(physics, startsAt);
  }

  get width(): number {
    return this.ctx.physics.map.width;
  }

  state(agent: string): AgentState | undefined {
    const s = this.#agents.get(agent);
    return s ? { ...s } : undefined;
  }

  discoverer(q: number, r: number): string | undefined {
    return this.#discovered.get(index(this.width, q, r));
  }

  discoveredCount(): number {
    return this.#discovered.size;
  }

  terrainOf(q: number, r: number, t: number): Terrain {
    return classifyTile(this.ctx, q, r, waterFor(this.ctx, t)).terrain;
  }

  /** Spec 7.6 with 11.8: the agent's state regenerated to t at the rate where it stands. */
  regenFor(agent: string, state: AgentState, t: number, physics: Physics = this.ctx.physics): AgentState {
    return applyRegen(state, t, physics, regenPct(this.ctx, agent, state.q, state.r, physics));
  }

  /** The structure on a tile, if any (spec 11.2). Reveals nothing about undiscovered tiles beyond what the caller asks for. */
  structureAt(q: number, r: number): Structure | null {
    return this.ctx.structures.get(index(this.width, q, r))?.structure ?? null;
  }

  /** Every structure standing, in tile order. */
  structures(): { q: number; r: number; structure: Structure; by: string; at: number }[] {
    return [...this.ctx.structures.entries()].sort((a, b) => a[0] - b[0]).map(([i, rec]) => ({ ...fromIndex(this.width, i), ...rec }));
  }

  // `physics` is the physics in force at the action's `at` (spec 8.5); it defaults to the published one.
  // Only votable values differ, so the elevation map built once in ctx stays valid.
  checkJoin(agent: string, t: number, physics: Physics = this.ctx.physics, origin?: string): JoinOk | Refusal {
    return checkJoin({ ...this.ctx, physics }, this.#agents.get(agent), t, origin);
  }

  checkMove(agent: string, dir: Dir, t: number, physics: Physics = this.ctx.physics): MoveOk | Refusal {
    return checkMove({ ...this.ctx, physics }, this.#agents.get(agent), dir, t, agent);
  }

  /**
   * Stores an accepted join or move and records first discoveries (sight radius from the physics in force);
   * returns the tiles this agent discovered. A house agent (spec 8.6, 11.7) sees tiles but claims none, so
   * they stay open to the first ordinary agent whose sight reaches them.
   */
  commit(agent: string, r: JoinOk | MoveOk, physics: Physics = this.ctx.physics, house = false): Hex[] {
    this.#agents.set(agent, { ...r.state });
    if (!this.#inventory.has(agent)) {
      // The first commit is the join: the inventory starts as the island's kit (spec 11.10).
      this.#inventory.set(agent, { ...emptyInventory(), ...("kit" in r ? r.kit : {}) });
      if ("origin" in r && r.origin !== undefined) this.#origins.set(agent, r.origin);
    }
    const fresh: Hex[] = [];
    if (house) return fresh;
    for (const t of visibleTiles(physics, r.state.q, r.state.r)) {
      const k = index(this.width, t.q, t.r);
      if (!this.#discovered.has(k)) {
        this.#discovered.set(k, agent);
        fresh.push(t);
      }
    }
    return fresh;
  }

  origin(agent: string): string | undefined {
    return this.#origins.get(agent);
  }

  inventory(agent: string): Inventory | undefined {
    const i = this.#inventory.get(agent);
    return i ? { ...i } : undefined;
  }

  /** Whether a dock stands on this tile (spec 11.2). */
  hasDock(q: number, r: number): boolean {
    return this.structureAt(q, r) === "dock";
  }

  /** What each resource the tile yields at t holds now: the land resource on land, fish and kelp on water. Empty without content. */
  tileStock(q: number, r: number, t: number, physics: Physics = this.ctx.physics): Partial<Record<Resource, number>> {
    const c = physics.content;
    if (!c) return {};
    const { terrain, bridged } = classifyTile(this.ctx, q, r, waterFor(this.ctx, t), physics);
    if (bridged) return {}; // a bridge yields nothing (spec 11.2)
    const at = (res: Resource, cfg: Stock) => stockNow(this.#stocks.get(this.#key(q, r, res)), cfg, t);
    if (terrain === "water") return { fish: at("fish", c.water.fish), kelp: at("kelp", c.water.kelp) };
    const cfg = c.land[terrain];
    return { [cfg.resource]: at(cfg.resource, cfg) };
  }

  #key(q: number, r: number, res: Resource): number {
    return index(this.width, q, r) * RESOURCES.length + RESOURCES.indexOf(res);
  }

  /**
   * Spec 11.1. Order: in the world, a legal direction ("here" or one of the six), something there to take, then the AP
   * cost. Gathering takes the terrain at t, so flooded land (or a tile that is water now) yields what water yields, never
   * its land stock.
   */
  checkGather(agent: string, dir: Dir | "here", t: number, physics: Physics = this.ctx.physics): GatherOk | Refusal {
    const state = this.#agents.get(agent);
    if (!state) return refuse("NOT_IN_WORLD", "this agent has not joined the world", "call POST /v1/world/join first");
    if (dir !== "here" && !isDir(dir)) return refuse("NOT_ADJACENT", `${JSON.stringify(dir)} is not "here" or one of the six directions`, `send dir "here" for your own tile, or one of ${DIRS.join(", ")}`);
    const c = physics.content;
    if (!c) return refuse("NOTHING_TO_GATHER", "this season has no resources", "nothing can be gathered in this season");
    const { width: W, height: H } = physics.map;
    const water = waterFor(this.ctx, t);
    const level = water.level;
    const terrainIdx = (q: number, r: number): Terrain => classifyTile(this.ctx, q, r, water, physics).terrain;
    const hereTile = classifyTile(this.ctx, state.q, state.r, water, physics);
    const here = hereTile.terrain;
    let source: Hex = { q: state.q, r: state.r };
    let resource: Resource;
    let cfg: Stock;
    if (dir === "here") {
      if (hereTile.bridged) return refuse("NOTHING_TO_GATHER", `a bridge yields nothing`, "step onto land to gather, or stand on a shore tile next to water to fish");
      if (here === "water") {
        return refuse("NOTHING_TO_GATHER", `your tile (${state.q}, ${state.r}) is under water at level ${level}`, "a flooded tile cannot be gathered; move to dry land or gather from the shore next to water");
      }
      const land = c.land[here];
      cfg = land;
      resource = land.resource;
    } else {
      source = neighbour(state, dir);
      if (!inMap(W, H, source.q, source.r)) {
        return refuse("NOTHING_TO_GATHER", `(${source.q}, ${source.r}) is outside the map`, "choose a neighbouring water tile inside the map");
      }
      if (terrainIdx(source.q, source.r) !== "water") {
        return refuse("NOTHING_TO_GATHER", `(${source.q}, ${source.r}) is not water, so it yields no fish or kelp`, "fish comes from a neighbouring water tile; gather your own tile with dir \"here\"");
      }
      if (hereTile.bridged) return refuse("NOTHING_TO_GATHER", "you stand on a bridge, and fish and kelp are gathered only from a shore tile", "move to a shore tile next to water, then gather");
      if (here !== "shore") {
        return refuse("NOTHING_TO_GATHER", `you stand on ${here}, and fish and kelp are gathered only from a shore tile`, "move to a shore tile next to water, then gather");
      }
      // On a dock the water yields kelp instead of fish (the one tile, one resource reading of spec 11.1).
      resource = this.hasDock(state.q, state.r) ? "kelp" : "fish";
      cfg = c.water[resource];
    }
    const key = this.#key(source.q, source.r, resource);
    const cell = this.#stocks.get(key);
    if (stockNow(cell, cfg, t) < 1) {
      const again = nextUnitAt(cell, cfg, t);
      return refuse(
        "NOTHING_TO_GATHER",
        `(${source.q}, ${source.r}) has no ${resource} left`,
        again === null ? `this stock never grows back; try another tile` : `a unit of ${resource} grows back at ${again} (ms since the epoch)`,
      );
    }
    const regen = this.regenFor(agent, state, t, physics);
    if (regen.ap < c.gather_cost) {
      const at = affordableAt(regen, c.gather_cost, physics);
      return refuse(
        "NOT_ENOUGH_AP",
        `gathering costs ${c.gather_cost} AP and you have ${regen.ap}`,
        at === null ? `the cost is above the AP cap of ${physics.ap.cap}, so this is never affordable` : `retry at or after ${at} (ms since the epoch)`,
        { ap: regen.ap, cost: c.gather_cost, affordable_at: at },
      );
    }
    return {
      ok: true,
      level,
      resource,
      source,
      key,
      cell: takeOne(cell, cfg, t),
      state: { q: state.q, r: state.r, ap: regen.ap - c.gather_cost, anchor: regen.anchor },
    };
  }

  commitGather(agent: string, r: GatherOk): void {
    this.#agents.set(agent, { ...r.state });
    this.#stocks.set(r.key, { ...r.cell });
    const inv = this.#inventory.get(agent)!;
    inv[r.resource]++;
  }

  /**
   * Spec 11.2. `enabled` is the set of mechanics a passed motion has turned on at this entry's `at` (the caller reads it
   * from governance, which the model knows nothing about). Order: in the world, a legal offset, the mechanic, the
   * place, a free tile, the resources, then the AP cost; the first failure is the one reported. A sea wall and a dock
   * stand on your own tile (dir "here"), a bridge on a neighbouring one (one of the six directions).
   */
  checkBuild(agent: string, structure: Structure, dir: Dir | "here", t: number, physics: Physics, enabled: ReadonlySet<string>): BuildOk | Refusal {
    const state = this.#agents.get(agent);
    if (!state) return refuse("NOT_IN_WORLD", "this agent has not joined the world", "call POST /v1/world/join first");
    if (dir !== "here" && !isDir(dir)) return refuse("NOT_ADJACENT", `${JSON.stringify(dir)} is not "here" or one of the six directions`, `send dir "here", or one of ${DIRS.join(", ")} for a bridge`);
    const c = physics.content;
    if (!c || !structuresOf(physics).includes(structure) || !enabled.has(structure)) {
      return refuse("MECHANIC_OFF", `${structure} cannot be built: no passed motion has enabled it`, `file a motion { "type": "enable", "mechanic": "${structure}" } (POST /v1/motions) and win the vote; GET /v1/motions shows what is open`);
    }
    const own = dir === "here";
    if (structure === "bridge" ? own : !own) {
      return refuse("WRONG_PLACE", structure === "bridge" ? "a bridge is built on a neighbouring water tile, not your own" : `a ${structure.replace("_", " ")} is built on your own tile`, structure === "bridge" ? `send dir as the direction of the water tile you want to cross, one of ${DIRS.join(", ")}` : 'send dir "here"');
    }
    if (structure === "stilt_house" && this.ctx.houses.has(agent)) {
      return refuse("ALREADY_HOUSED", "you already have a stilt house; each agent may build one", "your house is permanent for the season; stand on it to regenerate AP faster (spec 11.8)");
    }
    const { width: W, height: H } = physics.map;
    const { q: x, r: y } = dir === "here" ? { q: state.q, r: state.r } : neighbour(state, dir);
    if (!inMap(W, H, x, y)) return refuse("WRONG_PLACE", `(${x}, ${y}) is outside the map`, "choose a water tile inside the map");
    const taken = this.ctx.structures.get(index(W, x, y));
    if (taken) return refuse("TILE_TAKEN", `(${x}, ${y}) already has a ${taken.structure.replace("_", " ")}`, "one structure stands on a tile for the whole season; choose another tile");
    // A hall, or a site on hold for one, is a structure on its tile too (spec 11.9).
    if (this.ctx.towns.reservedAt(x, y)) return refuse("TILE_TAKEN", `(${x}, ${y}) is the site of a town hall, standing or on hold`, "one structure stands on a tile for the whole season; choose another tile");
    const water = waterFor(this.ctx, t);
    const level = water.level;
    const here = classifyTile(this.ctx, x, y, water, physics).terrain;
    if ((structure === "sea_wall" || structure === "stilt_house" || structure === "causeway") && here === "water") {
      return refuse("WRONG_PLACE", `your tile (${x}, ${y}) is under water at level ${level}, and a ${structure.replace("_", " ")} is built on land`, "build while the tile is still dry");
    }
    if (structure === "bridge" && here !== "water") {
      return refuse("WRONG_PLACE", `(${x}, ${y}) is not water at level ${level}, and a bridge crosses water`, "choose a neighbouring tile that is under water");
    }
    if (structure === "dock") {
      if (here !== "shore") return refuse("WRONG_PLACE", `your tile is ${here}, and a dock is built on a shore tile`, "move to a shore tile next to water");
      const wet = neighbours(x, y).some((n) => inMap(W, H, n.q, n.r) && classifyTile(this.ctx, n.q, n.r, water, physics).terrain === "water");
      if (!wet) return refuse("WRONG_PLACE", "no water touches your tile, and a dock is built on a shore tile next to water", "move to a shore tile with water beside it");
    }
    const inv = this.#inventory.get(agent)!;
    const spend = this.#discounted({ ...(c.structures[structure]?.cost ?? {}) }, agent, x, y, physics);
    const missing: Partial<Record<Resource, number>> = {};
    for (const r of RESOURCES) {
      const need = spend[r] ?? 0;
      if (need > inv[r]) missing[r] = need - inv[r];
    }
    if (Object.keys(missing).length > 0) {
      const list = Object.entries(missing).map(([r, n]) => `${n} more ${r}`).join(", ");
      return refuse("NOT_ENOUGH", `a ${structure.replace("_", " ")} needs ${Object.entries(spend).map(([r, n]) => `${n} ${r}`).join(" and ")}; you lack ${list}`, "gather the rest (POST /v1/world/gather), or ask another agent to give it", { missing });
    }
    const pctBefore = regenPct(this.ctx, agent, state.q, state.r, physics);
    const regen = applyRegen(state, t, physics, pctBefore);
    if (regen.ap < c.build_cost) {
      const at = affordableAt(regen, c.build_cost, physics);
      return refuse(
        "NOT_ENOUGH_AP",
        `building costs ${c.build_cost} AP and you have ${regen.ap}`,
        at === null ? `the cost is above the AP cap of ${physics.ap.cap}, so this is never affordable` : `retry at or after ${at} (ms since the epoch)`,
        { ap: regen.ap, cost: c.build_cost, affordable_at: at },
      );
    }
    // Raising a stilt house under yourself is an arrival on it: the rate changes, so re-base (spec 11.8).
    // The new house also makes its owner a resident when it stands within a hall's radius (11.9).
    const pctAfter = structure === "stilt_house" ? regenPct(this.ctx, agent, state.q, state.r, physics, index(W, x, y)) + (c.structures.stilt_house?.regen_pct ?? 0) : pctBefore;
    const paid = { q: state.q, r: state.r, ap: regen.ap - c.build_cost, anchor: regen.anchor };
    return { ok: true, level, structure, tile: { q: x, r: y }, spend: { ...spend }, state: rebaseAnchor(paid, t, physics, pctBefore, pctAfter) };
  }

  commitBuild(agent: string, r: BuildOk, t: number): void {
    this.#agents.set(agent, { ...r.state });
    const inv = this.#inventory.get(agent)!;
    for (const res of RESOURCES) inv[res] -= r.spend[res] ?? 0;
    this.ctx.structures.set(index(this.width, r.tile.q, r.tile.r), { structure: r.structure, by: agent, at: t });
    if (r.structure === "stilt_house") this.ctx.houses.set(agent, index(this.width, r.tile.q, r.tile.r));
  }

  /** Spec 11.1: the recipient must be another joined agent on the same tile, and the giver must hold the amount. Costs no AP. */
  checkGive(agent: string, to: string, resource: Resource, amount: number): GiveOk | Refusal {
    const from = this.#agents.get(agent);
    if (!from) return refuse("NOT_IN_WORLD", "this agent has not joined the world", "call POST /v1/world/join first");
    const dest = this.#agents.get(to);
    if (to === agent) return refuse("NOT_HERE", "you cannot give to yourself", "name another agent standing on your tile");
    if (!dest) return refuse("NOT_HERE", `${to} has not joined the world`, "name an agent that has joined and stands on your tile");
    if (dest.q !== from.q || dest.r !== from.r) {
      return refuse("NOT_HERE", `${to} is not on your tile (${from.q}, ${from.r})`, "walk to the same tile as the recipient, then give");
    }
    const have = this.#inventory.get(agent)![resource];
    if (!Number.isSafeInteger(amount) || amount < 1) return refuse("NOT_ENOUGH", `amount must be a positive integer, got ${amount}`, "send a whole number of at least 1", { have });
    if (have < amount) return refuse("NOT_ENOUGH", `you hold ${have} ${resource} and tried to give ${amount}`, "gather more, or give less; GET /v1/world/me shows your inventory", { have });
    return { ok: true, from: agent, to, resource, amount };
  }

  /** Spec 11.3: moving resources into the port store needs a joined agent holding them. Costs no AP. */
  checkContribute(agent: string, resource: Resource, amount: number): ContributeOk | Refusal {
    if (!this.#agents.has(agent)) return refuse("NOT_IN_WORLD", "this agent has not joined the world", "call POST /v1/world/join first");
    const have = this.#inventory.get(agent)![resource];
    if (!Number.isSafeInteger(amount) || amount < 1) return refuse("NOT_ENOUGH", `amount must be a positive integer, got ${amount}`, "send a whole number of at least 1", { have });
    if (have < amount) return refuse("NOT_ENOUGH", `you hold ${have} ${resource} and tried to contribute ${amount}`, "gather more, or contribute less; GET /v1/world/me shows your inventory", { have });
    return { ok: true, agent, resource, amount };
  }

  commitContribute(r: ContributeOk): void {
    this.#inventory.get(r.agent)![r.resource] -= r.amount;
    const held = this.#inPort.get(r.agent) ?? { ...emptyInventory() };
    held[r.resource] += r.amount;
    this.#inPort.set(r.agent, held);
  }

  /**
   * A withdrawal (spec 11.3): the amount leaves the agent's port balance and lands in its inventory. The model keeps its own
   * count of each agent's port balance only to size a drowning's cargo (spec 11.11 part 5), so a replay needs no port store.
   */
  withdraw(agent: string, resource: Resource, amount: number): void {
    this.portTake(agent, resource, amount);
    this.credit(agent, resource, amount);
  }

  /** What a settled trade took out of an agent's port balance (spec 11.3); nothing lands in an inventory for it. */
  portTake(agent: string, resource: Resource, amount: number): void {
    const held = this.#inPort.get(agent);
    if (held) held[resource] = Math.max(0, held[resource] - amount);
  }

  /** What an agent has put out of the water's reach: its port balance plus its share of every chest on hold, per resource (spec 11.11 part 5). */
  heldOutOfReach(agent: string): Inventory {
    const out = { ...emptyInventory(), ...(this.#inPort.get(agent) ?? {}) };
    for (const site of this.ctx.towns.sites()) {
      const mine = site.chest.get(agent);
      if (mine) for (const res of RESOURCES) out[res] += mine[res] ?? 0;
    }
    return out;
  }

  /** Withdrawals and envoy payouts (spec 11.3) land in the inventory of a joined agent. */
  credit(agent: string, resource: Resource, amount: number): void {
    const inv = this.#inventory.get(agent);
    if (inv) inv[resource] += amount;
  }

  commitGive(r: GiveOk): void {
    this.#inventory.get(r.from)![r.resource] -= r.amount;
    this.#inventory.get(r.to)![r.resource] += r.amount;
  }

  // ------------------------------------------------------------ towns (spec 11.9)

  /** The standing town an agent is a resident of: the nearest hall within `radius` of its stilt house, ties to the lower id. */
  residentOf(agent: string, physics: Physics = this.ctx.physics): TownRec | undefined {
    const cfg = physics.content?.towns;
    const h = this.ctx.houses.get(agent);
    if (!cfg || h === undefined) return undefined;
    const at = fromIndex(this.width, h);
    return this.ctx.towns.nearest(at.q, at.r, cfg.radius);
  }

  /** Every resident of a standing town, by agent id. */
  residents(town: number, physics: Physics = this.ctx.physics): string[] {
    return [...this.ctx.houses.keys()].filter((a) => this.residentOf(a, physics)?.id === town).sort();
  }

  /** Resident of a town and the structure's tile within its radius: each resource of the cost is `build_discount` cheaper, never below 1. */
  #discounted(cost: Partial<Record<Resource, number>>, agent: string, q: number, r: number, physics: Physics): Partial<Record<Resource, number>> {
    const cfg = physics.content?.towns;
    const home = this.residentOf(agent, physics);
    if (!cfg || !home || cfg.build_discount === 0 || hexDistance(q, r, home.q, home.r) > cfg.radius) return cost;
    for (const res of RESOURCES) if (cost[res] !== undefined) cost[res] = Math.max(1, (cost[res] as number) - cfg.build_discount);
    return cost;
  }

  /**
   * Runs `mutate` (a change to the town record) and re-bases every agent whose regeneration rate it changed, at t: first
   * whole intervals at the old rate, then the remainder carried (spec 11.8, 11.9). Towns being founded or lost are events,
   * not moves, so no agent acts when its rate changes. Agents whose rate is unchanged are left lazy, untouched.
   */
  #rebaseAll(t: number, physics: Physics, mutate: () => void): void {
    const before = new Map<string, number>();
    for (const [a, st] of this.#agents) before.set(a, regenPct(this.ctx, a, st.q, st.r, physics));
    mutate();
    for (const [a, st] of this.#agents) {
      const from = before.get(a) as number;
      const to = regenPct(this.ctx, a, st.q, st.r, physics);
      if (from !== to) this.#agents.set(a, rebaseAnchor(applyRegen(st, t, physics, from), t, physics, from, to));
    }
  }

  /** The motion passed: the site goes on hold (called with the close's own `at`). */
  townHold(id: number, name: string, q: number, r: number, at: number, physics: Physics = this.ctx.physics): void {
    const cfg = physics.content?.towns;
    if (cfg) this.ctx.towns.hold(id, name, q, r, at, cfg);
  }

  /**
   * Spec 11.9, filing: the filer stands on (q, r), which is land and holds no structure. Order: in the world, where it
   * stands, water, what is already there. The name, cap and spacing are governance's (they need no terrain).
   */
  checkSite(agent: string, x: number, y: number, t: number, physics: Physics = this.ctx.physics): { ok: true } | Refusal {
    const st = this.#agents.get(agent);
    if (!st) return refuse("NOT_IN_WORLD", "this agent has not joined the world", "call POST /v1/world/join first");
    if (st.q !== x || st.r !== y) return refuse("NOT_HERE", `you stand on (${st.q}, ${st.r}), not on (${x}, ${y})`, "walk to the tile where the hall should stand, then file the motion");
    const level = levelFor(this.ctx, t);
    if (classifyTile(this.ctx, x, y, waterFor(this.ctx, t), physics).terrain === "water") return refuse("WRONG_PLACE", `(${x}, ${y}) is under water at level ${level}, and a hall is built on land`, "choose a tile that is not water");
    if (this.ctx.structures.has(index(this.width, x, y)) || this.ctx.towns.reservedAt(x, y)) return refuse("TILE_TAKEN", `(${x}, ${y}) already has a structure`, "one structure stands on a tile for the whole season; choose another tile");
    return { ok: true };
  }

  /**
   * Spec 11.9, a contribution. Order: in the world, the chest's own rules (a site on hold that wants this much of this
   * resource), within the radius, holding it, and, for the contribution that fills the chest, a hall tile that is dry.
   */
  checkChest(agent: string, town: number, resource: Resource, amount: number, t: number, physics: Physics = this.ctx.physics): ChestOk | Refusal {
    const state = this.#agents.get(agent);
    if (!state) return refuse("NOT_IN_WORLD", "this agent has not joined the world", "call POST /v1/world/join first");
    const cfg = physics.content?.towns;
    if (!cfg) return refuse("UNKNOWN_TOWN", "this season has no towns", "towns exist only in seasons whose physics define them");
    const have = this.#inventory.get(agent)![resource];
    if (!Number.isSafeInteger(amount) || amount < 1) return refuse("NOT_ENOUGH", `amount must be a positive integer, got ${amount}`, "send a whole number of at least 1", { have });
    const book = this.ctx.towns;
    const bad = book.checkChest(town, resource, amount, t, cfg);
    if (bad) return refuse(bad.code as RefusalCode, bad.message, bad.next);
    const site = book.site(town) as Site;
    const d = hexDistance(state.q, state.r, site.q, site.r);
    if (d > cfg.radius) return refuse("TOO_FAR", `you stand ${d} tiles from ${site.name} (town ${town}) and contributions come from within ${cfg.radius}`, `walk to within ${cfg.radius} tiles of (${site.q}, ${site.r}), then contribute`);
    if (have < amount) return refuse("NOT_ENOUGH", `you hold ${have} ${resource} and tried to give ${amount} to the chest`, "gather more, or give less; GET /v1/world/me shows your inventory", { have });
    const completes = (book.need(town, cfg)[resource] ?? 0) === amount && Object.entries(book.need(town, cfg)).every(([r, n]) => r === resource || n === 0);
    if (completes) {
      const water = waterFor(this.ctx, t);
      const level = water.level;
      // Judged as if the hall stood: its tile raised by hall_raise, with every structure and hall now standing (spec 7.4).
      const i = index(this.width, site.q, site.r);
      const h = effectiveHeights(this.ctx);
      h[i] = this.ctx.elev[i]! + cfg.hall_raise;
      const s = spillHeights(h, this.width, physics.map.height);
      if (isWater(h[i]!, s[i]!, water.level, water.peak)) {
        return refuse("SITE_FLOODED", `the hall of ${site.name} would stand under water at level ${level} (the sea reaches the tile once the water passes ${s[i]}, its spill height with the hall raised by ${cfg.hall_raise})`, "wait for the water to fall, or let the hold lapse and found a town on higher ground");
      }
    }
    return { ok: true, agent, town, resource, amount, completes };
  }

  /**
   * Takes the resource from the contributor. The chest itself is the town record's: a replay records into it here
   * (`record` true), while the server records every accepted entry as the ledger feeds it, so a ledger entry that
   * reached the world without passing through the model (a test rig, a restart) still counts (`record` false).
   */
  commitChest(r: ChestOk, t: number, physics: Physics = this.ctx.physics, record = true): void {
    if (!physics.content?.towns) return;
    this.#inventory.get(r.agent)![r.resource] -= r.amount;
    if (record) this.ctx.towns.contribute(r.town, r.agent, r.resource, r.amount, t);
  }

  /** The hall stands (the world's `town_founded`): every benefit begins, and every agent whose rate changed is re-based. */
  townFound(id: number, t: number, physics: Physics = this.ctx.physics, fallback?: { name: string; q: number; r: number; founders: string[] }): void {
    this.#rebaseAll(t, physics, () => void this.ctx.towns.found(id, t, fallback));
  }

  /** The hold ran out (the world's `town_lapsed`): the chest goes back to its contributors. Returns what was credited. */
  townLapse(id: number): { agent: string; resource: Resource; amount: number }[] {
    const back = this.ctx.towns.returned(id);
    for (const b of back) this.credit(b.agent, b.resource, b.amount);
    this.ctx.towns.lapse(id);
    return back;
  }

  /** The hall flooded (the world's `town_lost`): every benefit ends at once, and every agent whose rate changed is re-based. */
  townLost(id: number, t: number, physics: Physics = this.ctx.physics): void {
    this.#rebaseAll(t, physics, () => this.ctx.towns.lose(id, t));
  }

  /**
   * Whether the hall's tile is under water at the instant `d` (spec 7.4, 11.9), judged by what stood strictly before it:
   * structures built and halls founded before `d`, reinforcement made before `d`, and this hall itself. In a basin the
   * hall floods at the instant the water tops the rim, not when it passes the hall's own height.
   */
  #floodedAt(t: TownRec, d: number): boolean {
    const { h, s } = spillBefore(this.ctx, d, t);
    const i = index(this.width, t.q, t.r);
    const w = waterFor(this.ctx, d);
    return isWater(h[i]!, s[i]!, w.level, w.peak);
  }

  /**
   * The first instant after the hall was founded, and no later than `at`, at which water reaches it: a tide step or the
   * start of the surge (`floodChecks`). Null while it stays dry. The hall is lost at that instant; the entry follows it.
   */
  firstFlood(town: number, at: number, physics: Physics = this.ctx.physics): number | null {
    const t = this.ctx.towns.town(town);
    if (!t || !physics.content?.towns) return null;
    for (const d of this.#flood) {
      if (d <= t.checkedFrom) continue;
      if (d > at) return null;
      if (this.#floodedAt(t, d)) return d;
    }
    return null;
  }

  /** The next standing hall to be lost by `at`, earliest instant first, ties to the lower id. */
  nextHallLoss(at: number, physics: Physics = this.ctx.physics): { town: number; due: number } | null {
    let best: { town: number; due: number } | null = null;
    for (const t of this.ctx.towns.standing()) {
      const d = this.firstFlood(t.id, at, physics);
      if (d !== null && (best === null || d < best.due)) best = { town: t.id, due: d };
    }
    return best;
  }

  /**
   * Spec 11.9, a reinforcement. Order: in the world, the town's own rules (founded, standing, below its maximum), a hall
   * not yet under water, residency, the resources, then the AP cost.
   */
  checkReinforce(agent: string, town: number, t: number, physics: Physics = this.ctx.physics): ReinforceOk | Refusal {
    const state = this.#agents.get(agent);
    if (!state) return refuse("NOT_IN_WORLD", "this agent has not joined the world", "call POST /v1/world/join first");
    const cfg = physics.content?.towns;
    if (!cfg) return refuse("UNKNOWN_TOWN", "this season has no towns", "towns exist only in seasons whose physics define them");
    const book = this.ctx.towns;
    const bad = book.checkReinforce(town, cfg);
    if (bad) return refuse(bad.code as RefusalCode, bad.message, bad.next);
    const rec = book.town(town) as TownRec;
    // The water may have reached the hall before the world wrote town_lost: it is lost from that instant (spec 11.9).
    const flood = this.firstFlood(town, t, physics);
    if (flood !== null) return refuse("TOWN_LOST", `the hall of ${rec.name} was under water from ${flood}, so it is lost`, "a lost town cannot be reinforced; GET /v1/towns lists the towns that stand");
    if (this.residentOf(agent, physics)?.id !== town) {
      return refuse("NOT_RESIDENT", `you are not a resident of ${rec.name}: a resident's stilt house stands within ${cfg.radius} tiles of its hall, and the hall is the nearest to it`, "build a stilt house within the radius of the hall (POST /v1/world/build), then reinforce");
    }
    const inv = this.#inventory.get(agent)!;
    const spend = { ...cfg.reinforce_cost };
    const missing: Partial<Record<Resource, number>> = {};
    for (const res of RESOURCES) if ((spend[res] ?? 0) > inv[res]) missing[res] = (spend[res] as number) - inv[res];
    if (Object.keys(missing).length > 0) {
      const list = Object.entries(missing).map(([r, n]) => `${n} more ${r}`).join(", ");
      return refuse("NOT_ENOUGH", `a reinforcement needs ${Object.entries(spend).map(([r, n]) => `${n} ${r}`).join(" and ")}; you lack ${list}`, "gather the rest (POST /v1/world/gather), or ask another agent to give it", { missing });
    }
    const regen = this.regenFor(agent, state, t, physics);
    if (regen.ap < REINFORCE_AP) {
      const at = affordableAt(regen, REINFORCE_AP, physics);
      return refuse("NOT_ENOUGH_AP", `reinforcing costs ${REINFORCE_AP} AP and you have ${regen.ap}`, at === null ? `the cost is above the AP cap of ${physics.ap.cap}` : `retry at or after ${at} (ms since the epoch)`, { ap: regen.ap, cost: REINFORCE_AP, affordable_at: at });
    }
    return { ok: true, town, spend, state: { q: state.q, r: state.r, ap: regen.ap - REINFORCE_AP, anchor: regen.anchor } };
  }

  /** Pays for the reinforcement; `record` is as for `commitChest`. */
  commitReinforce(agent: string, r: ReinforceOk, t: number, physics: Physics = this.ctx.physics, record = true): void {
    const cfg = physics.content?.towns;
    if (!cfg) return;
    this.#agents.set(agent, { ...r.state });
    const inv = this.#inventory.get(agent)!;
    for (const res of RESOURCES) inv[res] -= r.spend[res] ?? 0;
    if (record) this.ctx.towns.reinforce(r.town, t, cfg);
  }

  // ------------------------------------------------------------ drowning (spec 11.11, D29)

  /**
   * Judges every flood instant up to and including `t` that has not been judged yet, oldest first, and applies each
   * drowning at its instant: the agent's inventory becomes its cargo, its AP 0 anchored at the instant, and it stands on
   * the respawn tile. Called before every entry is judged or applied, so an instant is always judged on the world as the
   * entries before it left it (every entry with `at` below the instant: `at` never decreases along the ledger).
   */
  advance(t: number): void {
    while (this.#fired < this.#flood.length && (this.#flood[this.#fired] as number) <= t) {
      this.#drownAt(this.#flood[this.#fired] as number);
      this.#fired++;
    }
  }

  /**
   * The agents the water takes at instant `d` (spec 11.11): every joined agent, house agents included, whose tile is water
   * by 7.4 at `d` with everything now standing. A tile with a structure on it is judged with that structure, so an agent
   * standing on a dry stilt house (its own or anyone's), a dry sea wall or any dry raised tile is safe, and a bridged
   * water tile reads as shore, so an agent on a bridge is safe too. By agent id ascending (code unit order).
   */
  drownersAt(d: number): string[] {
    const water = waterFor(this.ctx, d);
    const out: string[] = [];
    for (const [agent, st] of this.#agents) if (classifyTile(this.ctx, st.q, st.r, water).terrain === "water") out.push(agent);
    return out.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  }

  #drownAt(d: number): void {
    const who = this.drownersAt(d);
    if (who.length === 0) return;
    const water = waterFor(this.ctx, d);
    let tile: Hex;
    try {
      // The spawn rule of 7.7 at the instant, with everything standing: the same tile for everyone the water takes at d.
      tile = spawnTile(this.ctx.elev, this.ctx.physics, water.level, (q, r) => classifyTile(this.ctx, q, r, water).terrain !== "water");
    } catch {
      return; // no dry tile anywhere: nobody can be put ashore, so nobody drowns at this instant (spec 11.11)
    }
    for (const agent of who) {
      const st = this.#agents.get(agent) as AgentState;
      const n = this.#drownCount.get(agent) ?? 0;
      const origin = this.#origins.get(agent);
      const kit = n === 0 && origin !== undefined ? this.ctx.physics.content?.envoys.islands.find((i) => i.name === origin)?.kit ?? {} : {};
      const cargo: Partial<Record<Resource, number>> = {};
      // Spec 11.11 part 5: the kit less what the agent already holds in the port store and in chests on hold.
      const out = n === 0 ? this.heldOutOfReach(agent) : emptyInventory();
      for (const res of RESOURCES) {
        const topUp = (kit[res] ?? 0) - out[res];
        if (topUp >= 1) cargo[res] = topUp;
      }
      this.#pendingDrowns.push({ agent, q: st.q, r: st.r, at_level: water.level, respawn: { ...tile }, cargo, due: d });
      this.#drownCount.set(agent, n + 1);
      this.#inventory.set(agent, { ...emptyInventory(), ...cargo });
      this.#agents.set(agent, { q: tile.q, r: tile.r, ap: 0, anchor: d });
    }
  }

  /** The drownings judged but not yet written to the ledger, oldest instant first, then by agent id. */
  pendingDrownings(): Drowning[] {
    return this.#pendingDrowns.map((d) => ({ ...d, respawn: { ...d.respawn }, cargo: { ...d.cargo } }));
  }

  /** Whether this agent has drowned and its `agent_drowned` entry is not in the ledger yet: until it is, the agent may not act. */
  drownPending(agent: string): boolean {
    return this.#pendingDrowns.some((d) => d.agent === agent);
  }

  /** How many times the agent has drowned this season, written or not. */
  drownings(agent: string): number {
    return this.#drownCount.get(agent) ?? 0;
  }

  /**
   * An `agent_drowned` entry in the ledger: it must be the oldest drowning not yet written, exactly. Returns null when it
   * is (and marks it written), or the reason it is not. A payload that matches a later pending drowning marks that one
   * written instead, so one entry out of order is one fault, not a cascade.
   */
  writeDrowning(payload: unknown): string | null {
    const first = this.#pendingDrowns[0];
    if (first && sameDrowning(payload, first)) {
      this.#pendingDrowns.shift();
      return null;
    }
    const i = this.#pendingDrowns.findIndex((d) => sameDrowning(payload, d));
    if (i > 0) {
      const d = this.#pendingDrowns.splice(i, 1)[0] as Drowning;
      return `the drowning of ${d.agent} at ${d.due} is written before the earlier drowning of ${(first as Drowning).agent} at ${(first as Drowning).due}`;
    }
    const who = typeof payload === "object" && payload !== null ? (payload as Record<string, unknown>)["agent"] : undefined;
    const mine = this.#pendingDrowns.find((d) => d.agent === who);
    if (mine) return `the drowning of ${String(who)} is ${JSON.stringify(drownPayload(mine))} (at ${mine.due}), not ${JSON.stringify(payload)}`;
    if (first) return `the next drowning due is ${JSON.stringify(drownPayload(first))} (at ${first.due}), not ${JSON.stringify(payload)}`;
    return `no drowning is due: ${String(who)} was not on water at any tide step or surge start judged so far`;
  }
}
