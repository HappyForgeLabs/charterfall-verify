// Towns: sites, chests, halls, reinforcement and loss. Spec: spec/PROTOCOL.md 11.9, decision D15.
// Pure bookkeeping shared by governance (cap and spacing at filing and at close), the world model (residency, flooding,
// benefits) and the verifier, so none of them can disagree about what a town is. Nothing here knows terrain, positions of
// agents or the seed: those rules live in world.ts and use this book as their record.
//
// A town's id is the id of the motion that founded it (the seq of its `motion_filed` entry), so it is known the moment
// the motion exists and needs no second numbering.

import { apportion } from "./port.ts";
import { RESOURCES, type Physics, type Resource, type Towns } from "./physics.ts";

/** Hex distance (spec 7.0), the one metric of the whole spec (sight, radius, spacing), from the one geometry module. */
export { hexDistance } from "./hex.ts";
import { hexDistance } from "./hex.ts";

/** Spec 11.9: costing 1 AP to reinforce, besides the resources. */
export const REINFORCE_AP = 1;

export type Amounts = Partial<Record<Resource, number>>;

/** A site on hold: the chest fills until `until` or the hall is founded. */
export interface Site {
  id: number;
  name: string;
  q: number;
  r: number;
  opened: number;
  until: number;
  /** the `at` of the latest contribution, or of the hold when nothing was given yet */
  lastAt: number;
  chest: Map<string, Amounts>;
}

/** A founded town. A lost town keeps its record (and its tile) but never stands again. */
export interface TownRec {
  id: number;
  name: string;
  q: number;
  r: number;
  foundedAt: number;
  /** flood checks start strictly after this instant (the chest that completed the hall) */
  checkedFrom: number;
  founders: string[];
  /** cumulative reinforcement after each reinforce entry, by the entry's `at` */
  reinforced: { at: number; total: number }[];
  lostAt: number | null;
}

export type TownCode = "UNKNOWN_TOWN" | "NOT_ON_HOLD" | "WRONG_RESOURCE" | "CHEST_FULL" | "NOT_FOUNDED" | "TOWN_LOST" | "AT_MAX" | "BAD_CHANGE" | "TOO_CLOSE" | "TOWN_LIMIT";

export interface TownRefusal {
  code: TownCode;
  message: string;
  next: string;
}

const refuse = (code: TownCode, message: string, next: string): TownRefusal => ({ code, message, next });

/** Spec 11.9: 3 to 32 characters of letters, digits and spaces. A name that starts or ends with a space is refused too, so two towns cannot differ by padding. */
export const TOWN_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9 ]{1,30}[A-Za-z0-9]$/;

export function resourceTotals(chest: ReadonlyMap<string, Amounts>): Record<Resource, number> {
  const t = { stone: 0, timber: 0, salt: 0, fish: 0, kelp: 0 };
  for (const a of chest.values()) for (const r of RESOURCES) t[r] += a[r] ?? 0;
  return t;
}

export class TownBook {
  readonly #sites = new Map<number, Site>();
  readonly #towns = new Map<number, TownRec>();
  readonly #lapsed = new Set<number>();
  /** found_town motions filed and not yet closed: each reserves its tile (spec 11.9) */
  readonly #pending = new Map<number, { q: number; r: number }>();
  // Counts every change to the halls or their reinforcement, so a cache of spill heights (spec 7.4) knows when to recompute.
  #rev = 0;

  /** A number that changes whenever a hall is founded or reinforced (or the book is reset). */
  get rev(): number {
    return this.#rev;
  }

  reset(): void {
    this.#rev++;
    this.#pending.clear();
    this.#sites.clear();
    this.#towns.clear();
    this.#lapsed.clear();
  }

  clone(): TownBook {
    const b = new TownBook();
    for (const [k, s] of this.#sites) b.#sites.set(k, { ...s, chest: new Map([...s.chest].map(([a, v]) => [a, { ...v }])) });
    for (const [k, t] of this.#towns) b.#towns.set(k, { ...t, founders: [...t.founders], reinforced: t.reinforced.map((r) => ({ ...r })) });
    for (const k of this.#lapsed) b.#lapsed.add(k);
    for (const [k, v] of this.#pending) b.#pending.set(k, { ...v });
    return b;
  }

  sites(): Site[] {
    return [...this.#sites.values()].sort((a, b) => a.id - b.id);
  }
  towns(): TownRec[] {
    return [...this.#towns.values()].sort((a, b) => a.id - b.id);
  }
  /** Founded and not lost. */
  standing(): TownRec[] {
    return this.towns().filter((t) => t.lostAt === null);
  }
  site(id: number): Site | undefined {
    return this.#sites.get(id);
  }
  town(id: number): TownRec | undefined {
    return this.#towns.get(id);
  }
  /** A site whose hold ran out (or never was one); founded and lost towns are not lapsed. */
  lapsed(id: number): boolean {
    return this.#lapsed.has(id);
  }
  hasHalls(): boolean {
    return this.#towns.size > 0;
  }

  /** Every town ever founded this season (lost ones included) plus every site on hold: what the cap counts. */
  count(): number {
    return this.#towns.size + this.#sites.size;
  }

  /** The hall (founded or lost) standing on a tile, if any. */
  hallAt(q: number, r: number): TownRec | undefined {
    for (const t of this.#towns.values()) if (t.q === q && t.r === r) return t;
    return undefined;
  }
  /** Whether a tile is a site on hold or a hall: no other structure may be built there. */
  reservedAt(q: number, r: number): boolean {
    if (this.hallAt(q, r)) return true;
    for (const s of this.#sites.values()) if (s.q === q && s.r === r) return true;
    for (const p of this.#pending.values()) if (p.q === q && p.r === r) return true;
    return false;
  }

  /** A found_town motion was filed: its tile is taken until it closes (spec 11.9). */
  reserve(id: number, q: number, r: number): void {
    this.#pending.set(id, { q, r });
  }
  /** The motion closed: a passed one becomes a site (`hold` also releases), a failed or void one frees the tile. */
  release(id: number): void {
    this.#pending.delete(id);
  }

  reinforcement(t: TownRec): number {
    return t.reinforced.length === 0 ? 0 : (t.reinforced[t.reinforced.length - 1] as { total: number }).total;
  }
  /** Reinforcement counted from entries strictly before `d`: a hall is judged at an instant by what was done before it. */
  reinforcementBefore(t: TownRec, d: number): number {
    let n = 0;
    for (const r of t.reinforced) if (r.at < d) n = r.total;
    return n;
  }

  // ------------------------------------------------------------ choosing the site

  /**
   * Spec 11.9: the part of a found_town change that needs no terrain: the name, the cap and the spacing. The caller
   * has already checked that the change is the right shape and the tile is on the map.
   */
  checkSite(cfg: Towns, name: string, q: number, r: number): TownRefusal | null {
    if (!TOWN_NAME_RE.test(name)) {
      return refuse("BAD_CHANGE", `town name ${JSON.stringify(name)} must be 3 to 32 characters of letters, digits and spaces, not starting or ending with a space`, "choose a name such as \"Low Harbour\"");
    }
    const taken = [...this.#towns.values(), ...this.#sites.values()].find((t) => t.name.toLowerCase() === name.toLowerCase());
    if (taken) return refuse("BAD_CHANGE", `that name is already used by town ${taken.id}`, "choose a name no other town or site this season uses");
    if (this.count() >= cfg.max) {
      return refuse("TOWN_LIMIT", `this season allows ${cfg.max} towns and ${this.count()} are founded or on hold (a lost town still counts)`, "wait for a site's hold to lapse, or join a town that exists; GET /v1/towns lists them");
    }
    for (const p of this.#pending.values()) {
      if (p.q === q && p.r === r) return refuse("TOO_CLOSE", `(${q}, ${r}) is already named by a found_town motion that is still open (distance 0)`, "choose another tile, or vote on the pending motion; GET /v1/motions?status=open lists it");
    }
    for (const o of [...this.standing(), ...this.#sites.values()]) {
      if (hexDistance(q, r, o.q, o.r) <= 2 * cfg.radius) {
        return refuse("TOO_CLOSE", `(${q}, ${r}) is within ${2 * cfg.radius} tiles of town ${o.id} (hex distance ${hexDistance(q, r, o.q, o.r)})`, `choose a tile more than ${2 * cfg.radius} tiles from every town and site; GET /v1/towns lists them`);
      }
    }
    return null;
  }

  /** The motion passed and still validates: the site is on hold for `site_hold_ms` from the close. */
  hold(id: number, name: string, q: number, r: number, at: number, cfg: Towns): Site {
    this.#pending.delete(id);
    const s: Site = { id, name, q, r, opened: at, until: at + cfg.site_hold_ms, lastAt: at, chest: new Map() };
    this.#sites.set(id, s);
    return s;
  }

  // ------------------------------------------------------------ the chest

  /** What the hall still needs of each resource (zero when covered). */
  need(id: number, cfg: Towns): Amounts {
    const s = this.#sites.get(id);
    const have = s ? resourceTotals(s.chest) : { stone: 0, timber: 0, salt: 0, fish: 0, kelp: 0 };
    const out: Amounts = {};
    for (const r of RESOURCES) {
      const want = cfg.hall_cost[r] ?? 0;
      if (want > 0) out[r] = Math.max(0, want - have[r]);
    }
    return out;
  }

  covers(id: number, cfg: Towns): boolean {
    return this.#sites.has(id) && Object.values(this.need(id, cfg)).every((n) => (n ?? 0) === 0);
  }

  /**
   * Spec 11.9, the part of a contribution that needs no terrain: the site exists, is still on hold at `at`, wants this
   * resource and has room for this much of it. Excess is refused rather than swallowed: the chest is exactly the hall's
   * cost when it fills, so nothing is lost to rounding and a lapse returns what was given.
   */
  checkChest(id: number, resource: Resource, amount: number, at: number, cfg: Towns): TownRefusal | null {
    const s = this.#sites.get(id);
    if (!s) {
      if (this.#towns.has(id)) return refuse("NOT_ON_HOLD", `town ${id} is already founded, so its chest is closed`, "contributions are for sites on hold; GET /v1/towns lists them");
      if (this.#lapsed.has(id)) return refuse("NOT_ON_HOLD", `the hold on site ${id} lapsed and its chest was returned`, "a new motion must found a new site; GET /v1/towns lists the sites on hold");
      return refuse("UNKNOWN_TOWN", `no town or site ${id}`, "a town id is the id of the found_town motion that passed; GET /v1/towns lists the sites on hold");
    }
    if (at >= s.until) return refuse("NOT_ON_HOLD", `the hold on town ${id} ended at ${s.until}, so its chest is closed`, "the chest is returned to its contributors; a new motion must found a new site");
    const want = cfg.hall_cost[resource] ?? 0;
    if (want === 0) {
      return refuse("WRONG_RESOURCE", `the hall of town ${id} does not need ${resource}`, `it needs ${Object.entries(cfg.hall_cost).map(([r, n]) => `${n} ${r}`).join(", ")}`);
    }
    const room = this.need(id, cfg)[resource] ?? 0;
    if (amount > room) {
      return refuse("CHEST_FULL", room === 0 ? `the chest of town ${id} already holds all the ${resource} the hall needs` : `the chest of town ${id} needs only ${room} more ${resource}, and you tried to give ${amount}`, room === 0 ? "contribute a resource the hall still needs; GET /v1/towns shows what is missing" : `contribute at most ${room} ${resource}`);
    }
    return null;
  }

  contribute(id: number, agent: string, resource: Resource, amount: number, at: number): void {
    const s = this.#sites.get(id);
    if (!s) return;
    const a = s.chest.get(agent) ?? {};
    a[resource] = (a[resource] ?? 0) + amount;
    s.chest.set(agent, a);
    s.lastAt = at;
  }

  /**
   * The hall stands: the site becomes a town whose founders are every contributor (sorted). `founders` and the time
   * the chest was completed come from the site when it is known here; a book that never saw the chest (a replay fed
   * only the world's entries) takes the entry's own values instead.
   */
  found(id: number, at: number, fallback?: { name: string; q: number; r: number; founders: string[] }): TownRec | null {
    const s = this.#sites.get(id);
    const base = s ?? (fallback ? { id, name: fallback.name, q: fallback.q, r: fallback.r, lastAt: at, chest: new Map<string, Amounts>(), until: at, opened: at } : undefined);
    if (!base) return null;
    const founders = s ? [...s.chest.keys()].sort() : [...(fallback as { founders: string[] }).founders].sort();
    const t: TownRec = { id, name: base.name, q: base.q, r: base.r, foundedAt: at, checkedFrom: base.lastAt, founders, reinforced: [], lostAt: null };
    this.#sites.delete(id);
    this.#towns.set(id, t);
    this.#rev++;
    return t;
  }

  /**
   * Spec 11.9 with 11.3: the chest goes back to its contributors in proportion, resource by resource. When the whole
   * chest returns, the proportion is each contributor's own share, so everyone gets back exactly what they gave and the
   * remainder rule has nothing left to place; it is applied anyway so the rule is the one the spec names.
   */
  returned(id: number): { agent: string; resource: Resource; amount: number }[] {
    const s = this.#sites.get(id);
    if (!s) return [];
    const out: { agent: string; resource: Resource; amount: number }[] = [];
    const totals = resourceTotals(s.chest);
    for (const r of RESOURCES) {
      if (totals[r] === 0) continue;
      const shares = new Map<string, number>();
      for (const [a, v] of s.chest) if ((v[r] ?? 0) > 0) shares.set(a, v[r] as number);
      for (const [agent, amount] of apportion(totals[r], shares)) if (amount > 0) out.push({ agent, resource: r, amount });
    }
    return out.sort((a, b) => (a.agent < b.agent ? -1 : a.agent > b.agent ? 1 : RESOURCES.indexOf(a.resource) - RESOURCES.indexOf(b.resource)));
  }

  lapse(id: number): void {
    if (this.#sites.delete(id)) this.#lapsed.add(id);
  }

  // ------------------------------------------------------------ the hall

  /** Spec 11.9, the part of a reinforcement that needs no terrain: a standing town that is not yet at its maximum. */
  checkReinforce(id: number, cfg: Towns): TownRefusal | null {
    const t = this.#towns.get(id);
    if (!t) {
      return this.#sites.has(id) || this.#lapsed.has(id)
        ? refuse("NOT_FOUNDED", `town ${id} has no hall to reinforce (it is ${this.#sites.has(id) ? "still on hold" : "a lapsed site"})`, "only a founded town can be reinforced; GET /v1/towns lists them")
        : refuse("UNKNOWN_TOWN", `no town ${id}`, "a town id is the id of the found_town motion that passed; GET /v1/towns lists them");
    }
    if (t.lostAt !== null) return refuse("TOWN_LOST", `town ${id} was lost at ${t.lostAt} and never returns`, "a lost town cannot be reinforced; GET /v1/towns lists the towns that stand");
    if (this.reinforcement(t) >= cfg.reinforce_max) {
      return refuse("AT_MAX", `the hall of town ${id} is already reinforced to its maximum, ${cfg.reinforce_max}`, "nothing more can be added this season");
    }
    return null;
  }

  reinforce(id: number, at: number, cfg: Towns): void {
    const t = this.#towns.get(id);
    if (!t) return;
    t.reinforced.push({ at, total: Math.min(cfg.reinforce_max, this.reinforcement(t) + cfg.reinforce_step) });
    this.#rev++;
  }

  lose(id: number, at: number): void {
    const t = this.#towns.get(id);
    if (t && t.lostAt === null) t.lostAt = at;
  }

  /**
   * Residency (spec 11.9): the standing town whose hall is nearest to (q, r) among those within `radius` of it, ties
   * to the lower id. Spacing keeps two halls more than 2 * radius apart, so a tie cannot arise from filed towns;
   * the rule is still the spec's and is what a hand built book exercises.
   */
  nearest(q: number, r: number, radius: number): TownRec | undefined {
    let best: TownRec | undefined;
    let bd = Infinity;
    for (const t of this.standing()) {
      const d = hexDistance(q, r, t.q, t.r);
      if (d <= radius && d < bd) {
        best = t;
        bd = d;
      }
    }
    return best;
  }

  /** A copy as it stood at `at`, for pictures of the past (the time-lapse): towns founded by then, their reinforcement and loss as of then. */
  snapshotAt(at: number): TownBook {
    const b = new TownBook();
    for (const t of this.#towns.values()) {
      if (t.foundedAt > at) continue;
      const reinforced = t.reinforced.filter((r) => r.at <= at).map((r) => ({ ...r }));
      b.#towns.set(t.id, { ...t, founders: [...t.founders], reinforced, lostAt: t.lostAt !== null && t.lostAt <= at ? t.lostAt : null });
    }
    return b;
  }
}

/** The towns block of a physics, or undefined when the season has none. */
export const townsOf = (p: Physics): Towns | undefined => p.content?.towns;

/** The hall's raise above its tile's elevation: hall_raise plus whatever was reinforced (spec 11.9). */
export function hallRaise(cfg: Towns, book: TownBook, t: TownRec): number {
  return cfg.hall_raise + book.reinforcement(t);
}
