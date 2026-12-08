// The port store and the envoys. Spec: spec/PROTOCOL.md section 11.3, decisions D7 and D14.
// Pure rules, shared by the server and the verifier so the two cannot disagree. Nothing here reads a
// clock or does I/O. Inventories live in world.ts; this module knows balances, envoys and settlements.

import type { MotionPayload } from "./governance.ts";
import { drawBelow } from "./rng.ts";
import { RESOURCES, type Island, type Physics, type Resource, type Trade } from "./physics.ts";
import type { Refusal } from "./world.ts";

export interface Amount {
  resource: Resource;
  amount: number;
}

export interface EnvoyTerms {
  island: string;
  wants: Amount;
  offers: Amount;
}

export const ENVOY_RESULTS = ["traded", "short", "refused"] as const;
export type EnvoyResult = (typeof ENVOY_RESULTS)[number];

/** One envoy as the seed draws it, before standing adjusts what it offers. */
export interface ScheduledEnvoy {
  /** week and slot, the draw indices */
  w: number;
  i: number;
  arrives: number;
  island: string;
  /** index into its island's trades (spec 11.10) */
  trade: number;
  wants: Amount;
  /** the offer as drawn: standing is applied when the envoy arrives, from the outcomes so far */
  offers: Amount;
}

/** The first instant after the season: arrivals later than this are dropped (spec 11.3). */
export function seasonEnd(physics: Physics, startsAt: number): number {
  return startsAt + physics.tide.steps * physics.tide.step_ms;
}

/**
 * Spec 11.3: every envoy of the season in arrival order (time, then week, then slot). Needs the seed; the
 * offers are the drawn ones, so use termsAt for what the envoy actually offers. No content means no envoys.
 */
export function envoySchedule(seed: Uint8Array, physics: Physics, startsAt: number): ScheduledEnvoy[] {
  const env = physics.content?.envoys;
  if (!env) return [];
  const week = physics.tide.step_ms;
  const end = seasonEnd(physics, startsAt);
  const out: ScheduledEnvoy[] = [];
  for (let w = 0; w < physics.tide.steps; w++) {
    for (let i = 0; i < env.per_week; i++) {
      const arrives = startsAt + w * week + drawBelow(seed, env.window_ms, "envoy.at", w, i);
      if (arrives > end) continue;
      const isl = env.islands[drawBelow(seed, env.islands.length, "envoy.island", w, i)] as Island;
      const island = isl.name;
      // The trade comes from the island's own list, so a ship offers what its island has (spec 11.10).
      const trade = drawBelow(seed, isl.trades.length, "envoy.trade", w, i);
      const t = isl.trades[trade] as Trade;
      const wants = t.wants_min + drawBelow(seed, t.wants_max - t.wants_min + 1, "envoy.wants", w, i);
      const offers = t.offers_min + drawBelow(seed, t.offers_max - t.offers_min + 1, "envoy.offers", w, i);
      out.push({ w, i, arrives, island, trade, wants: { resource: t.wants, amount: wants }, offers: { resource: t.offers, amount: offers } });
    }
  }
  return out.sort((a, b) => a.arrives - b.arrives || a.w - b.w || a.i - b.i);
}

/** offers = max(1, offers + standing_step * standing(island)) */
export function adjustedOffer(offers: number, standingStep: number, standing: number): number {
  return Math.max(1, offers + standingStep * standing);
}

/** What the envoy says when it arrives, given the island's standing at that moment. */
export function termsAt(s: ScheduledEnvoy, physics: Physics, standing: number): EnvoyTerms {
  const step = (physics.content as NonNullable<Physics["content"]>).envoys.standing_step;
  return { island: s.island, wants: { ...s.wants }, offers: { resource: s.offers.resource, amount: adjustedOffer(s.offers.amount, step, standing) } };
}

/** The offer amounts any seed could have drawn for these terms' trade, adjusted by standing: what can be checked before the reveal. */
export function offerRange(physics: Physics, trade: Trade, standing: number): [number, number] {
  const env = (physics.content as NonNullable<Physics["content"]>).envoys;
  return [adjustedOffer(trade.offers_min, env.standing_step, standing), adjustedOffer(trade.offers_max, env.standing_step, standing)];
}

/** The trade ballot's own text, derived from the arrival so a verifier can rebuild it exactly. No dashes, no free text. */
export function tradeMotionPayload(envoy: number, t: EnvoyTerms): MotionPayload {
  return {
    title: `Envoy from ${t.island}: ${t.wants.amount} ${t.wants.resource} for ${t.offers.amount} ${t.offers.resource}`,
    text: "",
    change: { type: "trade", envoy },
  };
}

/** Spec 11.3: traded when the ballot passed and the store covers the amount; short when it passed but cannot; refused when it failed. */
export function envoyResult(passed: boolean, storeTotal: number, wants: number): EnvoyResult {
  if (!passed) return "refused";
  return storeTotal >= wants ? "traded" : "short";
}

/**
 * Splits `amount` over the balances in proportion: floor(amount * balance / total) each, then the remainder one
 * unit at a time to the largest balances, ties to the lower agent id (spec 11.3). Only positive balances take part.
 * The result never gives an agent more than `amount * balance / total` rounded up, so a take never exceeds a balance.
 */
export function apportion(amount: number, shares: ReadonlyMap<string, number>): Map<string, number> {
  const holders = [...shares].filter(([, b]) => b > 0);
  const total = holders.reduce((n, [, b]) => n + b, 0);
  const out = new Map<string, number>();
  if (total === 0 || amount <= 0) return out;
  let given = 0;
  for (const [a, b] of holders) {
    // Safe: both factors are small whole numbers of game units.
    const part = Math.floor((amount * b) / total);
    out.set(a, part);
    given += part;
  }
  holders.sort((x, y) => y[1] - x[1] || (x[0] < y[0] ? -1 : x[0] > y[0] ? 1 : 0));
  for (let k = 0; k < amount - given; k++) {
    const a = (holders[k] as [string, number])[0];
    out.set(a, (out.get(a) as number) + 1);
  }
  return out;
}

/** Per-agent deltas of one trade: taken from port balances in the wanted resource, paid into inventories in the offered one. */
export interface Settlement {
  take: Map<string, number>;
  pay: Map<string, number>;
}

/** Pure: balances in the wanted resource, before the take. Null when the store cannot cover the amount. */
export function settle(balances: ReadonlyMap<string, number>, wants: number, offers: number): Settlement | null {
  let total = 0;
  for (const b of balances.values()) total += b > 0 ? b : 0;
  if (total < wants) return null;
  return { take: apportion(wants, balances), pay: apportion(offers, balances) };
}

export interface EnvoyRec {
  /** the seq of its envoy_arrived entry */
  id: number;
  at: number;
  terms: EnvoyTerms;
  /** the world's motion_filed for it, once written */
  motion: number | null;
  result: EnvoyResult | null;
  departedAt: number | null;
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

function refusal(code: Refusal["code"], message: string, next: string, have?: number): Refusal {
  return { ok: false, code, message, next, ...(have === undefined ? {} : { have }) };
}

/** What the ledger entries of this module are fed through; only the fields used here. */
interface Fed {
  seq: number;
  at: number;
  kind: string;
  actor: string;
  payload: unknown;
}

/**
 * Port balances and the envoy register, rebuilt from the ledger. Contribute and withdraw are committed by the
 * caller after its own checks (the inventory side lives in WorldModel); envoy entries are fed through onEntry.
 */
export class PortStore {
  // resource -> agent -> balance (positive only)
  readonly #bal = new Map<Resource, Map<string, number>>();
  readonly #envoys = new Map<number, EnvoyRec>();
  // island -> [trades, refused or short]
  readonly #record = new Map<string, [number, number]>();
  #arrivals = 0;

  constructor() {
    for (const r of RESOURCES) this.#bal.set(r, new Map());
  }

  balance(agent: string, resource: Resource): number {
    return this.#bal.get(resource)?.get(agent) ?? 0;
  }

  /** What the store holds of a resource, all contributors together. */
  total(resource: Resource): number {
    let n = 0;
    for (const b of (this.#bal.get(resource) as Map<string, number>).values()) n += b;
    return n;
  }

  /** Balances in one resource, by agent id. */
  balances(resource: Resource): Map<string, number> {
    return new Map([...(this.#bal.get(resource) as Map<string, number>)].sort((a, b) => (a[0] < b[0] ? -1 : 1)));
  }

  /** Every resource the agent has a balance in. */
  balancesOf(agent: string): Partial<Record<Resource, number>> {
    const out: Partial<Record<Resource, number>> = {};
    for (const r of RESOURCES) {
      const b = this.balance(agent, r);
      if (b > 0) out[r] = b;
    }
    return out;
  }

  /** Spec 11.3: trades with the island so far minus the envoys it sent that were refused or came up short. */
  standing(island: string): number {
    const [good, bad] = this.#record.get(island) ?? [0, 0];
    return good - bad;
  }

  /** How many envoy_arrived entries the ledger holds: the next scheduled envoy is the one at this index. */
  get arrivals(): number {
    return this.#arrivals;
  }

  envoy(id: number): EnvoyRec | undefined {
    return this.#envoys.get(id);
  }

  envoys(): EnvoyRec[] {
    return [...this.#envoys.values()].sort((a, b) => a.id - b.id);
  }

  /** An arrived envoy the world has not yet filed a ballot for (a crash between the two writes), lowest id first. */
  unfiled(): EnvoyRec | undefined {
    return this.envoys().find((e) => e.motion === null);
  }

  /** Withdraw takes from the agent's own balance only (spec 11.3). */
  checkWithdraw(agent: string, resource: Resource, amount: number): { ok: true } | Refusal {
    const have = this.balance(agent, resource);
    if (!Number.isSafeInteger(amount) || amount < 1) return refusal("NOT_ENOUGH", `amount must be a positive integer, got ${amount}`, "send a whole number of at least 1", have);
    if (have < amount) {
      return refusal("NOT_ENOUGH", `your port balance is ${have} ${resource} and you tried to withdraw ${amount}`, "withdraw at most your own balance; GET /v1/port?agent=<your id> shows it", have);
    }
    return { ok: true };
  }

  contribute(agent: string, resource: Resource, amount: number): void {
    const m = this.#bal.get(resource) as Map<string, number>;
    m.set(agent, (m.get(agent) ?? 0) + amount);
  }

  withdraw(agent: string, resource: Resource, amount: number): void {
    const m = this.#bal.get(resource) as Map<string, number>;
    const left = (m.get(agent) ?? 0) - amount;
    if (left > 0) m.set(agent, left);
    else m.delete(agent);
  }

  /** The settlement the store would make for this envoy right now, or null if it cannot cover the amount. */
  settlementFor(id: number): Settlement | null {
    const e = this.#envoys.get(id);
    if (!e) return null;
    return settle(this.balances(e.terms.wants.resource), e.terms.wants.amount, e.terms.offers.amount);
  }

  /**
   * Feeds one ledger entry. Returns the settlement when it was an envoy_departed that traded, so the caller can
   * pay the inventories. Entries that do not fit the register (an unknown envoy, a second departure) are ignored,
   * the way governance ignores a refused vote: flagging them is the verifier's job.
   */
  onEntry(e: Fed): Settlement | null {
    const p = isObj(e.payload) ? e.payload : {};
    if (e.kind === "envoy_arrived" && e.actor === "world") {
      const t = parseTerms(p);
      if (!t) return null;
      this.#envoys.set(e.seq, { id: e.seq, at: e.at, terms: t, motion: null, result: null, departedAt: null });
      this.#arrivals++;
    } else if (e.kind === "motion_filed" && e.actor === "world" && isObj(p["change"]) && p["change"]["type"] === "trade") {
      const rec = typeof p["change"]["envoy"] === "number" ? this.#envoys.get(p["change"]["envoy"]) : undefined;
      if (rec && rec.motion === null) rec.motion = e.seq;
    } else if (e.kind === "envoy_departed" && e.actor === "world") {
      const rec = typeof p["envoy"] === "number" ? this.#envoys.get(p["envoy"]) : undefined;
      const result = p["result"];
      if (!rec || rec.motion === null || rec.result !== null || !(ENVOY_RESULTS as readonly unknown[]).includes(result)) return null;
      rec.result = result as EnvoyResult;
      rec.departedAt = e.at;
      const rc = this.#record.get(rec.terms.island) ?? [0, 0];
      rc[result === "traded" ? 0 : 1]++;
      this.#record.set(rec.terms.island, rc);
      if (result !== "traded") return null;
      const s = this.settlementFor(rec.id);
      if (!s) return null;
      const m = this.#bal.get(rec.terms.wants.resource) as Map<string, number>;
      for (const [a, n] of s.take) {
        const left = (m.get(a) ?? 0) - n;
        if (left > 0) m.set(a, left);
        else m.delete(a);
      }
      return s;
    }
    return null;
  }
}

/** An envoy_arrived payload as the spec shapes it, or null. The `envoy` field is checked by the caller against the entry's seq. */
export function parseTerms(p: Record<string, unknown>): EnvoyTerms | null {
  const amt = (v: unknown): Amount | null =>
    isObj(v) && Object.keys(v).length === 2 && typeof v["resource"] === "string" && (RESOURCES as readonly string[]).includes(v["resource"]) && Number.isSafeInteger(v["amount"]) && (v["amount"] as number) >= 1
      ? { resource: v["resource"] as Resource, amount: v["amount"] as number }
      : null;
  if (Object.keys(p).length !== 4 || typeof p["island"] !== "string" || !Number.isSafeInteger(p["envoy"])) return null;
  const wants = amt(p["wants"]);
  const offers = amt(p["offers"]);
  return wants && offers ? { island: p["island"], wants, offers } : null;
}
