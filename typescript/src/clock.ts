// The world clock: tide level and storm surge as pure functions of time.
// Spec: spec/PROTOCOL.md section 7.5. Integer arithmetic only. The level is a
// function of time, never of when an entry landed; entries are records.

import { drawBelow } from "./rng.ts";
import type { ClosedPayload } from "./governance.ts";
import type { ScheduledEnvoy } from "./port.ts";
import type { Physics } from "./physics.ts";

/** Whole steps elapsed: 0 before the start, then floor((t - t0) / step_ms), capped at `steps`. */
export function stepAt(physics: Physics, startsAt: number, t: number): number {
  if (t < startsAt) return 0;
  return Math.min(physics.tide.steps, Math.floor((t - startsAt) / physics.tide.step_ms));
}

/** The level without the surge. */
export function baseLevelAt(physics: Physics, startsAt: number, t: number): number {
  return physics.tide.start_level + physics.tide.rise_per_step * stepAt(physics, startsAt, t);
}

/** start inclusive, end exclusive. */
export function surgeWindow(physics: Physics, startsAt: number): { start: number; end: number } {
  const start = startsAt + physics.tide.surge.at_step * physics.tide.step_ms;
  return { start, end: start + physics.tide.surge.duration_ms };
}

/** The surge height drawn from the seed: min + drawBelow(seed, max - min + 1, "surge"). */
export function surgeHeight(seed: Uint8Array, physics: Physics): number {
  const s = physics.tide.surge;
  return s.min + drawBelow(seed, s.max - s.min + 1, "surge");
}

/** Water level at t. A null height means the surge is unknown (seed hidden): it counts as 0. */
export function levelAt(physics: Physics, startsAt: number, t: number, height: number | null): number {
  const { start, end } = surgeWindow(physics, startsAt);
  const surge = height !== null && t >= start && t < end ? height : 0;
  return baseLevelAt(physics, startsAt, t) + surge;
}

/**
 * The highest level reached strictly before t (spec 7.4, D27): the base level just before t, or, once the surge has begun
 * before t, the base level at the last millisecond of the surge that came before t plus its height. A null height (not
 * public yet) counts as 0, as in `levelAt`. Before anything happened it is `start_level`.
 */
export function peakBefore(physics: Physics, startsAt: number, t: number, height: number | null): number {
  let peak = baseLevelAt(physics, startsAt, t - 1);
  const { start, end } = surgeWindow(physics, startsAt);
  if (height !== null && t - 1 >= start) peak = Math.max(peak, baseLevelAt(physics, startsAt, Math.min(t - 1, end - 1)) + height);
  return peak;
}

/** M at t (spec 7.4): the highest level the water has reached so far this season, t itself included. */
export function peakAt(physics: Physics, startsAt: number, t: number, height: number | null): number {
  return Math.max(levelAt(physics, startsAt, t, height), peakBefore(physics, startsAt, t, height));
}

/** What the ledger already holds for the season's tide and surge. */
export interface Written {
  /** highest tide_rose step written, 0 for none */
  tideStep: number;
  surgeBegan: boolean;
  surgeEnded: boolean;
}

export type DueEntry =
  | { kind: "tide_rose"; payload: { step: number; level: number } }
  | { kind: "surge_began"; payload: { height: number } }
  | { kind: "surge_ended"; payload: Record<string, never> };

/**
 * Every world entry due by time t that is not yet written, in due order, so a
 * server that was down catches up on all of them instead of skipping. Ties at
 * the same instant go tide, surge start, surge end. `height` is the seed's
 * surge draw; it lives with the server, never in the ledger before the close.
 */
export function dueEntries(physics: Physics, startsAt: number, t: number, written: Written, height: number): DueEntry[] {
  const out: { due: number; rank: number; entry: DueEntry }[] = [];
  const upTo = stepAt(physics, startsAt, t);
  for (let step = written.tideStep + 1; step <= upTo; step++) {
    const level = physics.tide.start_level + physics.tide.rise_per_step * step;
    out.push({ due: startsAt + step * physics.tide.step_ms, rank: 0, entry: { kind: "tide_rose", payload: { step, level } } });
  }
  const w = surgeWindow(physics, startsAt);
  if (!written.surgeBegan && t >= w.start) out.push({ due: w.start, rank: 1, entry: { kind: "surge_began", payload: { height } } });
  if (!written.surgeEnded && t >= w.end) out.push({ due: w.end, rank: 2, entry: { kind: "surge_ended", payload: {} } });
  out.sort((a, b) => a.due - b.due || a.rank - b.rank);
  return out.map((o) => o.entry);
}

/** The world's town entries (spec 11.9): a hold that ran out, or a hall that flooded. */
export type TownDue = { kind: "town_lapsed"; id: number } | { kind: "town_lost"; id: number };

/** What the world may write next: a clock entry, a town entry, a motion close (spec 8.4) or an envoy arrival. */
export type WorldDue =
  | DueEntry
  | { kind: "motion_closed"; payload: ClosedPayload }
  | { kind: "envoy_arrival"; envoy: ScheduledEnvoy }
  | { kind: "town_entry"; due: TownDue }
  | { kind: "agent_drowned"; payload: Record<string, unknown> };

/** When a clock entry became due (spec 7.5). */
export function dueTimeOf(physics: Physics, startsAt: number, d: DueEntry): number {
  if (d.kind === "tide_rose") return startsAt + d.payload.step * physics.tide.step_ms;
  const w = surgeWindow(physics, startsAt);
  return d.kind === "surge_began" ? w.start : w.end;
}

/**
 * The instants at which water can reach a hall (spec 11.9): each tide step and the start of the surge. The level L and
 * the highest level M only rise at these instants, and a structure, hall or reinforcement only raises effective heights,
 * which can drain a tile but never flood one (spec 7.4), so a hall that is dry at all of them is dry at every moment
 * between them. Ascending.
 */
export function floodChecks(physics: Physics, startsAt: number): number[] {
  const out = new Set<number>();
  for (let k = 1; k <= physics.tide.steps; k++) out.add(startsAt + k * physics.tide.step_ms);
  out.add(surgeWindow(physics, startsAt).start);
  return [...out].sort((a, b) => a - b);
}

/**
 * The single next entry to write, merging clock entries, drownings, town entries, the next motion close and the next envoy
 * arrival by due time. Ties at one instant go tide, surge start, surge end, drownings, hall lost, hold lapsed, motion
 * closes, then arrivals (spec 7.5, 8.4, 11.3, 11.9, 11.11): a drowning follows the water that caused it, a hall is judged by the water of that instant, a lapse frees its place before a
 * close at the same instant counts the cap, and an arrival comes last so that it sees every outcome due at that instant
 * in its island's standing. One at a time, because a close changes what the next close must say, and a declaration
 * between two closes must be seen by the second.
 */
export function nextDue(
  physics: Physics, startsAt: number, t: number, written: Written, height: number,
  nextClose: { due: number; payload: ClosedPayload } | null,
  nextArrival: ScheduledEnvoy | null = null,
  nextTown: { due: number; entry: TownDue } | null = null,
  nextDrown: { due: number; payload: Record<string, unknown> } | null = null,
): WorldDue | null {
  const clock = dueEntries(physics, startsAt, t, written, height)[0];
  // rank orders entries due at the same instant: tide 0, surge began 1, surge ended 2, drowned 3, lost 4, lapsed 5, close 6
  const cands: { due: number; rank: number; entry: WorldDue }[] = [];
  if (clock) cands.push({ due: dueTimeOf(physics, startsAt, clock), rank: clock.kind === "tide_rose" ? 0 : clock.kind === "surge_began" ? 1 : 2, entry: clock });
  if (nextDrown) cands.push({ due: nextDrown.due, rank: 3, entry: { kind: "agent_drowned", payload: nextDrown.payload } });
  if (nextTown) cands.push({ due: nextTown.due, rank: nextTown.entry.kind === "town_lost" ? 4 : 5, entry: { kind: "town_entry", due: nextTown.entry } });
  if (nextClose) cands.push({ due: nextClose.due, rank: 6, entry: { kind: "motion_closed", payload: nextClose.payload } });
  cands.sort((a, b) => a.due - b.due || a.rank - b.rank);
  const base = cands[0] ?? null;
  if (nextArrival && nextArrival.arrives <= t && (base === null || nextArrival.arrives < base.due)) return { kind: "envoy_arrival", envoy: nextArrival };
  return base ? base.entry : null;
}
