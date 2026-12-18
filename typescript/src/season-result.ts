// The signed season result. Spec: spec/PROTOCOL.md 11.5 (the payload and the verifier rule), 11.4 (the tiers), 7.3 (the close).
//
// At the close the operator signs `season_result`, the entry right after `season_closed`. Its payload is a pure function of
// the ledger up to and including that `season_closed`, so any verifier can recompute it byte for byte (deriveSeasonResult)
// and compare. The world signs a claim; it does not get to assert a number nobody can check.

import { canonicalize } from "./canonical.ts";
import { badgeReplay, TRACKS, type BadgeReport, type TierName, type TrackName } from "./badges.ts";
import type { Json } from "./canonical.ts";
import { MAX_READ_LIMIT, type Ledger, type LedgerEntry, type OperatorIdentity } from "./ledger.ts";

export interface SeasonResultPayload {
  season: string;
  /** seq and entry_hash of the season_closed entry this was computed over (the ledger head at that point) */
  head_seq: number;
  head_hash: string;
  land_saved: { numerator: number; denominator: number; basis_points: number; start_level: number; final_level: number };
  citizens: { count: number; agents: string[] };
  /** present exactly when the season's physics have a towns block (spec 11.9) */
  towns_standing?: { count: number; towns: { id: number; name: string; q: number; r: number; residents: string[] }[] };
  /** agents holding at least one tier at this close, ids ascending; tiers only, for the tracks that have one */
  badges: { agent: string; tiers: Partial<Record<TrackName, TierName>> }[];
}

export type DerivedResult = { status: "final"; payload: SeasonResultPayload } | { status: "could_not_check"; reason: string };

const byId = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/**
 * The canonical result for the season closed by `entries[closeIndex]`, which must be a `season_closed` entry. Reads only
 * the entries up to and including it, so a later entry (the result itself, anything after) cannot change the answer.
 */
export function deriveSeasonResult(entries: readonly unknown[], closeIndex: number): DerivedResult {
  return deriveSeasonResults(entries, [closeIndex]).get(closeIndex) as DerivedResult;
}

/**
 * deriveSeasonResult for several closes in one replay of the ledger (52 L13): the cost is that of the ledger, not of the
 * ledger once per close. Each answer is exactly what deriveSeasonResult(entries, index) gives.
 */
export function deriveSeasonResults(entries: readonly unknown[], closeIndices: readonly number[]): Map<number, DerivedResult> {
  const out = new Map<number, DerivedResult>();
  const replay = badgeReplay();
  let fed = 0;
  for (const closeIndex of [...new Set(closeIndices)].sort((a, b) => a - b)) {
    const close = entries[closeIndex] as { seq?: unknown; kind?: unknown; entry_hash?: unknown; payload?: { season?: unknown } } | undefined;
    if (!close || close.kind !== "season_closed" || typeof close.seq !== "number" || typeof close.entry_hash !== "string") {
      out.set(closeIndex, { status: "could_not_check", reason: "the entry is not a readable season_closed" });
      continue;
    }
    while (fed <= closeIndex) replay.feed(entries[fed++]);
    out.set(closeIndex, resultAt(close as { seq: number; entry_hash: string; payload?: { season?: unknown } }, replay.report()));
  }
  return out;
}

function resultAt(close: { seq: number; entry_hash: string; payload?: { season?: unknown } }, report: BadgeReport): DerivedResult {
  const res = report.seasons[report.seasons.length - 1];
  if (!res || res.season !== close.payload?.season) return { status: "could_not_check", reason: "the closed season is not the last season the ledger opened" };
  if (res.status !== "final") return { status: "could_not_check", reason: res.reason };

  const badges: SeasonResultPayload["badges"] = [];
  for (const a of [...report.agents].sort((x, y) => byId(x.agent, y.agent))) {
    const tiers: Partial<Record<TrackName, TierName>> = {};
    for (const t of TRACKS) {
      const tr = a.tracks[t];
      if (tr.status !== "counted") return { status: "could_not_check", reason: `${a.agent} ${t}: ${tr.reason}` };
      if (tr.tier !== null) tiers[t] = tr.tier;
    }
    if (Object.keys(tiers).length > 0) badges.push({ agent: a.agent, tiers });
  }
  const payload: SeasonResultPayload = {
    season: res.season,
    head_seq: close.seq,
    head_hash: close.entry_hash,
    land_saved: { ...res.land_saved },
    citizens: { count: res.citizens.count, agents: [...res.citizens.agents].sort(byId) },
    ...(res.towns_standing
      ? {
          towns_standing: {
            count: res.towns_standing.count,
            towns: [...res.towns_standing.towns].sort((x, y) => x.id - y.id).map((t) => ({ id: t.id, name: t.name, q: t.q, r: t.r, residents: [...t.residents].sort(byId) })),
          },
        }
      : {}),
    badges,
  };
  return { status: "final", payload };
}

/** True when the payload is, byte for byte in canonical JSON, the derived one. */
export function sameResult(claimed: unknown, derived: SeasonResultPayload): boolean {
  try {
    return canonicalize(claimed) === canonicalize(derived);
  } catch {
    return false;
  }
}

/**
 * Signs and appends the result for the latest close on the ledger, or returns null when there is no close or the result
 * cannot be computed (then none is written, and the verifier reports why it could not check). Call it right after
 * `season_closed`: the entry must be the next one.
 */
export async function appendSeasonResult(ledger: Ledger, op: OperatorIdentity): Promise<LedgerEntry | null> {
  const payload = seasonResultPayload(ledger);
  return payload ? ledger.appendOperator("season_result", payload, op) : null;
}

/**
 * The payload appendSeasonResult would write, or null: the ledger does not end at a close, or the result cannot be computed.
 * Synchronous and read only, so it can run inside the append queue (Ledger.appendRun) right after the close it answers.
 */
export function seasonResultPayload(ledger: Ledger): Json | null {
  const all: LedgerEntry[] = [];
  for (let after = 0; ; ) {
    const page = ledger.read(after, MAX_READ_LIMIT).entries;
    if (page.length === 0) break;
    all.push(...page);
    after = (page[page.length - 1] as LedgerEntry).seq;
  }
  let at = -1;
  for (let i = all.length - 1; i >= 0; i--) {
    if ((all[i] as LedgerEntry).kind === "season_closed") {
      at = i;
      break;
    }
  }
  if (at < 0 || at !== all.length - 1) return null;
  const d = deriveSeasonResult(all, at);
  return d.status === "final" ? (d.payload as unknown as Json) : null;
}
