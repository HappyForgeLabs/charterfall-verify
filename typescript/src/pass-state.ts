// Which agents hold a season pass, rebuilt from the ledger. Pure: no payment processor, secrets or I/O, so the public verifier
// bundle can carry it (D30). The Stripe side stays in pass.ts, which re-exports this.

/**
 * The ledger kinds that need a pass held for the season when the physics says `pass.required` (spec 10.1): joining, filing a motion,
 * voting, gathering, giving, building, contributing, withdrawing, and the two town actions. A move needs none once joined.
 * The verifier's gate (verify.ts checkPassGate) and the server's (server.ts requirePass) guard exactly these; bin/pass-evidence.ts
 * reads this list, so what counts as "used" in a refund is what the rules call pass-needing.
 */
export const PASS_NEEDING_KINDS: readonly string[] = ["world_joined", "motion_filed", "vote_cast", "gathered", "gave", "built", "contributed", "withdrew", "town_chest", "town_reinforced"];

export interface PassGrant {
  agent: string;
  season: string;
  ref: string;
  pi_ref: string;
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: unknown): v is string => typeof v === "string";

/**
 * Passes held, rebuilt from the ledger by feeding every entry. Shared by the server and the verifier,
 * so the two cannot disagree about who has a pass. It trusts the entries it is fed: the verifier checks
 * them first and the server writes only what it checked.
 */
export class PassState {
  #holders = new Map<string, Map<string, string>>(); // season -> agent -> pi_ref of the active grant
  #refs = new Set<string>();
  #byPi = new Map<string, { agent: string; season: string }>();
  #revoked = new Set<string>();

  holds(season: string, agent: string): boolean {
    return this.#holders.get(season)?.has(agent) ?? false;
  }
  /** Agents holding a pass for the season: passes granted minus passes revoked (a refund or a lost dispute frees a seat, D46). */
  count(season: string): number {
    return this.#holders.get(season)?.size ?? 0;
  }
  hasRef(ref: string): boolean {
    return this.#refs.has(ref);
  }
  /** The grant behind a PaymentIntent hash, whether or not it was later revoked. */
  grantFor(piRef: string): { agent: string; season: string } | undefined {
    return this.#byPi.get(piRef);
  }
  isRevoked(piRef: string): boolean {
    return this.#revoked.has(piRef);
  }

  apply(e: { kind: string; payload: unknown }): void {
    const p = isObj(e.payload) ? e.payload : {};
    if (e.kind === "pass_granted") {
      if (!str(p["agent"]) || !str(p["season"]) || !str(p["ref"]) || !str(p["pi_ref"])) return;
      const m = this.#holders.get(p["season"]) ?? new Map<string, string>();
      m.set(p["agent"], p["pi_ref"]);
      this.#holders.set(p["season"], m);
      this.#refs.add(p["ref"]);
      this.#byPi.set(p["pi_ref"], { agent: p["agent"], season: p["season"] });
    } else if (e.kind === "pass_revoked") {
      if (!str(p["agent"]) || !str(p["season"]) || !str(p["pi_ref"])) return;
      this.#revoked.add(p["pi_ref"]);
      const m = this.#holders.get(p["season"]);
      // Only the grant it names: a later pass bought with a different payment stays.
      if (m?.get(p["agent"]) === p["pi_ref"]) m.delete(p["agent"]);
    }
  }
}
