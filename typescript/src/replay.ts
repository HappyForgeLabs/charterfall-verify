// The post-reveal world replay, shared by the verifier and the badge engine so the two run the very
// same rules (spec 7.6, 7.7, 11.1 to 11.3). It decides nothing itself: every refusal comes from WorldModel.
// Callers say what to do with refused, skipped and accepted actions through hooks.

import type { Dir, Hex } from "./hex.ts";
import type { Physics, Resource, Structure } from "./physics.ts";
import { WorldModel, type BuildOk, type GatherOk, type GiveOk, type JoinOk, type MoveOk, type Refusal } from "./world.ts";

const refusal = (code: Refusal["code"], message: string, next: string): Refusal => ({ ok: false, code, message, next });

export interface WorldAction {
  seq: number;
  at: number;
  actor: string;
  kind:
    | "world_joined" | "moved" | "gathered" | "gave" | "built" | "contributed" | "withdrew" | "envoy_departed"
    // towns (spec 11.9): the filing of a site, the world's hold, hall, lapse and loss, and the agents' chest and reinforcement
    | "town_site" | "town_release" | "town_hold" | "town_chest" | "town_reinforced" | "town_founded" | "town_lapsed" | "town_lost"
    // drowning (spec 11.11): the world's record of an agent the water took; `actor` is "world" and `drowned` the payload
    | "agent_drowned";
  /** moved, gathered and built: the direction of the payload ("here" for the agent's own tile); "here" for every other kind */
  dir: Dir | "here";
  /** built only: the mechanics enabled at this entry's own at (spec 11.2), read from the governance replay */
  build?: { structure: Structure; enabled: ReadonlySet<string> };
  /** world_joined only: the home island the payload names (spec 11.10); absent when the payload did not name one */
  origin?: string;
  /** gave only */
  give?: { to: string; resource: Resource; amount: number };
  /** contributed and withdrew */
  port?: { resource: Resource; amount: number };
  /** envoy_departed: what the settlement paid into inventories, recomputed from the store (spec 11.3) */
  pay?: { agent: string; resource: Resource; amount: number }[];
  /** envoy_departed: what the settlement took out of port balances (spec 11.3), which sizes a later drowning's cargo (11.11 part 5) */
  take?: { agent: string; resource: Resource; amount: number }[];
  /** town kinds: the town's id (the founding motion's), and for a site or hold its name and tile, for a chest its resource and amount */
  town?: { id: number; name?: string; q?: number; r?: number; resource?: Resource; amount?: number };
  /** agent_drowned only: the payload as the ledger holds it */
  drowned?: unknown;
  /** a house agent at this entry (spec 8.6): it sees tiles but claims no first discovery */
  house: boolean;
  /** the physics in force at this entry's own at, as the server read it (spec 8.5) */
  physics: Physics;
}

export type Accepted = JoinOk | MoveOk | GatherOk | GiveOk | BuildOk | { ok: true };

export interface ReplayHooks {
  /** The world rules refuse this action: the ledger holds something the server would never have accepted. */
  refused(a: WorldAction, r: Refusal): void;
  /** Not replayed, because an earlier action of its actor (or of a give's recipient) did not replay. */
  skipped(a: WorldAction): void;
  /** Replayed and committed. `fresh` holds the tiles a join or move was the first to see (none for a house agent). */
  accepted(a: WorldAction, r: Accepted, fresh: Hex[]): void;
}

/**
 * Runs the actions in ledger order against a fresh model built from the revealed seed, and returns the model. Before each
 * action every flood instant up to its `at` is judged (spec 11.11), so drownings happen at their instants whatever entry
 * comes next; an `agent_drowned` action must then be the oldest drowning not yet written, and an agent whose drowning is not
 * yet written may not act. With `closeAt`, the instants up to the season's close are judged at the end too, so
 * `model.pendingDrownings()` lists the drownings the ledger never wrote.
 */
export function replayActions(seed: Uint8Array, physics: Physics, startsAt: number, actions: readonly WorldAction[], hooks: ReplayHooks, closeAt?: number): WorldModel {
  const model = new WorldModel(seed, physics, startsAt);
  const stuck = new Set<string>();
  for (const a of actions) {
    model.advance(a.at);
    if (a.kind === "agent_drowned") {
      const why = model.writeDrowning(a.drowned);
      if (why) hooks.refused(a, refusal("NOT_DROWNED", why, "the world writes agent_drowned exactly for the agents the water takes at a tide step or the surge start, oldest first, by agent id"));
      else hooks.accepted(a, { ok: true }, []);
      continue;
    }
    // Nothing an agent does is recorded between its drowning and the entry that says so (spec 11.11). A give is the giver's act.
    if (a.actor !== "world" && model.drownPending(a.actor)) {
      hooks.refused(a, refusal("DROWNED", `${a.actor} drowned at ${model.pendingDrownings().find((d) => d.agent === a.actor)?.due} and its agent_drowned entry was not written before this ${a.kind}`, "the world writes the drowning before any later action of the agent"));
      continue;
    }
    // A trade's payout lands in inventories whatever else happened to the recipients (spec 11.3).
    if (a.kind === "envoy_departed") {
      for (const x of a.pay ?? []) model.credit(x.agent, x.resource, x.amount);
      for (const x of a.take ?? []) model.portTake(x.agent, x.resource, x.amount);
      continue;
    }
    // The world's own town entries (spec 11.9): they change the model's record, and a refusal means the ledger holds a
    // hold, hall, lapse or loss the rules never allowed. They belong to no agent, so nothing is stuck by them.
    const tw = a.town as NonNullable<WorldAction["town"]>;
    if (a.kind === "town_release") {
      model.ctx.towns.release(tw.id);
      continue;
    }
    if (a.kind === "town_hold") {
      model.townHold(tw.id, tw.name as string, tw.q as number, tw.r as number, a.at, a.physics);
      continue;
    }
    if (a.kind === "town_founded" || a.kind === "town_lapsed" || a.kind === "town_lost") {
      const cfg = a.physics.content?.towns;
      const book = model.ctx.towns;
      let bad: Refusal | null = null;
      if (!cfg) bad = refusal("UNKNOWN_TOWN", "this season has no towns", "towns exist only in seasons whose physics define them");
      else if (a.kind === "town_founded") {
        if (!book.covers(tw.id, cfg)) bad = refusal("NOT_ENOUGH", `the chest of town ${tw.id} does not cover the hall's cost`, "a hall is founded only when its chest holds hall_cost");
      } else if (a.kind === "town_lapsed") {
        const site = book.site(tw.id);
        if (!site) bad = refusal("UNKNOWN_TOWN", `town ${tw.id} is not a site on hold`, "only a site on hold can lapse");
        else if (a.at < site.until) bad = refusal("NOT_ON_HOLD", `the hold on town ${tw.id} lasts until ${site.until}`, "a lapse is written only once the hold has run out");
      } else if (!book.town(tw.id) || (book.town(tw.id) as { lostAt: number | null }).lostAt !== null) {
        bad = refusal("TOWN_LOST", `town ${tw.id} is not a standing town`, "only a founded town that has not been lost can be lost");
      } else if (model.firstFlood(tw.id, a.at, a.physics) === null) {
        bad = refusal("NOT_FLOODED", `the hall of town ${tw.id} was dry at every tide step and the surge before ${a.at}`, "a hall is lost only once the water has reached it");
      }
      if (bad) {
        hooks.refused(a, bad);
        continue;
      }
      if (a.kind === "town_founded") model.townFound(tw.id, a.at, a.physics);
      else if (a.kind === "town_lapsed") model.townLapse(tw.id);
      else model.townLost(tw.id, a.at, a.physics);
      hooks.accepted(a, { ok: true }, []);
      continue;
    }
    if (a.kind === "withdrew" && !stuck.has(a.actor)) {
      model.withdraw(a.actor, (a.port as NonNullable<WorldAction["port"]>).resource, (a.port as NonNullable<WorldAction["port"]>).amount);
      continue;
    }
    if (stuck.has(a.actor) || (a.give && stuck.has(a.give.to))) {
      hooks.skipped(a);
      continue;
    }
    if (a.kind === "town_site") {
      const c = model.checkSite(a.actor, tw.q as number, tw.r as number, a.at, a.physics);
      if (!c.ok) hooks.refused(a, c);
      else {
        model.ctx.towns.reserve(a.seq, tw.q as number, tw.r as number);
        hooks.accepted(a, c, []);
      }
      continue;
    }
    if (a.kind === "town_chest" || a.kind === "town_reinforced") {
      const c = a.kind === "town_chest" ? model.checkChest(a.actor, tw.id, tw.resource as Resource, tw.amount as number, a.at, a.physics) : model.checkReinforce(a.actor, tw.id, a.at, a.physics);
      if (!c.ok) {
        hooks.refused(a, c);
        stuck.add(a.actor);
      } else {
        if ("amount" in c) model.commitChest(c, a.at, a.physics);
        else model.commitReinforce(a.actor, c, a.at, a.physics);
        hooks.accepted(a, c, []);
      }
      continue;
    }
    if (a.kind === "contributed") {
      const pt = a.port as NonNullable<WorldAction["port"]>;
      const c = model.checkContribute(a.actor, pt.resource, pt.amount);
      if (!c.ok) {
        hooks.refused(a, c);
        stuck.add(a.actor);
      } else {
        model.commitContribute(c);
        hooks.accepted(a, c, []);
      }
      continue;
    }
    const r: JoinOk | MoveOk | GatherOk | GiveOk | BuildOk | Refusal =
      a.kind === "world_joined" ? model.checkJoin(a.actor, a.at, a.physics, a.origin)
      : a.kind === "moved" ? model.checkMove(a.actor, a.dir as Dir, a.at, a.physics)
      : a.kind === "gathered" ? model.checkGather(a.actor, a.dir, a.at, a.physics)
      : a.kind === "built" ? model.checkBuild(a.actor, (a.build as NonNullable<WorldAction["build"]>).structure, a.dir, a.at, a.physics, (a.build as NonNullable<WorldAction["build"]>).enabled)
      : model.checkGive(a.actor, (a.give as NonNullable<WorldAction["give"]>).to, (a.give as NonNullable<WorldAction["give"]>).resource, (a.give as NonNullable<WorldAction["give"]>).amount);
    if (!r.ok) {
      hooks.refused(a, r);
      stuck.add(a.actor);
      // A refused give leaves the recipient's holdings unknown too.
      if (a.kind === "gave") stuck.add((a.give as NonNullable<WorldAction["give"]>).to);
      continue;
    }
    if (a.kind === "gathered") model.commitGather(a.actor, r as GatherOk);
    else if (a.kind === "gave") model.commitGive(r as GiveOk);
    else if (a.kind === "built") model.commitBuild(a.actor, r as BuildOk, a.at);
    const fresh = a.kind === "world_joined" || a.kind === "moved" ? model.commit(a.actor, r as JoinOk | MoveOk, a.physics, a.house) : [];
    hooks.accepted(a, r, fresh);
  }
  if (closeAt !== undefined) model.advance(closeAt);
  return model;
}
