#!/usr/bin/env python3
"""Tests for the drowning rule (spec 11.11, D29) on synthetic signed ledgers, written from the spec alone.

The geometry is Season 1's physics with the seed of 32 bytes of 0x01 (as in test_verify.py): both agents join on the spawn
tile (65, 126), which is water at the first tide step (level 320), and each later respawn tile floods in turn. The numbers
below (respawn tiles, levels) are the spec's rules worked out once on that map; the committed rehearsal fixtures, which
compare.py checks against the reference's own report, are the independent evidence for them.
"""
import copy
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import verify as V  # noqa: E402
import test_verify as T  # noqa: E402

STEP = 604_800_000
D1 = T.T0 + STEP          # the first flood instant, level 320
D2 = T.T0 + 2 * STEP      # level 340
KITS = {"alice": {"stone": 20, "salt": 2, "timber": 20}, "bob": {"timber": 20, "fish": 1, "stone": 10}}
ORIGIN = {"alice": "corrin", "bob": "vessa"}
# (instant, level, tile the agents stand on, respawn tile)
D3 = T.T0 + 3 * STEP      # level 360
INSTANTS = [(D1, 320, (65, 126), (65, 125)), (D2, 340, (65, 125), (67, 125)), (D3, 360, (67, 125), (66, 124))]


class Rig:
    """A two agent season in which the agents never act, so both stand on the spawn tile and drown at every instant."""

    def __init__(self, solo=False, **phys):
        self.phys = T.test_physics(**phys)
        self.c = T.Chain()
        c = self.c
        c.genesis(T.A)
        c.operator(T.A, "season_opened", {"season": "s1", "theme": "rising_tide", "physics": self.phys,
                                          "physics_hash": V.sha256hex(V.canon(self.phys).encode()),
                                          "seed_commitment": V.sha256hex(T.SEED), "starts_at": T.T0})
        self.forge = c.world(T.A, "motion_filed", {"title": "Turn on code-writing legislation for Season 2", "text": "",
                                                   "change": {"type": "forge"}})
        c.register(T.A + 10, "alice")
        names = ("alice",) if solo else ("alice", "bob")
        self.n = len(names)
        if not solo:
            c.register(T.A + 20, "bob")
        c.agent(T.A + 30, "alice", "world_joined", {"origin": "corrin"})
        if not solo:
            c.agent(T.A + 40, "bob", "world_joined", {"origin": "vessa"})
        self.id = {n: c.agents[n]["id"] for n in names}
        self.order = sorted(self.id, key=lambda n: self.id[n])        # agent id ascending

    def payload(self, name, k, cargo=None):
        d, level, at_tile, respawn = INSTANTS[k]
        if cargo is None:
            cargo = dict(KITS[name]) if k == 0 else {}
        return {"agent": self.id[name], "q": at_tile[0], "r": at_tile[1], "at_level": level,
                "respawn": {"q": respawn[0], "r": respawn[1]}, "cargo": cargo}

    def drown(self, name, k, at=None, **over):
        p = self.payload(name, k)
        p.update(over)
        return self.c.world(INSTANTS[k][0] + 500 if at is None else at, "agent_drowned", p)

    def tide(self, k):
        self.c.world(INSTANTS[k][0], "tide_rose", {"step": k + 1, "level": 300 + 20 * (k + 1)})

    def instant(self, k, skip=()):
        """The world's entries at flood instant k: the tide step, then both drownings by agent id."""
        self.tide(k)
        for n in self.order:
            if n not in skip:
                self.drown(n, k)

    def close(self, at):
        c = self.c
        c.world(at, "motion_closed", {"motion": self.forge, "aye": 0, "nay": 0, "abstain": 0, "electorate": self.n, "quorum": 50,
                                      "outcome": "failed", "effect": "none"})
        c.operator(at, "season_closed", {"season": "s1", "seed": T.SEED.hex()})

    def run(self, seal=True):
        if seal:
            T.seal(self.c)
        v = V.Verifier(self.c.entries, genesis_hash=self.c.entries[0]["entry_hash"])
        rep = T.head_anchored(v.run())  # a pin and, as test_verify.head_anchored says, a checkpoint of the head
        self.v = v
        return rep


def lines(rep, cid, verdict):
    return [x for x in rep["checks"] if x["id"] == cid and x["verdict"] == verdict]


class TestDrowning(unittest.TestCase):
    def two_instants(self, **phys):
        r = Rig(**phys)
        r.instant(0)
        r.instant(1)
        r.close(D2 + 5000)
        return r

    def test_a_ledger_that_writes_every_drowning_verifies(self):
        r = self.two_instants()
        rep = r.run()
        self.assertEqual(rep["verdict"], "verified", [x for x in rep["checks"] if x["verdict"] != "verified"])
        v = T.verdicts(rep)
        self.assertEqual(v["drowning"], "verified")
        self.assertEqual(v["agent_drowned"], "verified")
        self.assertEqual(lines(rep, "drowning", "verified")[0]["detail"], "4 checked")

    def test_each_instant_is_judged_once_even_when_the_surge_starts_with_a_tide_step(self):
        s = V.Season(1, {"season": "s1", "starts_at": T.T0, "seed_commitment": "x"}, T.test_physics())
        # Season 1: the surge starts at step 5, the very instant of tide step 5, and counts once.
        self.assertEqual(len(s.floods), 10)
        self.assertEqual(s.floods[0], D1)
        self.assertEqual(s.floods, sorted(set(s.floods)))
        phys = T.test_physics(tide__surge={"at_step": 3, "duration_ms": 1000, "min": 20, "max": 80})
        s = V.Season(1, {"season": "s1", "starts_at": T.T0, "seed_commitment": "x"}, phys)
        self.assertEqual(len(s.floods), 10)

    def test_a_missing_entry_is_a_mismatch_at_the_close(self):
        r = Rig()
        r.instant(0)
        r.tide(1)
        r.drown(r.order[0], 1)                       # the second agent's drowning is never written
        r.close(D2 + 5000)
        rep = r.run(seal=False)
        bad = lines(rep, "drowning", "mismatch")
        self.assertEqual(len(bad), 1)
        self.assertIn(r.id[r.order[1]], bad[0]["detail"])
        self.assertIn("before season_closed", bad[0]["detail"])
        self.assertEqual(rep["verdict"], "mismatch")

    def test_the_first_drowning_brings_the_home_kit_and_a_repeat_brings_nothing(self):
        for name in ("alice", "bob"):
            r = Rig()
            r.tide(0)
            for n in r.order:
                r.drown(n, 0, cargo={} if n == name else None)          # no cargo on a first drowning
            r.close(D1 + 5000)
            rep = r.run(seal=False)
            self.assertTrue(lines(rep, "agent_drowned", "mismatch"), name)
            self.assertTrue(lines(rep, "drowning", "mismatch"), name)
        r = Rig()
        r.tide(0)
        for n in r.order:
            r.drown(n, 0)
        r.tide(1)
        for n in r.order:
            self.assertTrue(r.payload(n, 1, cargo=KITS[n]))
            r.drown(n, 1, cargo=KITS[n])                                # drowning on purpose to farm cargo
        r.close(D2 + 5000)
        rep = r.run(seal=False)
        self.assertEqual(len(lines(rep, "agent_drowned", "mismatch")), 2)
        self.assertEqual(len(lines(rep, "drowning", "mismatch")), 4)      # two refused entries and the two drownings left unwritten

    def test_the_respawn_tile_the_level_and_the_place_are_checked(self):
        for over in ({"respawn": {"q": 66, "r": 124}}, {"at_level": 321}, {"q": 64}, {"r": 125}):
            r = Rig()
            r.tide(0)
            r.drown(r.order[0], 0, **over)
            r.drown(r.order[1], 0)
            r.close(D1 + 5000)
            rep = r.run(seal=False)
            self.assertTrue(lines(rep, "drowning", "mismatch"), over)

    def test_a_level_no_flood_instant_has_is_an_agent_drowned_mismatch(self):
        r = Rig()
        r.tide(0)
        r.drown(r.order[0], 0, at_level=321)       # not 300 + 20 k, and no surge window at instant 1
        r.drown(r.order[1], 0)
        r.close(D1 + 5000)
        rep = r.run(seal=False)
        self.assertEqual(len(lines(rep, "agent_drowned", "mismatch")), 1)
        self.assertIn("at_level", lines(rep, "agent_drowned", "mismatch")[0]["detail"])

    def test_payload_shape(self):
        for edit in (lambda p: p.pop("cargo"), lambda p: p.update(extra=1), lambda p: p.update(q="65"),
                     lambda p: p["cargo"].update(stone=0), lambda p: p["cargo"].update(gold=1),
                     lambda p: p["respawn"].update(z=1), lambda p: p.update(q=999, r=999)):
            r = Rig()
            r.tide(0)
            p = r.payload(r.order[0], 0)
            edit(p)
            r.c.world(D1 + 500, "agent_drowned", p)
            r.drown(r.order[1], 0)
            r.close(D1 + 5000)
            rep = r.run(seal=False)
            self.assertTrue(lines(rep, "agent_drowned", "mismatch"), p)

    def test_an_agent_that_never_joined_is_a_mismatch(self):
        r = Rig()
        r.tide(0)
        p = r.payload("alice", 0)
        p["agent"] = "agt_" + "0" * 20
        r.c.world(D1 + 500, "agent_drowned", p)
        r.close(D1 + 5000)
        rep = r.run(seal=False)
        self.assertIn("had not joined", lines(rep, "agent_drowned", "mismatch")[0]["detail"])

    def test_outside_an_open_season_is_a_mismatch(self):
        r = Rig()
        r.instant(0)
        r.close(D1 + 5000)
        r.drown("alice", 0, at=D1 + 6000)
        rep = r.run(seal=False)
        self.assertTrue(lines(rep, "agent_drowned", "mismatch"))

    def test_entries_by_agent_id_and_instant_in_order(self):
        r = Rig()
        r.tide(0)
        first, second = r.order
        r.drown(second, 0)
        r.drown(first, 0)                           # by agent id the other one comes first
        r.close(D1 + 5000)
        rep = r.run(seal=False)
        bad = lines(rep, "drowning", "mismatch")
        self.assertEqual(len(bad), 1)
        self.assertIn("out of order", bad[0]["detail"])
        # an entry for the later instant before the earlier one is out of order as well
        r = Rig()
        r.tide(0)
        r.drown("alice", 0)
        r.drown("bob", 0)
        r.tide(1)
        r.close(D2 + 5000)
        rep = r.run(seal=False)
        self.assertEqual(len(lines(rep, "drowning", "mismatch")), 2)       # both second drownings are missing

    def test_an_entry_with_no_drowning_due_is_a_mismatch(self):
        r = Rig()
        r.instant(0)
        r.drown("alice", 0, at=D1 + 900)             # written twice
        r.close(D1 + 5000)
        rep = r.run(seal=False)
        self.assertIn("NOT_DROWNED", lines(rep, "drowning", "mismatch")[0]["detail"])

    def test_drownings_written_in_due_order_raise_no_advice_about_order(self):
        r = self.two_instants()
        r.run()
        self.assertEqual([a for a in r.v.advice if "agent_drowned" in a], [])

    def test_before_the_reveal_the_replay_is_could_not_check_and_the_entry_checks_still_run(self):
        r = Rig()
        r.instant(0)
        rep = r.run(seal=False)                       # no season_closed: no seed
        v = T.verdicts(rep)
        self.assertEqual(v["drowning"], "could_not_check")
        self.assertEqual(v["agent_drowned"], "verified")
        self.assertEqual(rep["verdict"], "could_not_check")
        r = Rig()
        r.tide(0)
        r.drown(r.order[0], 0, cargo={})
        rep = r.run(seal=False)
        self.assertEqual(T.verdicts(rep)["agent_drowned"], "mismatch")

    def test_the_inventory_ceiling_counts_the_cargo_as_received(self):
        # alice came ashore with 20 timber: contributing 20 is fine, 21 is not
        for amount, ok in ((20, True), (21, False)):
            r = Rig()
            r.instant(0)
            r.c.agent(D1 + 1000, "alice", "contributed", {"resource": "timber", "amount": amount})
            r.close(D1 + 5000)
            rep = r.run(seal=False)
            self.assertEqual(not lines(rep, "contribute_inventory", "mismatch"), ok, amount)
        # the same, before the reveal: only the seed free ceiling is judged
        r = Rig()
        r.instant(0)
        # kit 42 plus cargo 42 is all she can ever have held: 84 units are within the bound, the 85th is not
        for i, (res, n) in enumerate((("timber", 40), ("stone", 40), ("salt", 4), ("fish", 1))):
            r.c.agent(D1 + 1000 * (i + 1), "alice", "contributed", {"resource": res, "amount": n})
        rep = r.run(seal=False)
        bad = lines(rep, "contribute_bound", "mismatch")
        self.assertEqual([x["seq"] for x in bad], [len(r.c.entries)])


class TestShelter(unittest.TestCase):
    """Spec 11.11 part 3: what stands on a tile counts, since the rule is the one terrain rule. Alice stands on a sea wall
    (raise 40) built on the spawn tile (elevation 309, so h = 349): dry at 320 and 340, under water at 360. Bob stands
    on the same tile and is sheltered by the same wall."""

    def rig(self, wall=True):
        r = Rig()
        c = r.c
        if wall:
            m = c.agent(T.A + 50, "alice", "motion_filed", {"title": "Enable sea_wall", "text": "",
                                                            "change": {"type": "enable", "mechanic": "sea_wall"}})
            c.agent(T.A + 70, "alice", "vote_cast", {"motion": m, "choice": "aye", "reason": T.reason()})
            c.agent(T.A + 80, "bob", "vote_cast", {"motion": m, "choice": "aye", "reason": T.reason()})
            c.world(T.A + 60_100, "motion_closed", {"motion": m, "aye": 2, "nay": 0, "abstain": 0, "electorate": 2, "quorum": 2,
                                                    "outcome": "passed", "effect": "applied"})
            c.agent(T.A + 61_000, "alice", "built", {"structure": "sea_wall", "dir": "here"})
        return r

    def entry(self, r, name, level, at_tile, respawn, cargo, at):
        r.c.world(at, "agent_drowned", {"agent": r.id[name], "q": at_tile[0], "r": at_tile[1], "at_level": level,
                                        "respawn": {"q": respawn[0], "r": respawn[1]}, "cargo": cargo})

    def sheltered_ledger(self, wrongly_at=None):
        r = self.rig()
        r.tide(0)
        if wrongly_at == 0:
            self.entry(r, "bob", 320, (65, 126), (65, 125), dict(KITS["bob"]), D1 + 500)
        r.tide(1)
        r.tide(2)
        # at 360 the wall floods (h = 349) and both, standing on it, drown for the first time: each brings its home kit
        self.entry(r, "alice", 360, (65, 126), (66, 124), dict(KITS["alice"]), D3 + 500)
        self.entry(r, "bob", 360, (65, 126), (66, 124), dict(KITS["bob"]), D3 + 500)
        r.close(D3 + 5000)
        return r

    def test_a_wall_shelters_its_standing_agent_until_it_floods(self):
        r = self.sheltered_ledger()
        rep = r.run(seal=False)
        self.assertEqual(lines(rep, "drowning", "mismatch"), [])
        self.assertEqual(lines(rep, "agent_drowned", "mismatch"), [])
        self.assertEqual(lines(rep, "drowning", "verified")[0]["detail"], "2 checked")

    def test_a_drowning_the_wall_prevents_is_a_mismatch(self):
        r = self.sheltered_ledger(wrongly_at=0)
        rep = r.run(seal=False)
        self.assertTrue(lines(rep, "drowning", "mismatch"))
        self.assertIn("NOT_DROWNED", lines(rep, "drowning", "mismatch")[0]["detail"])

    def test_alice_unsheltered_would_have_drowned_at_the_first_instant(self):
        r = self.rig(wall=False)
        r.tide(0)
        for n in r.order:
            self.entry(r, n, 320, (65, 126), (65, 125), dict(KITS[n]), D1 + 500)
        r.close(D1 + 5000)
        rep = r.run(seal=False)
        self.assertEqual(lines(rep, "drowning", "mismatch"), [])

    def test_the_cut_follows_the_drowning_that_happens_not_the_one_that_is_sheltered(self):
        r = self.sheltered_ledger()
        r.run(seal=False)
        # alice's builder progress (the wall) is above no cut until she drowns at 360, then it is voided
        self.assertEqual(r.v.lifetime("builder", r.id["alice"]), 0)
        r = self.rig()
        r.tide(0)
        r.close(D1 + 5000)
        r.run(seal=False)
        self.assertEqual(r.v.lifetime("builder", r.id["alice"]), 1)


class TestBridge(unittest.TestCase):
    def test_an_agent_on_a_bridge_over_water_is_safe_at_every_instant(self):
        # Spec 11.11 part 3: a bridged water tile is passable shore and not water, so nobody drowns on it.
        r = Rig(solo=True, governance__quorum_min=1)  # an electorate of 1 reaches quorum only if quorum_min is 1 (D77)
        c = r.c
        s, sp, water, land = T.sea_geometry(r.phys)
        wd = water[0]
        m = c.agent(T.A + 50, "alice", "motion_filed", {"title": "Enable bridge", "text": "",
                                                        "change": {"type": "enable", "mechanic": "bridge"}})
        c.agent(T.A + 70, "alice", "vote_cast", {"motion": m, "choice": "aye", "reason": T.reason()})
        c.world(T.A + 60_100, "motion_closed", {"motion": m, "aye": 1, "nay": 0, "abstain": 0, "electorate": 1, "quorum": 1,
                                                "outcome": "passed", "effect": "applied"})
        c.agent(T.A + 61_000, "alice", "built", {"structure": "bridge", "dir": wd})
        c.agent(T.A + 62_000, "alice", "moved", {"dir": wd})
        for k in range(3):
            r.tide(k)
        r.close(D3 + 5000)
        rep = r.run(seal=False)
        self.assertEqual(lines(rep, "drowning", "mismatch"), [])
        self.assertEqual(lines(rep, "move_water", "mismatch"), [])
        self.assertTrue(lines(rep, "build_place", "verified"))


class TestWhatADrowningDoes(unittest.TestCase):
    def test_the_inventory_is_exactly_the_cargo_and_a_second_drowning_leaves_nothing(self):
        r = Rig()
        r.instant(0)
        r.c.agent(D1 + 1000, "alice", "contributed", {"resource": "timber", "amount": 20})   # the kit she came ashore with
        r.instant(1)
        r.c.agent(D2 + 1000, "alice", "contributed", {"resource": "timber", "amount": 1})    # nothing left
        r.close(D2 + 5000)
        rep = r.run(seal=False)
        bad = lines(rep, "contribute_inventory", "mismatch")
        self.assertEqual([x["seq"] for x in bad], [len(r.c.entries) - 2])

    def test_action_points_start_again_at_zero(self):
        r = Rig()
        r.instant(0)
        # a gather needs 2 AP: none at the instant (she had 60 before), one more per 90 s
        for at, ok in ((D1 + 1000, False), (D1 + 180_000, True)):
            r = Rig()
            r.instant(0)
            r.c.agent(at, "alice", "gathered", {"dir": "here"})
            r.close(D1 + 200_000)
            rep = r.run(seal=False)
            self.assertEqual(bool(lines(rep, "gather_ap", "verified")), ok, at)
            self.assertEqual(bool(lines(rep, "gather_ap", "mismatch")), not ok, at)

    def test_an_action_after_the_entry_is_replayed_from_the_respawn_tile(self):
        r = Rig()
        r.instant(0)
        r.c.agent(D1 + 180_000, "alice", "gathered", {"dir": "here"})   # (65, 125) is dry shore; (65, 126) was water
        r.close(D1 + 200_000)
        rep = r.run(seal=False)
        self.assertEqual(lines(rep, "gather_source", "mismatch"), [])
        self.assertTrue(lines(rep, "gather_source", "verified"))
        # a move judged from the respawn tile (65, 125), not the old one
        r = Rig()
        r.instant(0)
        r.c.agent(D1 + 180_000, "alice", "moved", {"dir": "w"})
        r.close(D1 + 200_000)
        rep = r.run(seal=False)
        self.assertEqual(lines(rep, "move_bounds", "mismatch"), [])

    def test_an_action_before_the_entry_is_a_mismatch(self):
        r = Rig()
        r.tide(0)
        r.c.agent(D1 + 100, "alice", "contributed", {"resource": "timber", "amount": 1})   # it drowned at D1, no entry yet
        for n in r.order:
            r.drown(n, 0, at=D1 + 600)
        r.close(D1 + 5000)
        rep = r.run(seal=False)
        bad = lines(rep, "drowning", "mismatch")
        self.assertEqual(len(bad), 1)
        self.assertIn("DROWNED", bad[0]["detail"])
        # filings that read no position are not refused
        r = Rig()
        r.tide(0)
        r.c.agent(D1 + 100, "alice", "vote_cast", {"motion": r.forge, "choice": "aye", "reason": T.reason()})
        for n in r.order:
            r.drown(n, 0, at=D1 + 600)
        r.close(D1 + 5000)
        rep = r.run(seal=False)
        self.assertEqual(lines(rep, "drowning", "mismatch"), [])

    def test_a_found_town_filing_is_a_world_action_too(self):
        r = Rig()
        r.tide(0)
        r.c.agent(D1 + 100, "alice", "motion_filed", {"title": "Found a town", "text": "",
                                                       "change": {"type": "found_town", "name": "X", "q": 1, "r": 1}})
        for n in r.order:
            r.drown(n, 0, at=D1 + 600)
        r.close(D1 + 5000)
        rep = r.run(seal=False)
        self.assertEqual(len(lines(rep, "drowning", "mismatch")), 1)


class TestBadgesAfterDrowning(unittest.TestCase):
    """Spec 11.11 part 10: progress before the agent's last agent_drowned entry does not count, except Returner."""

    def test_explorer_progress_is_voided_and_returner_is_not(self):
        r = Rig()
        r.instant(0)
        r.close(D1 + 5000)
        rep = r.run(seal=False)
        a = r.id["alice"]
        self.assertEqual(r.v.lifetime("explorer", a), 0)
        # the control: with no entry the same ledger counts the join's discoveries (and the drowning is a mismatch)
        r = Rig()
        r.tide(0)
        r.close(D1 + 5000)
        r.run(seal=False)
        self.assertGreater(r.v.lifetime("explorer", a), 0)

    def test_the_season_result_drops_the_voided_tiers(self):
        r = Rig()
        r.instant(0)
        r.close(D1 + 5000)
        T.seal(r.c)
        rec = V.Verifier(r.c.entries)
        rec.run()
        res = rec.closes[-1]["payload"]
        self.assertEqual(res["badges"], [])               # alice would hold Explorer Copper without the drowning
        r = Rig()
        r.tide(0)
        r.close(D1 + 5000)
        T.seal(r.c)
        rec = V.Verifier(r.c.entries)
        rec.run()
        res = rec.closes[-1]["payload"]
        self.assertEqual([b["agent"] for b in res["badges"]], [r.id["alice"]])
        self.assertEqual(res["badges"][0]["tiers"], {"explorer": "Silver"})

    def test_voter_is_voided_by_a_later_drowning_but_not_by_an_earlier_one(self):
        r = Rig()
        r.c.agent(T.A + 100, "alice", "vote_cast", {"motion": r.forge, "choice": "aye", "reason": T.reason()})
        r.instant(0)
        r.c.agent(D1 + 1000, "bob", "vote_cast", {"motion": r.forge, "choice": "aye", "reason": T.reason()})
        r.close(D1 + 5000)
        r.run(seal=False)
        self.assertEqual(r.v.lifetime("voted", r.id["alice"]), 0)   # her vote is below her cut
        self.assertEqual(r.v.lifetime("voted", r.id["bob"]), 1)     # his is above it

    def test_lawmaker_counts_by_the_filing_not_the_close(self):
        phys = dict(governance__vote_ms=STEP // 2)
        r = Rig(**phys)
        c = r.c
        m1 = c.agent(D1 - 1000, "alice", "motion_filed", {"title": "Enable dock", "text": "",
                                                          "change": {"type": "enable", "mechanic": "dock"}})
        c.agent(D1 - 900, "alice", "vote_cast", {"motion": m1, "choice": "aye", "reason": T.reason()})
        c.agent(D1 - 800, "bob", "vote_cast", {"motion": m1, "choice": "aye", "reason": T.reason()})
        r.instant(0)
        m2 = c.agent(D1 + 2000, "alice", "motion_filed", {"title": "Enable bridge", "text": "",
                                                          "change": {"type": "enable", "mechanic": "bridge"}})
        c.agent(D1 + 3000, "alice", "vote_cast", {"motion": m2, "choice": "aye", "reason": T.reason()})
        c.agent(D1 + 3100, "bob", "vote_cast", {"motion": m2, "choice": "aye", "reason": T.reason()})
        for m, due in ((m1, D1 - 1000 + STEP // 2), (m2, D1 + 2000 + STEP // 2)):
            c.world(due, "motion_closed", {"motion": m, "aye": 2, "nay": 0, "abstain": 0, "electorate": 2, "quorum": 2,
                                           "outcome": "passed", "effect": "applied"})
        r.close(D1 + STEP // 2 + 10_000)
        r.run(seal=False)
        a = r.id["alice"]
        self.assertEqual(r.v.lifetime("ballot", a), 1)               # only the motion filed after the cut
        self.assertEqual(r.v.lifetime("passed", a), 1)
        self.assertEqual(r.v.lifetime("voted", a), 1)


class TestFixtureDrownings(unittest.TestCase):
    """The reference agrees on these (compare.py --strict); here the drowning's own verdicts are pinned."""

    def test_closed_season(self):
        rep = T.run_fixture("closed-season")
        v = T.verdicts(rep)
        self.assertEqual((v["drowning"], v["agent_drowned"]), ("verified", "verified"))
        self.assertEqual(lines(rep, "drowning", "verified")[0]["detail"], "2 checked")

    def test_a_drowning_entry_with_the_wrong_respawn_is_caught_in_the_rehearsal(self):
        es = copy.deepcopy(T.load_fixture("closed-season"))
        for e in es:
            if e["kind"] == "agent_drowned":
                e["payload"]["respawn"] = {"q": 1, "r": 1}
                break
        rep = V.verify_entries(es)
        self.assertEqual(T.verdicts(rep)["drowning"], "mismatch")

    def test_tamper_payload_names_the_missing_drownings(self):
        rep = T.run_fixture("tamper-payload")
        self.assertTrue(any("no agent_drowned was written" in x["detail"] for x in lines(rep, "drowning", "mismatch")))


class TestDrowningSpawnKey(unittest.TestCase):
    """Spec 11.2 "Drowning": only an agent_drowned entry that passes its own checks of 11.11 (shape, a joined agent, tiles
    on the map, a level the water had, the cargo) gives its agent the key respawn:<n> at (0, 0); one that fails changes
    nothing. Judged on the open ledger, where the replay is could_not_check and only these entry checks run."""

    def key(self, r, name):
        v = V.Verifier(r.c.entries)
        v.run()
        pl = v.season.players[r.id[name]]
        return pl.skey, pl.rel

    def test_a_drowning_that_fails_its_checks_leaves_the_key(self):
        for why, over in (("a tile off the map", {"q": 9999}), ("a respawn off the map", {"respawn": {"q": -500, "r": 0}}),
                          ("a level the water never had", {"at_level": 321}), ("the wrong cargo", {"cargo": {"stone": 1}})):
            with self.subTest(why):
                r = Rig()
                r.c.agent(D1 - 1000, "alice", "moved", {"dir": "ne"})
                r.drown("alice", 0, **over)
                rep = V.verify_entries(r.c.entries, None, None, r.c.entries[0]["entry_hash"])
                self.assertTrue(lines(rep, "agent_drowned", "mismatch"), why)
                self.assertEqual(self.key(r, "alice"), ("L300:pre:S0", (1, -1)), why)

    def test_a_drowning_that_passes_its_checks_resets_the_key(self):
        r = Rig()
        r.c.agent(D1 - 1000, "alice", "moved", {"dir": "ne"})
        n = r.drown("alice", 0)
        self.assertEqual(self.key(r, "alice"), ("respawn:%d" % n, (0, 0)))


if __name__ == "__main__":
    unittest.main()
