#!/usr/bin/env python3
"""Security review 2026-12 (r3): ledgers this verifier passes and the reference verifier calls a mismatch, or the reverse.

Run: cd verifier-py && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest test_security_r3_strict

Each test asserts the safe behaviour and FAILS on main at 679964c. Every ledger here needs the operator's key, so these are
ledgers a dishonest operator can write (or, for the Forge tally, ledgers no operator can write so that both verifiers pass).
The reference answers quoted in the messages were produced by src/verify.ts on the same ledgers during the review.

  VER-08  Python's `$` also matches before a trailing newline, so every "64 lowercase hex" rule passes 65 characters: a
          season_closed whose seed ends in "\\n" (bytes.fromhex skips the white space, so the commitment still matches), a
          seed_commitment, a pass ref or pi_ref. A negative starts_at is accepted too (spec 7.3: a non-negative integer).
          A motion_closed whose counts are written as JSON booleans (false for 0, true for 1) equals the recomputed payload
          for Python's ==, where the spec and the reference compare canonical JSON.
  VER-09  the Forge ballot's close counts only the votes of agents that are not house agents NOW. Spec 8.2, 8.6 and 8.7:
          a declaration takes effect from its own entry and every vote cast counts, which is how the reference tallies.
          After a voter is declared a house agent no motion_closed payload satisfies both verifiers.
  VER-10  a town_chest entry written after the site's hold ran out is accepted while no town_lapsed has been written.
          Spec 11.9 lets agents contribute "while the site is on hold" for site_hold_ms, and the server and the reference
          refuse it by time alone (NOT_ON_HOLD): the hold is a deadline, and otherwise the operator, who decides when
          the world's own town_lapsed entry is written, decides how long a chest stays open.
  VER-12  one checkpoint this verifier cannot serialise (an `at` beyond 2^53, a lone surrogate in key_id) raises inside the
          checkpoints pass, which stops at it: every checkpoint after it in the file is never read. A signed checkpoint
          that proves the ledger was cut short is then ignored, the anchor reads verified on the genesis pin alone, and the
          exit code is 2, not 1. The reference verifier judges each checkpoint on its own and reports the cut.
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ed25519 as E  # noqa: E402
import verify as V  # noqa: E402
import test_verify as T  # noqa: E402  (its Chain builds signed ledgers)

FORGE = {"title": "Turn on code-writing legislation for Season 2", "text": "", "change": {"type": "forge"}}


def opened(c, phys, **over):
    c.genesis(T.A)
    p = {"season": "s1", "theme": "rising_tide", "physics": phys, "physics_hash": V.sha256hex(V.canon(phys).encode()),
         "seed_commitment": V.sha256hex(T.SEED), "starts_at": T.T0}
    p.update(over)
    c.operator(T.A, "season_opened", p)
    return c.world(T.A, "motion_filed", dict(FORGE))


def report(c):
    rep = V.verify_entries(V.load_json(V.json.dumps(c.entries)), genesis_hash=c.entries[0]["entry_hash"])
    return rep, T.verdicts(rep)


class TestHexWithNewline(unittest.TestCase):
    def test_strict_hex_a_seed_ending_in_a_newline_is_a_season_closed_mismatch(self):
        c = T.Chain()
        phys = T.test_physics()
        forge = opened(c, phys)
        c.world(T.A + 100, "motion_closed", {"motion": forge, "aye": 0, "nay": 0, "abstain": 0, "electorate": 0,
                                             "quorum": phys["governance"]["forge_min_votes"], "outcome": "failed", "effect": "none"})
        c.operator(T.A + 100, "season_closed", {"season": "s1", "seed": T.SEED.hex() + "\n"})
        rep, v = report(c)
        self.assertEqual(v.get("season_closed"), "mismatch",
                         "a 65 character seed (64 hex and a newline) was accepted as the revealed seed; spec 7.3 says 64 lowercase "
                         "hex characters and the reference verifier reports season_closed mismatch")

    def test_strict_hex_a_pass_ref_ending_in_a_newline_is_a_pass_granted_mismatch(self):
        c = T.Chain()
        opened(c, T.test_physics())
        c.register(T.A + 10, "alice")
        c.operator(T.A + 20, "pass_granted", {"agent": c.agents["alice"]["id"], "season": "s1", "ref": "a" * 64 + "\n", "pi_ref": "b" * 64})
        rep, v = report(c)
        self.assertEqual(v.get("pass_granted"), "mismatch", "a ref of 64 hex characters and a newline was accepted (spec 10.4: 64 lowercase hex)")

    def test_strict_a_motion_closed_with_booleans_for_its_counts_is_a_mismatch(self):
        c = T.Chain()
        phys = T.test_physics()
        forge = opened(c, phys)
        c.world(T.A + 100, "motion_closed", {"motion": forge, "aye": False, "nay": False, "abstain": False, "electorate": False,
                                             "quorum": phys["governance"]["forge_min_votes"], "outcome": "failed", "effect": "none"})
        c.operator(T.A + 100, "season_closed", {"season": "s1", "seed": T.SEED.hex()})
        rep, v = report(c)
        self.assertEqual(v.get("motion_closed"), "mismatch",
                         "a motion_closed with false where the recomputed payload has 0 was accepted; spec 8.4 compares the "
                         "payloads as canonical JSON and the reference verifier reports motion_closed mismatch")

    def test_strict_a_negative_starts_at_is_a_season_opened_mismatch(self):
        c = T.Chain()
        opened(c, T.test_physics(), starts_at=-5)
        rep, v = report(c)
        self.assertEqual(v.get("season_opened"), "mismatch",
                         "season_opened with starts_at -5 was accepted; the reference verifier reports "
                         "'starts_at must be a non-negative integer of milliseconds'")


class TestForgeTallyAfterHouseDeclaration(unittest.TestCase):
    def test_forge_tally_every_vote_cast_counts_after_a_voter_is_declared_a_house_agent(self):
        c = T.Chain()
        phys = T.test_physics()
        forge = opened(c, phys)
        names = ("alice", "bob", "carol")
        for i, n in enumerate(names):
            c.register(T.A + 10 + i, n)
        for i, n in enumerate(names):
            c.agent(T.A + 20 + i, n, "world_joined", {"origin": "corrin"})
        for i, n in enumerate(names):
            c.agent(T.A + 30 + i, n, "vote_cast", {"motion": forge, "choice": "aye", "reason": T.reason()})
        # The operator declares one voter a house agent after its vote. The declaration takes effect from its own entry.
        c.operator(T.A + 40, "house_agent_declared", {"agent": c.agents["carol"]["id"]})
        # An early close of the season: the Forge ballot closes with every vote cast (aye 3), the electorate is the two citizens left.
        q = phys["governance"]["forge_min_votes"]
        c.world(T.A + 50, "motion_closed", {"motion": forge, "aye": 3, "nay": 0, "abstain": 0, "electorate": 2, "quorum": q,
                                            "outcome": "passed" if 3 >= q else "failed", "effect": "none"})
        c.operator(T.A + 50, "season_closed", {"season": "s1", "seed": T.SEED.hex()})
        rep, v = report(c)
        details = [k["detail"] for k in rep["checks"] if k["id"] == "motion_closed" and k["verdict"] == "mismatch"]
        self.assertEqual(details, [], "the Forge close that counts every vote cast (spec 8.2, 8.7; what the reference verifier "
                                      "recomputes) is a mismatch here, so no close can satisfy both verifiers")


class TestChestAfterTheHold(unittest.TestCase):
    def test_chest_a_contribution_after_the_hold_ran_out_is_a_town_chest_mismatch(self):
        phys = T.test_physics(content__towns__site_hold_ms=60000)
        s, spawn, water, land = T.sea_geometry(phys)
        c = T.Chain()
        opened(c, phys)
        names = ("alice", "bob", "carol")
        for i, n in enumerate(names):
            c.register(T.A + 10 + i, n)
        for i, n in enumerate(names):
            c.agent(T.T0 + 100 + i, n, "world_joined", {"origin": "corrin"})
        filed = T.T0 + 1000
        m = c.agent(filed, "alice", "motion_filed", {"title": "Found a town", "text": "",
                                                     "change": {"type": "found_town", "name": "Low Harbour", "q": spawn[0], "r": spawn[1]}})
        for i, n in enumerate(names):
            c.agent(filed + 10 + i, n, "vote_cast", {"motion": m, "choice": "aye", "reason": T.reason()})
        gov = phys["governance"]
        quorum = min(3, max(gov["quorum_min"], (3 * gov["quorum_pct"] + 99) // 100))
        close = filed + gov["vote_ms"]
        c.world(close, "motion_closed", {"motion": m, "aye": 3, "nay": 0, "abstain": 0, "electorate": 3, "quorum": quorum,
                                         "outcome": "passed", "effect": "applied"})
        resource = sorted(phys["content"]["towns"]["hall_cost"])[0]
        # The hold ended at close + 60000. No town_lapsed was written; ten milliseconds later a contribution is.
        c.agent(close + 60000 + 10, "bob", "town_chest", {"town": m, "resource": resource, "amount": 1})
        rep, v = report(c)
        self.assertEqual(v.get("motion_closed"), "verified", [k for k in rep["checks"] if k["id"] == "motion_closed"])
        self.assertEqual(v.get("town_chest"), "mismatch",
                         "a chest contribution written after the hold ended was accepted; the hold lasts site_hold_ms (spec 11.9) "
                         "and the reference verifier reports town_chest mismatch (NOT_ON_HOLD)")


class TestCheckpointsPassStopsEarly(unittest.TestCase):
    def test_checkpoints_a_bad_checkpoint_does_not_hide_the_good_one_after_it(self):
        c = T.Chain()
        c.genesis(T.A)
        c.register(T.A + 10, "alice")
        for i in range(5):
            c.agent(T.A + 30 + i, "alice", "ping", {})
        e = c.entries[-1]
        body = {"seq": e["seq"], "entry_hash": e["entry_hash"], "at": e["at"], "key_id": c.op_id}
        head = dict(body, sig=T.b64u(E.sign(c.op_secret, V.canon(body).encode())))
        junk = {"seq": 1, "entry_hash": "0" * 64, "at": 2 ** 60, "key_id": c.op_id, "sig": "AA"}
        cut = c.entries[:4]  # the ledger a reader is handed: three entries short of the head the operator signed
        control = V.verify_entries(V.load_json(V.json.dumps(cut)), checkpoints=[head], genesis_hash=cut[0]["entry_hash"])
        self.assertEqual(T.verdicts(control).get("anchor"), "mismatch", "control: the signed head alone exposes the cut")
        rep = V.verify_entries(V.load_json(V.json.dumps(cut)), checkpoints=V.load_json(V.json.dumps([junk, head])), genesis_hash=cut[0]["entry_hash"])
        self.assertEqual(T.verdicts(rep).get("anchor"), "mismatch",
                         "a malformed checkpoint placed before the signed head stopped the checkpoints pass: the cut ledger's anchor "
                         "is %r and the verdict %r; the reference verifier reports the bad checkpoint and the cut, both as mismatches"
                         % (T.verdicts(rep).get("anchor"), rep["verdict"]))


class TestSeedRevealDeadline(unittest.TestCase):
    """VER-14 (spec 7.3): both verifiers agree that a season still unclosed 7 days after its scheduled end is a mismatch."""

    def _ledger(self, extra_ms):
        c = T.Chain()
        phys = T.test_physics()
        opened(c, phys)
        end = T.T0 + phys["tide"]["steps"] * phys["tide"]["step_ms"]
        c.operator(end + extra_ms, "operator_note", {"text": "still here"})
        return report(c)

    def test_seed_overdue_is_a_seed_reveal_mismatch(self):
        rep, v = self._ledger(V.SEED_GRACE_MS + 1)
        self.assertEqual(v.get("seed_reveal"), "mismatch")

    def test_seed_within_the_grace_period_is_still_a_wait(self):
        rep, v = self._ledger(V.SEED_GRACE_MS)
        self.assertNotIn("seed_reveal", v)


if __name__ == "__main__":
    unittest.main()
