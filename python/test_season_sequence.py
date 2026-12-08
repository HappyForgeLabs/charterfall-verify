"""Spec 7.3 "Opening a later season" (D36): the four season_sequence rules, written from the spec text alone.

Each ledger is genesis, a season_opened, its season_closed, then one or more later season_opened entries. Only the
season_sequence and season_opened lines are read: the ledgers carry no Forge ballot or result, and the other checks
those omissions trip are not what these tests are about.
"""
import hashlib
import unittest

import verify as V
from test_verify import A, T0, WEEK, SEED, Chain, test_physics

CLOSE = T0 + 8 * WEEK


def seed(n):
    return hashlib.sha256(b"season seed %d" % n).digest()


def opened(c, at, name, sd, starts_at):
    phys = test_physics(season=name)
    return c.operator(at, "season_opened", {"season": name, "theme": "rising_tide", "physics": phys,
                                            "physics_hash": V.sha256hex(V.canon(phys).encode()),
                                            "seed_commitment": V.sha256hex(sd), "starts_at": starts_at})


def first_season(name="s1"):
    c = Chain()
    c.genesis(A)
    opened(c, A, name, SEED, T0)
    c.operator(CLOSE, "season_closed", {"season": name, "seed": SEED.hex()})
    return c


def run(c):
    v = V.Verifier(c.entries)
    rep = v.run()
    return v, rep


def lines(rep, cid, verdict="mismatch"):
    return [x for x in rep["checks"] if x["id"] == cid and x["verdict"] == verdict]


class TestSeasonSequence(unittest.TestCase):
    def assert_breaks(self, c, seq, why):
        v, rep = run(c)
        bad = lines(rep, "season_sequence")
        self.assertEqual([x["seq"] for x in bad], [seq], rep["checks"])
        self.assertIn(why, bad[0]["detail"])
        # A failing entry counts no verified season_opened and no verified season_sequence, and opens no season.
        self.assertEqual(v.R.rec["season_opened"]["ok"], 1)
        self.assertEqual(v.R.rec["season_sequence"]["ok"], 0)
        self.assertIsNone(v.season)
        self.assertEqual([s.id for s in v.accepted], [c.entries[1]["payload"]["season"]])

    def test_rule_1_a_name_already_used(self):
        # The previous name is not s<N>, so rule 1 alone applies: reusing it is the one failure.
        c = first_season("spring")
        seq = opened(c, CLOSE + 1, "spring", seed(2), CLOSE + 1)
        self.assert_breaks(c, seq, "already used")

    def test_rule_2_numbered_in_order(self):
        c = first_season()
        seq = opened(c, CLOSE + 1, "s3", seed(2), CLOSE + 1)
        self.assert_breaks(c, seq, "must be s2")

    def test_rule_2_counts_in_decimal(self):
        # After s9 comes s10, not s91 or s010.
        c = first_season("s9")
        seq = opened(c, CLOSE + 1, "s91", seed(2), CLOSE + 1)
        self.assert_breaks(c, seq, "must be s10")
        c = first_season("s9")
        opened(c, CLOSE + 1, "s10", seed(2), CLOSE + 1)
        v, rep = run(c)
        self.assertEqual(lines(rep, "season_sequence"), [])
        self.assertEqual(v.R.rec["season_sequence"]["ok"], 1)

    def test_rule_2_does_not_apply_after_a_name_without_the_form(self):
        for prev in ("spring", "s01", "s0", "s_1"):
            c = first_season(prev)
            opened(c, CLOSE + 1, "anything", seed(2), CLOSE + 1)
            v, rep = run(c)
            self.assertEqual(lines(rep, "season_sequence"), [], prev)
            self.assertEqual(v.R.rec["season_sequence"]["ok"], 1, prev)

    def test_rule_3_a_start_before_the_previous_close(self):
        c = first_season()
        seq = opened(c, CLOSE + 1, "s2", seed(2), CLOSE - 1)
        self.assert_breaks(c, seq, "before the previous close")

    def test_rule_3_a_start_exactly_at_the_close_passes(self):
        c = first_season()
        opened(c, CLOSE + 1, "s2", seed(2), CLOSE)
        v, rep = run(c)
        self.assertEqual(lines(rep, "season_sequence"), [], rep["checks"])
        self.assertEqual(lines(rep, "season_opened"), [], rep["checks"])
        self.assertEqual(v.R.rec["season_sequence"]["ok"], 1)
        self.assertEqual(v.R.rec["season_opened"]["ok"], 2)
        self.assertEqual(v.season.id, "s2")

    def test_rule_4_a_seed_already_committed(self):
        c = first_season()
        seq = opened(c, CLOSE + 1, "s2", SEED, CLOSE + 1)
        self.assert_breaks(c, seq, "seed_commitment")

    def test_each_failing_rule_is_its_own_mismatch(self):
        c = first_season()
        seq = opened(c, CLOSE + 1, "s1", SEED, CLOSE - 1)      # rules 1, 2, 3 and 4 all fail
        v, rep = run(c)
        bad = lines(rep, "season_sequence")
        self.assertEqual([x["seq"] for x in bad], [seq] * 4, bad)

    def test_a_failing_season_opened_is_treated_as_absent(self):
        c = first_season()
        rejected = opened(c, CLOSE + 1, "s2", SEED, CLOSE + 1)          # rule 4: opens no season
        c.operator(CLOSE + 2, "season_closed", {"season": "s2", "seed": SEED.hex()})   # so nothing is open to close
        # Judged against s1 alone: were the rejected entry an earlier season, "s2" would be a reused name and not s3.
        opened(c, CLOSE + 3, "s2", seed(2), CLOSE + 3)
        v, rep = run(c)
        self.assertEqual([x["seq"] for x in lines(rep, "season_sequence")], [rejected])
        self.assertEqual(v.R.rec["season_sequence"]["ok"], 1)
        self.assertEqual([x["detail"] for x in lines(rep, "season_closed")], ["no season is open"])
        self.assertEqual([s.id for s in v.accepted], ["s1", "s2"])
        self.assertEqual(v.season.id, "s2")
        self.assertEqual(lines(rep, "season_opened"), [])

    def test_the_previous_close_is_the_accepted_seasons_close(self):
        # After a rejected entry the previous season stays s1, so the start is judged against s1's close.
        c = first_season()
        opened(c, CLOSE + 1, "s2", SEED, CLOSE + 1)                       # rejected (rule 4)
        seq = opened(c, CLOSE + 5, "s2", seed(2), CLOSE - 1)              # before s1's close
        v, rep = run(c)
        bad = lines(rep, "season_sequence")
        self.assertEqual([x["seq"] for x in bad][-1], seq)
        self.assertIn("before the previous close at %d" % CLOSE, bad[-1]["detail"])

    def test_the_first_season_opened_has_no_season_sequence_line(self):
        c = first_season()
        v, rep = run(c)
        self.assertNotIn("season_sequence", v.R.rec)
        self.assertEqual([x for x in rep["checks"] if x["id"] == "season_sequence"], [])

    def test_a_season_opened_that_fails_another_check_is_not_judged(self):
        # The rules run only once the entry passed every other season_opened check.
        c = first_season()
        opened(c, CLOSE + 1, "s2", SEED, CLOSE + 1)
        c.entries[-1]["payload"]["physics_hash"] = "0" * 64
        c.entries[-1]["entry_hash"] = V.entry_hash_of(c.entries[-1])
        v, rep = run(c)
        self.assertNotIn("season_sequence", v.R.rec)
        self.assertEqual(len(lines(rep, "season_opened")), 1)
        # And it is no earlier season: a later s2 is judged against s1 alone (its name, its number and s1's close).
        c.operator(CLOSE + 4 * WEEK, "season_closed", {"season": "s2", "seed": SEED.hex()})
        opened(c, CLOSE + 4 * WEEK + 1, "s2", seed(3), CLOSE + 1)
        v, rep = run(c)
        self.assertEqual(lines(rep, "season_sequence"), [], rep["checks"])
        self.assertEqual(v.R.rec["season_sequence"]["ok"], 1)

    def test_three_seasons(self):
        c = first_season()
        opened(c, CLOSE + 1, "s2", seed(2), CLOSE + 1)
        c.operator(CLOSE + 10 * WEEK, "season_closed", {"season": "s2", "seed": seed(2).hex()})
        seq = opened(c, CLOSE + 10 * WEEK + 1, "s3", SEED, CLOSE + 10 * WEEK + 1)   # s1's seed, two seasons back
        self.assert_three(c, seq)

    def assert_three(self, c, seq):
        v, rep = run(c)
        bad = lines(rep, "season_sequence")
        self.assertEqual([x["seq"] for x in bad], [seq], bad)
        self.assertIn("seed_commitment", bad[0]["detail"])
        self.assertEqual(v.R.rec["season_sequence"]["ok"], 1)


if __name__ == "__main__":
    unittest.main()
