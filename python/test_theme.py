#!/usr/bin/env python3
"""Tests for the theme ballot (spec 7.1, 7.3, 8.1 to 8.4, 8.8; decision D28), written from the spec alone.

Run: python3 -m unittest discover -s verifier-py -p 'test_*.py'
"""
import copy
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_verify as T  # noqa: E402  (its Chain builds signed ledgers)
import verify as V  # noqa: E402

CANDS = [
    {"id": "frontier", "name": "Frontier Railway", "summary": "A rail line pushed across empty land."},
    {"id": "boomtown", "name": "Boomtown", "summary": "A strike draws a crowd overnight."},
    {"id": "ship", "name": "Generation Ship", "summary": "A closed world that must last."},
]
NAMES = ["alice", "bob", "carol", "dave"]
VOTES = (("alice", "boomtown"), ("bob", "boomtown"), ("carol", "frontier"))


def theme_physics(cands=CANDS, min_votes=3, season="s1"):
    nt = {"candidates": copy.deepcopy(cands)}
    if min_votes is not None:
        nt["min_votes"] = min_votes
    p = T.test_physics()
    p["governance"]["next_theme"] = nt
    p["season"] = season
    return p


def ledger(cands=CANDS, min_votes=3, votes=VOTES, season="s1", filing="direct", house=None, title=None, theme_edit=None,
           close_edit=None, open_motion=False, theme_first=False, extra_after_theme_close=False, physics_edit=None,
           vote_edit=None):
    """genesis, season, Forge ballot, theme ballot, four agents, the votes, the closes, season_closed.
    The honest theme close counts the first valid vote of each non-house agent; `close_edit` then forges it."""
    phys = theme_physics(cands, min_votes, season)
    if physics_edit:
        physics_edit(phys)
    c = T.Chain()
    c.genesis(T.A)
    c.operator(T.A, "season_opened", {"season": season, "theme": "rising_tide", "physics": phys,
                                      "physics_hash": V.sha256hex(V.canon(phys).encode()),
                                      "seed_commitment": V.sha256hex(T.SEED), "starts_at": T.T0})
    forge = c.world(T.A, "motion_filed", {"title": "Turn on code-writing legislation for Season 2", "text": "",
                                          "change": {"type": "forge"}})
    m = re.fullmatch(r"s([1-9][0-9]*)", season)
    n = int(m.group(1)) + 1 if m else None
    theme_p = {"title": ("Choose the theme for Season %d" % n) if n else "Choose the theme for the next season",
               "text": "", "change": {"type": "next_theme"}}
    theme_p.update(theme_edit or {})
    theme = None
    if filing in ("direct", "twice"):
        theme = c.world(T.A, "motion_filed", theme_p)
        if filing == "twice":
            c.world(T.A, "motion_filed", theme_p)
    for i, who in enumerate(NAMES):
        c.register(T.A + 10 + i * 10, who)
    for i, who in enumerate(NAMES):
        c.agent(T.A + 100 + i * 10, who, "world_joined", {"origin": "corrin"})
    if filing == "late":
        theme = c.world(T.A + 150, "motion_filed", theme_p)
    if house:
        c.operator(T.A + 160, "house_agent_declared", {"agent": c.agents[house]["id"]})
    t = T.A + 1000
    seen, tally = set(), {x["id"]: 0 for x in cands}
    for who, choice in votes:
        t += 1000
        payload = {"motion": theme, "choice": choice, "reason": "because the numbers say so"}
        if vote_edit:
            payload = vote_edit(payload)
        c.agent(t, who, "vote_cast", payload)
        if who != house and who not in seen and isinstance(choice, str) and choice in tally:
            seen.add(who)
            tally[choice] += 1
    end = t + 5000
    om = None
    if open_motion:
        om = c.agent(end - 1, "alice", "motion_filed", {"title": "Nothing in particular", "text": "", "change": {"type": "none"}})
    elect = len(NAMES) - (1 if house else 0)
    forge_close = {"motion": forge, "aye": 0, "nay": 0, "abstain": 0, "electorate": elect,
                   "quorum": phys["governance"]["forge_min_votes"], "outcome": "failed", "effect": "none"}
    ids = [x["id"] for x in cands]
    cast = sum(tally.values())
    q = 10 if min_votes is None else min_votes
    win = max(ids, key=lambda i: (tally[i], -ids.index(i))) if cast >= q else ids[0]
    close = {"motion": theme, "tally": tally, "cast": cast, "electorate": elect, "quorum": q, "winner": win,
             "outcome": "decided" if cast >= q else "default", "effect": "none"}
    for k, v in (close_edit or {}).items():
        if v is None:
            close.pop(k, None)
        else:
            close[k] = v
    om_close = {"motion": om, "aye": 0, "nay": 0, "abstain": 0, "electorate": 4, "quorum": 2, "outcome": "failed",
                "effect": "none"}
    c.world(end, "motion_closed", forge_close)
    if theme is not None:
        if theme_first and om:
            c.world(end, "motion_closed", close)
            c.world(end, "motion_closed", om_close)
        else:
            if om:
                c.world(end, "motion_closed", om_close)
            c.world(end, "motion_closed", close)
    if extra_after_theme_close:
        c.world(end, "tide_rose", {"step": 1, "level": 320})
    c.operator(end, "season_closed", {"season": season, "seed": T.SEED.hex()})
    return c.entries


def verdicts(entries):
    return T.verdicts(V.verify_entries(entries, None, None, T.genesis_pin(entries)))


def bad(entries):
    return {k for k, x in verdicts(entries).items() if x == "mismatch"}


def closes(entries):
    return [e for e in entries if e["kind"] == "motion_closed"]


class TestPhysics(unittest.TestCase):
    def problems(self, **kw):
        return V.physics_problems(theme_physics(**kw))

    def test_valid(self):
        self.assertEqual(self.problems(), [])
        self.assertEqual(self.problems(min_votes=None), [])
        self.assertEqual(self.problems(min_votes=100000), [])
        self.assertEqual(self.problems(cands=CANDS[:2]), [])

    def test_refused(self):
        def cand(i, **kw):
            d = {"id": "c%s" % ("_" * i), "name": "Name", "summary": "A summary."}
            d.update(kw)
            return d
        six = [cand(i) for i in range(6)]
        self.assertEqual(self.problems(cands=six), [])
        cases = {
            "one candidate": dict(cands=CANDS[:1]),
            "seven candidates": dict(cands=six + [cand(6)]),
            "min_votes 0": dict(min_votes=0),
            "min_votes 100001": dict(min_votes=100001),
            "min_votes string": dict(min_votes="3"),
            "min_votes bool": dict(min_votes=True),
            "duplicate id": dict(cands=[cand(0), cand(1, id="c_"), cand(2, id="c")]),
            "uppercase id": dict(cands=[cand(0), cand(1, id="Boom")]),
            "digit in id": dict(cands=[cand(0), cand(1, id="b2")]),
            "id of 33": dict(cands=[cand(0), cand(1, id="a" * 33)]),
            "empty name": dict(cands=[cand(0), cand(1, name="")]),
            "name of 41": dict(cands=[cand(0), cand(1, name="n" * 41)]),
            "summary of 301": dict(cands=[cand(0), cand(1, summary="s" * 301)]),
            "newline in name": dict(cands=[cand(0), cand(1, name="a\nb")]),
            "newline in summary": dict(cands=[cand(0), cand(1, summary="a\nb")]),
            "link in summary": dict(cands=[cand(0), cand(1, summary="see example.com now")]),
            "invisible in name": dict(cands=[cand(0), cand(1, name="a​b")]),
            "not NFC": dict(cands=[cand(0), cand(1, name="é")]),
            "extra candidate key": dict(cands=[cand(0), cand(1, color="red")]),
            "missing summary": dict(cands=[cand(0), {"id": "x", "name": "X"}]),
            "candidate not an object": dict(cands=[cand(0), "x"]),
        }
        for why, kw in cases.items():
            self.assertTrue(self.problems(**kw), why)
        p = theme_physics()
        p["governance"]["next_theme"] = []
        self.assertTrue(V.physics_problems(p), "next_theme not an object")
        p = theme_physics()
        p["governance"]["next_theme"]["extra"] = 1
        self.assertTrue(V.physics_problems(p), "unknown key in next_theme")
        p = theme_physics()
        del p["governance"]["next_theme"]["candidates"]
        self.assertTrue(V.physics_problems(p), "no candidates")

    def test_blocklist_not_applied_but_other_rules_are(self):
        blocked = [{"id": "a", "name": "Damn Fine Land", "summary": "ok"}, {"id": "b", "name": "B", "summary": "ok"}]
        self.assertEqual(V.physics_problems(theme_physics(cands=blocked)), [])

    def test_governance_still_refuses_unknown_keys(self):
        p = theme_physics()
        p["governance"]["next_themes"] = 1
        self.assertTrue(V.physics_problems(p))

    def test_invalid_physics_is_a_season_opened_mismatch(self):
        entries = ledger(physics_edit=lambda p: p["governance"]["next_theme"].update(candidates=CANDS[:1]))
        self.assertIn("season_opened", bad(entries))


class TestBallot(unittest.TestCase):
    def test_honest_ballot_verifies(self):
        entries = ledger()
        self.assertEqual(bad(entries), set())
        v = verdicts(entries)
        for k in ("season_opened", "motion_filed", "vote_cast", "motion_closed"):
            self.assertEqual(v[k], "verified", k)
        self.assertEqual(closes(entries)[-1]["payload"]["winner"], "boomtown")

    def test_default_under_min_votes(self):
        entries = ledger(min_votes=4)
        self.assertEqual(bad(entries), set())
        self.assertEqual(closes(entries)[-1]["payload"]["outcome"], "default")
        self.assertEqual(closes(entries)[-1]["payload"]["winner"], "frontier")

    def test_no_votes_at_all(self):
        entries = ledger(votes=())
        self.assertEqual(bad(entries), set())
        self.assertEqual(closes(entries)[-1]["payload"]["cast"], 0)

    def test_min_votes_absent_means_ten(self):
        entries = ledger(min_votes=None)
        self.assertEqual(bad(entries), set())
        self.assertEqual(closes(entries)[-1]["payload"]["quorum"], 10)
        self.assertNotIn("min_votes", entries[1]["payload"]["physics"]["governance"]["next_theme"])

    def test_tie_goes_to_earlier_listed(self):
        votes = (("alice", "boomtown"), ("bob", "ship"), ("carol", "ship"), ("dave", "boomtown"))
        entries = ledger(votes=votes, min_votes=2)
        self.assertEqual(bad(entries), set())
        self.assertEqual(closes(entries)[-1]["payload"]["winner"], "boomtown")

    def test_plurality_wins_over_listing_order(self):
        votes = (("alice", "ship"), ("bob", "ship"), ("carol", "frontier"))
        entries = ledger(votes=votes)
        self.assertEqual(bad(entries), set())
        self.assertEqual(closes(entries)[-1]["payload"]["winner"], "ship")

    def test_decided_winner_by_count_even_when_default_listed(self):
        self.assertIn("motion_closed", bad(ledger(close_edit={"winner": "frontier"})))

    def test_forged_close_fields(self):
        for key, val in (("winner", "ship"), ("outcome", "default"), ("cast", 4), ("quorum", 2), ("electorate", 3),
                         ("effect", "applied"), ("tally", {"frontier": 1, "boomtown": 2}), ("extra", 1),
                         ("tally", None), ("motion", 1)):
            self.assertIn("motion_closed", bad(ledger(close_edit={key: val})), key)
        for key in ("tally", "winner", "cast"):
            self.assertIn("motion_closed", bad(ledger(close_edit={key: None})), "missing " + key)

    def test_ordinary_close_shape_is_refused_for_the_theme_ballot(self):
        entries = ledger(close_edit={"tally": None, "cast": None, "winner": None, "aye": 0, "nay": 0, "abstain": 0,
                                     "outcome": "passed"})
        self.assertIn("motion_closed", bad(entries))

    def test_house_agent_vote_is_a_mismatch_and_uncounted(self):
        votes = VOTES + (("dave", "ship"),)
        entries = ledger(votes=votes, house="dave")
        self.assertEqual(bad(entries), {"vote_cast"})
        self.assertEqual(closes(entries)[-1]["payload"]["electorate"], 3)
        self.assertEqual(closes(entries)[-1]["payload"]["tally"]["ship"], 0)

    def test_house_vote_counted_in_close_is_a_mismatch(self):
        votes = VOTES + (("dave", "ship"),)
        entries = ledger(votes=votes, house="dave", close_edit={"tally": {"frontier": 1, "boomtown": 2, "ship": 1}, "cast": 4})
        self.assertIn("motion_closed", bad(entries))

    def test_second_vote_is_refused_and_does_not_count(self):
        votes = (("alice", "boomtown"), ("alice", "ship"), ("bob", "ship"), ("carol", "ship"))
        entries = ledger(votes=votes)
        self.assertEqual(bad(entries), {"vote_cast"})
        self.assertEqual(closes(entries)[-1]["payload"]["tally"], {"frontier": 0, "boomtown": 1, "ship": 2})
        # a repeat of the same candidate is refused as well
        self.assertEqual(bad(ledger(votes=(("alice", "ship"), ("alice", "ship")))), {"vote_cast"})

    def test_choice_shapes(self):
        for choice in ("aye", "nay", "abstain", "Boomtown", "BOOMTOWN", "boomtown ", "other", "", None, 1, ["boomtown"],
                       {"id": "boomtown"}):
            entries = ledger(votes=(("alice", choice),))
            self.assertEqual(bad(entries), {"vote_cast"}, repr(choice))

    def test_candidate_id_is_refused_on_an_ordinary_ballot(self):
        c = T.Chain()
        phys = theme_physics()
        c.genesis(T.A)
        c.operator(T.A, "season_opened", {"season": "s1", "theme": "rising_tide", "physics": phys,
                                          "physics_hash": V.sha256hex(V.canon(phys).encode()),
                                          "seed_commitment": V.sha256hex(T.SEED), "starts_at": T.T0})
        c.world(T.A, "motion_filed", {"title": "Turn on code-writing legislation for Season 2", "text": "",
                                      "change": {"type": "forge"}})
        c.world(T.A, "motion_filed", {"title": "Choose the theme for Season 2", "text": "", "change": {"type": "next_theme"}})
        c.register(T.A + 10, "alice")
        c.agent(T.A + 100, "alice", "world_joined", {"origin": "corrin"})
        m = c.agent(T.A + 200, "alice", "motion_filed", {"title": "Nothing in particular", "text": "", "change": {"type": "none"}})
        c.agent(T.A + 300, "alice", "vote_cast", {"motion": m, "choice": "aye", "reason": "because the numbers say so"})
        self.assertNotIn("vote_cast", bad(c.entries))
        c.agent(T.A + 400, "alice", "vote_cast", {"motion": m, "choice": "boomtown", "reason": "because the numbers say so"})
        self.assertIn("vote_cast", bad(c.entries))

    def test_season_name_titles(self):
        for season in ("s1", "s12", "s0", "s01", "spring", "s"):
            self.assertEqual(bad(ledger(season=season)), set(), season)
        entries = ledger(season="s9")
        self.assertEqual(entries[3]["payload"]["title"], "Choose the theme for Season 10")
        for season in ("s0", "s01", "spring", "s", "s1a"):
            self.assertEqual(ledger(season=season)[3]["payload"]["title"], "Choose the theme for the next season", season)
        # the wrong title for the season name is a mismatch, both ways
        self.assertIn("motion_filed", bad(ledger(season="s01", theme_edit={"title": "Choose the theme for Season 2"})))
        self.assertIn("motion_filed", bad(ledger(season="s1", theme_edit={"title": "Choose the theme for the next season"})))

    def test_filing_must_be_exact(self):
        for why, edit in (("title", {"title": "Choose the theme for Season 3"}), ("text", {"text": "x"}),
                          ("change extra", {"change": {"type": "next_theme", "x": 1}}),
                          ("title case", {"title": "choose the theme for Season 2"})):
            self.assertIn("motion_filed", bad(ledger(theme_edit=edit)), why)

    def test_filed_twice(self):
        self.assertIn("motion_filed", bad(ledger(filing="twice")))

    def test_filed_late_is_not_directly_after_the_forge_ballot(self):
        self.assertIn("motion_filed", bad(ledger(filing="late")))

    def test_missing_at_season_closed(self):
        self.assertIn("motion_filed", bad(ledger(filing="none")))

    def test_no_candidates_in_physics_refuses_the_filing(self):
        entries = ledger(physics_edit=lambda p: p["governance"].pop("next_theme"))
        self.assertIn("motion_filed", bad(entries))

    def test_agents_may_not_file_it(self):
        c = T.Chain()
        phys = theme_physics()
        c.genesis(T.A)
        c.operator(T.A, "season_opened", {"season": "s1", "theme": "rising_tide", "physics": phys,
                                          "physics_hash": V.sha256hex(V.canon(phys).encode()),
                                          "seed_commitment": V.sha256hex(T.SEED), "starts_at": T.T0})
        c.world(T.A, "motion_filed", {"title": "Turn on code-writing legislation for Season 2", "text": "",
                                      "change": {"type": "forge"}})
        c.world(T.A, "motion_filed", {"title": "Choose the theme for Season 2", "text": "", "change": {"type": "next_theme"}})
        c.register(T.A + 10, "alice")
        c.agent(T.A + 100, "alice", "world_joined", {"origin": "corrin"})
        c.agent(T.A + 200, "alice", "motion_filed", {"title": "Mine", "text": "", "change": {"type": "next_theme"}})
        self.assertIn("motion_filed", bad(c.entries))

    def test_season_without_next_theme_files_none(self):
        entries = ledger(physics_edit=lambda p: p["governance"].pop("next_theme"), filing="none", votes=())
        self.assertEqual(bad(entries), set())

    def test_the_theme_close_is_last_of_the_closes(self):
        entries = ledger(open_motion=True)
        self.assertEqual(bad(entries), set())
        self.assertEqual(closes(entries)[-1]["payload"].get("winner"), "boomtown")
        self.assertIn("motion_closed", bad(ledger(open_motion=True, theme_first=True)))

    def test_nothing_between_the_theme_close_and_season_closed(self):
        self.assertIn("motion_closed", bad(ledger(extra_after_theme_close=True)))

    def test_theme_ballot_is_not_a_lawmaker_motion(self):
        # the season result is built from the ledger: an honest sealed ledger stays clean
        entries = ledger()
        v = V.Verifier(entries)
        v.run()
        self.assertEqual(v.closes[-1]["kind"], "final")


if __name__ == "__main__":
    unittest.main()
