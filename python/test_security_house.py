#!/usr/bin/env python3
"""Security review 2026-11 (52 M4, 51 OPS-H2): house agents in force are capped at 10, and none is declared with no season open.

Run: cd verifier-py && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest test_security_house
"""
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import verify as V  # noqa: E402
import test_verify as T  # noqa: E402  (its Chain builds signed ledgers)


class TestHouseCap(unittest.TestCase):
    def test_house_cap_twenty_house_agents_around_one_season_opened_are_a_mismatch(self):
        # Spec 11.7 and D13: at most 10 house agents per season. House status ends at the season close (D26), but here only the
        # declarations since the last season_opened are counted, so ten made just before the season opens are free.
        c = T.Chain()
        phys = T.test_physics()
        c.genesis(T.A)
        for i in range(20):
            c.register(T.A + 10 + i, "house%02d" % i)
        for i in range(10):
            c.operator(T.A + 100, "house_agent_declared", {"agent": c.agents["house%02d" % i]["id"]})
        c.operator(T.A + 200, "season_opened", {"season": "s1", "theme": "rising_tide", "physics": phys,
                                                "physics_hash": V.sha256hex(V.canon(phys).encode()),
                                                "seed_commitment": V.sha256hex(T.SEED), "starts_at": T.T0})
        c.world(T.A + 200, "motion_filed", {"title": "Turn on code-writing legislation for Season 2", "text": "", "change": {"type": "forge"}})
        for i in range(10, 20):
            c.operator(T.A + 300, "house_agent_declared", {"agent": c.agents["house%02d" % i]["id"]})
        v = V.Verifier(V.load_json(json.dumps(c.entries)))
        rep = v.run()
        faults = [x for x in rep["checks"] if x["verdict"] == "mismatch"]
        self.assertEqual([x for x in faults if x["id"] != "house_agent"], [], "the ledger is otherwise sound")
        self.assertLessEqual(len(v.houses), 10, "no more than ten house agents are ever in force")
        self.assertTrue(any(x["id"] == "house_agent" for x in faults),
                        "%d house agents are in force in season s1 and no house_agent mismatch was reported (overall %s); "
                        "the cap is 10 per season" % (len(v.houses), rep["verdict"]))


if __name__ == "__main__":
    unittest.main()
