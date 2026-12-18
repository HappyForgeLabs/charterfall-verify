#!/usr/bin/env python3
"""Security review 2026-11 (52 H5): the link rule of spec 12.1 must be the same rule in the server and in this verifier.

Run: cd verifier-py && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest test_security_text
"""
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import verify as V  # noqa: E402
import test_verify as T  # noqa: E402

# Spec 12.1: the shared vectors, also loaded by test/text-rules-vectors.test.ts against src/moderation.ts.
with open(os.path.join(HERE, "..", "spec", "vectors", "text-rules.json"), encoding="utf-8") as _f:
    DOC = json.load(_f)
# The vectors' blocklist is a file of its own (placeholder terms), so the owner's real list can change without touching them.
with open(os.path.join(HERE, "..", "spec", "vectors", "blocklist-test.txt"), encoding="utf-8") as _f:
    BLOCKLIST = V.load_blocklist(_f.read())


class TestSharedTextVectors(unittest.TestCase):
    def test_text_rules_every_shared_vector_gets_its_stated_rule(self):
        self.assertGreaterEqual(len(DOC["vectors"]), 70)
        for v in DOC["vectors"]:
            lo, hi, nl = V.TEXT_FIELDS[v["field"]]
            self.assertEqual(V.text_rule(v["value"], lo, hi, nl, True, BLOCKLIST, v["field"] in V.SPLIT_WORDS_FIELDS), v["rule"], "%s: %r" % (v["note"], v["value"]))

    def test_text_rules_the_fold_of_every_shared_vector(self):
        self.assertGreaterEqual(len(DOC["folds"]), 5)
        for f in DOC["folds"]:
            self.assertEqual(V.fold(f["in"]), f["out"], f["note"])

    def test_text_rules_a_listed_phrase_split_by_wide_spaces_is_a_mismatch_once_the_list_is_given(self):
        c = T.Chain()
        c.genesis(T.A)
        c.register(T.A + 10, "alice")
        c.agent(T.A + 30, "alice", "world_joined", {"origin": "corrin"})
        c.agent(T.A + 50, "alice", "motion_filed", {"title": "Enable dock", "text": "zzblocked\u2003\u2003test phrase", "change": {"type": "enable", "mechanic": "dock"}})
        rep = V.verify_entries(V.load_json(json.dumps(c.entries)), blocklist=BLOCKLIST)
        self.assertTrue(any(x["id"] == "text_rules" and x["verdict"] == "mismatch" for x in rep["checks"]))


class TestFuzzAgainstTheServerRule(unittest.TestCase):
    def test_text_rules_a_differential_fuzz_has_no_disagreement_with_checktext(self):
        import subprocess
        if not os.path.exists(os.path.join(HERE, "fuzz_text_rules.py")):
            self.skipTest("the fuzz needs the reference engine (src/), which the public bundle does not carry")
        if subprocess.run(["node", "--version"], capture_output=True).returncode != 0:
            self.skipTest("node is not installed")
        p = subprocess.run([sys.executable, "-I", os.path.join(HERE, "fuzz_text_rules.py"), "3000", "11"], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)



class TestLinkRuleDiffers(unittest.TestCase):
    # Each of these is accepted by checkText("text", value, null) in src/moderation.ts (so the server writes it and the
    # reference verifier passes it): the reference treats any Unicode letter or digit next to the domain as defeating
    # the match and caps a label at 63 characters; this file looks at ASCII only and has no cap.
    ACCEPTED_BY_THE_SERVER = [
        "théâtre.com",          # a letter (a with circumflex) right before the ASCII label
        "example.comé",              # a letter right after the top level domain
        "a.com٣",                    # a digit (Arabic-Indic three) right after the top level domain
        "éwww.example",              # www. preceded by a letter
        "a" * 70 + ".com",                # a label longer than 63 characters
    ]

    def test_link_rule_text_the_server_accepts_is_not_a_text_rules_mismatch(self):
        wrong = [(s, V.text_rule(s, 0, 4000, True, True, None)) for s in self.ACCEPTED_BY_THE_SERVER]
        wrong = [(s, r) for s, r in wrong if r is not None]
        self.assertEqual(wrong, [], "the server and the reference verifier accept these motion texts, verify.py refuses them "
                                    "(rule named beside each), so a ledger holding one is verified by one tool and a mismatch "
                                    "in the other")

    def test_link_rule_one_filed_motion_does_not_turn_an_honest_ledger_into_a_mismatch(self):
        c = T.Chain()
        phys = T.test_physics()
        c.genesis(T.A)
        c.operator(T.A, "season_opened", {"season": "s1", "theme": "rising_tide", "physics": phys,
                                          "physics_hash": V.sha256hex(V.canon(phys).encode()),
                                          "seed_commitment": V.sha256hex(T.SEED), "starts_at": T.T0})
        c.world(T.A, "motion_filed", {"title": "Turn on code-writing legislation for Season 2", "text": "", "change": {"type": "forge"}})
        c.register(T.A + 10, "alice")
        c.agent(T.A + 30, "alice", "world_joined", {"origin": "corrin"})
        c.agent(T.A + 50, "alice", "motion_filed", {"title": "Enable dock", "text": "as agreed at the théâtre.com meeting",
                                                    "change": {"type": "enable", "mechanic": "dock"}})
        rep = V.verify_entries(V.load_json(json.dumps(c.entries)))
        faults = [(x["id"], x["detail"]) for x in rep["checks"] if x["verdict"] == "mismatch"]
        self.assertEqual(faults, [], "a ledger the server would have written, and the reference verifier passes, is a mismatch here")




class TestLinkRuleCost(unittest.TestCase):
    def test_link_rule_is_linear_on_a_long_run_of_label_characters(self):
        # 4000 U+33C2 fold to 16000 characters "a.m." (security review 2026-12, C2): the old patterns took seconds here.
        import time
        t0 = time.perf_counter()
        for _ in range(3):
            self.assertIsNone(V.text_rule("㏂" * 4000, 0, 4000, True, True, None))
        self.assertLess((time.perf_counter() - t0) / 3, 0.25)
