#!/usr/bin/env python3
"""Security review 2026-11, VER-09: a public key that needs no private key.

Run: cd verifier-py && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest test_security_keys

These tests assert the safe behaviour and FAIL on the current code. ed25519.verify refuses non-canonical encodings but
accepts a small order public key: for the identity point (0, 1) the fixed 64 bytes "R = identity, S = 0" satisfy
[S]B = R + [h]A for EVERY message. Whoever writes the ledger can register such a key and attribute any action to it,
and the report reads agent_signature verified. The reference verifier accepts the same key (and its non-canonical
encodings too: test/security/verifier-keys.test.ts).
"""
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ed25519 as E  # noqa: E402
import verify as V  # noqa: E402
import test_verify as T  # noqa: E402

IDENTITY = (1).to_bytes(32, "little")
ORDER_TWO = (E.P - 1).to_bytes(32, "little")       # the point (0, -1)
UNIVERSAL_SIG = IDENTITY + bytes(32)               # R = identity, S = 0: made with no private key


class TestSmallOrderKeys(unittest.TestCase):
    def test_weak_keys_the_identity_point_verifies_nothing(self):
        accepted = [m for m in (b"", b"vote aye", b"vote nay", os.urandom(32)) if E.verify(IDENTITY, m, UNIVERSAL_SIG)]
        self.assertEqual(accepted, [], "one fixed signature verified for %d different messages under the public key 01 00..00; "
                                       "a small order key must be refused" % len(accepted))

    def test_weak_keys_a_point_of_order_two_verifies_nothing(self):
        # Under (0, -1) the same bytes verify whenever the hash h is even: about half of all messages.
        accepted = sum(1 for i in range(64) if E.verify(ORDER_TWO, b"message %d" % i, UNIVERSAL_SIG))
        self.assertEqual(accepted, 0, "one fixed signature verified for %d of 64 messages under the order two key" % accepted)

    def test_weak_keys_entries_under_the_identity_key_are_not_agent_signature_verified(self):
        c = T.Chain()
        c.genesis(T.A)
        gid = V.agent_id_of(IDENTITY)

        def entry(at, kind, path, payload, nonce, seq):
            auth = {"method": "POST", "path": path, "nonce": nonce, "ts": at, "seq": seq, "sig": T.b64u(UNIVERSAL_SIG)}
            c._push(c._base(at, kind, gid, payload, auth))

        entry(T.A + 10, "agent_registered", "/v1/agents", {"handle": "ghost", "pubkey": T.b64u(IDENTITY)}, "n1", 1)
        entry(T.A + 20, "ping", "/v1/ping", {}, "n2", 1)
        rep = V.verify_entries(V.load_json(json.dumps(c.entries)))
        self.assertNotEqual(T.verdicts(rep).get("agent_signature"), "verified",
                            "two entries carrying the same 64 bytes under the identity key were reported agent_signature "
                            "verified (overall %s): they prove nothing about who wrote them" % rep["verdict"])


# Spec section 2, "Acceptable public keys": the shared vectors, also loaded by test/security/weak-keys-rule.test.ts.
with open(os.path.join(HERE, "..", "spec", "vectors", "weak-keys.json"), encoding="utf-8") as _f:
    VECTORS = json.load(_f)["vectors"]


class TestAcceptablePublicKeys(unittest.TestCase):
    def test_weak_keys_rule_every_shared_vector_gets_its_stated_verdict_and_class(self):
        self.assertGreaterEqual(len(VECTORS), 14)
        for v in VECTORS:
            self.assertEqual(E.public_key_problem(bytes.fromhex(v["hex"])), v["reason"], "%s (%s)" % (v["hex"], v["note"]))

    def test_weak_keys_rule_no_refused_key_verifies_a_signature(self):
        for v in VECTORS:
            if not v["accept"]:
                self.assertFalse(E.verify(bytes.fromhex(v["hex"]), b"any message", UNIVERSAL_SIG), v["note"])

    def test_weak_keys_rule_honest_keys_are_accepted(self):
        for i in range(50):
            secret = os.urandom(32)
            pub = E.public_key(secret)
            self.assertIsNone(E.public_key_problem(pub))
            self.assertTrue(E.verify(pub, b"m", E.sign(secret, b"m")))

    def test_weak_keys_rule_a_refused_agent_key_is_a_registration_mismatch(self):
        for v in VECTORS:
            if v["accept"]:
                continue
            raw = bytes.fromhex(v["hex"])
            c = T.Chain()
            c.genesis(T.A)
            auth = {"method": "POST", "path": "/v1/agents", "nonce": "n1", "ts": T.A + 10, "seq": 1, "sig": T.b64u(UNIVERSAL_SIG)}
            c._push(c._base(T.A + 10, "agent_registered", V.agent_id_of(raw), {"handle": "ghost", "pubkey": T.b64u(raw)}, auth))
            rep = V.verify_entries(V.load_json(json.dumps(c.entries)))
            self.assertEqual(T.verdicts(rep).get("registration"), "mismatch", v["note"])
            self.assertEqual(T.verdicts(rep).get("agent_signature"), "mismatch", v["note"])

    def test_weak_keys_rule_a_refused_operator_key_is_a_genesis_mismatch(self):
        c = T.Chain()
        c.world(T.A, "genesis", {"world": "synthetic", "protocol": 0,
                                 "operator_keys": [{"key_id": V.operator_id_of(IDENTITY), "pubkey": T.b64u(IDENTITY)}]})
        rep = V.verify_entries(V.load_json(json.dumps(c.entries)))
        self.assertEqual(T.verdicts(rep).get("genesis"), "mismatch")


if __name__ == "__main__":
    unittest.main()
