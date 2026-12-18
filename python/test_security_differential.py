#!/usr/bin/env python3
"""Security review 2026-11: inputs on which the two verifiers disagree, and inputs that crash this one.

Run: cd verifier-py && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest test_security_differential

Regression tests from the review (52 L10, L11, L12, M10). TestLinkRuleDiffers belongs to the text rules package and is not here. The reference answers quoted in the messages
were produced by src/verify.ts and src/moderation.ts on the same inputs during the review.

  VER-05  signing material the server can never have accepted (a 0x1f inside the nonce, a negative auth.seq) verifies here
          and is an agent_signature mismatch in the reference
  VER-06  a checkpoints file in the { "checkpoints": [...] } form of spec 5 is a mismatch here, verified in the reference
  VER-08  deeply nested JSON, or a checkpoints file that is not a list, ends in a Python traceback instead of a report
  VER-17  a float inside a season_result payload replaces the whole report by one could_not_check line, which hides a
          forged agent entry elsewhere in the same ledger (the reference reports it: agent_signature mismatch, exit 1)
"""
import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ed25519 as E  # noqa: E402
import verify as V  # noqa: E402
import test_verify as T  # noqa: E402


def small(c):
    c.genesis(T.A)
    c.register(T.A + 10, "alice")
    c.agent(T.A + 30, "alice", "ping", {})


def signed_agent_entry(c, at, name, kind, payload, nonce, seq, path):
    """An agent entry signed for real over exactly the fields given, however odd they are."""
    ag = c.agents[name]
    auth = {"method": "POST", "path": path, "nonce": nonce, "ts": at, "seq": seq, "sig": ""}
    body = V.sha256hex(V.canon(payload).encode())
    mat = b"\x1f".join([b"POST", path.encode(), body.encode(), nonce.encode(), str(at).encode(), str(seq).encode()])
    auth["sig"] = T.b64u(E.sign(ag["secret"], hashlib.sha256(mat).digest()))
    return c._push(c._base(at, kind, ag["id"], payload, auth))


def run_cli(args, timeout=60):
    """verify.py as a child process, so a crash is seen as the user sees it. Returns (exit code, stdout, stderr)."""
    p = subprocess.run([sys.executable, os.path.join(HERE, "verify.py")] + args, capture_output=True, text=True,
                       timeout=timeout, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
    return p.returncode, p.stdout, p.stderr


class TestSigningMaterialDiffers(unittest.TestCase):
    def verdict_of(self, build):
        c = T.Chain()
        small(c)
        build(c)
        # Pinned (D25), so the verdict can only come from the entry under test, never from a missing anchor.
        rep = T.head_anchored(V.verify_entries(V.load_json(json.dumps(c.entries)), genesis_hash=c.entries[0]["entry_hash"]))
        return rep["verdict"], T.verdicts(rep)

    def test_signing_material_control_the_same_ledger_without_the_odd_entry_is_verified(self):
        verdict, v = self.verdict_of(lambda c: None)
        self.assertEqual(verdict, "verified", v)

    def test_signing_material_a_nonce_holding_the_field_separator_is_not_verified(self):
        # src/signing.ts refuses 0x1f inside method, path or nonce ("two different requests could share material"), so
        # the server never wrote such an entry and the reference verifier reports agent_signature mismatch.
        verdict, v = self.verdict_of(lambda c: signed_agent_entry(c, T.A + 40, "alice", "ping", {}, "n\x1f7", 3, "/v1/ping"))
        self.assertNotEqual(verdict, "verified", "an entry whose nonce holds the 0x1f field separator was reported verified; "
                                                 "the reference verifier reports agent_signature mismatch on the same ledger")
        self.assertEqual(v.get("agent_signature"), "mismatch")

    def test_signing_material_a_negative_sequence_number_is_not_verified(self):
        # A registration's auth.seq is compared with nothing (spec 3), and nothing here says it is a counter at all:
        # the server refuses a negative X-AW-Seq and the reference verifier reports agent_signature mismatch.
        def build(c):
            secret = hashlib.sha256(b"synthetic carol").digest()
            pub = E.public_key(secret)
            c.agents["carol"] = {"secret": secret, "pub": pub, "id": V.agent_id_of(pub), "seq": 0}
            signed_agent_entry(c, T.A + 40, "carol", "agent_registered", {"handle": "carol", "pubkey": T.b64u(pub)}, "nc", -1, "/v1/agents")
        verdict, v = self.verdict_of(build)
        self.assertNotEqual(verdict, "verified", "a registration signed with auth.seq -1 was reported verified; the reference "
                                                 "verifier reports agent_signature mismatch on the same ledger")
        self.assertEqual(v.get("agent_signature"), "mismatch")


class TestCheckpointsFile(unittest.TestCase):
    def setUp(self):
        self.c = T.Chain()
        small(self.c)
        e = self.c.entries[-1]
        body = {"seq": e["seq"], "entry_hash": e["entry_hash"], "at": e["at"], "key_id": self.c.op_id}
        self.cp = dict(body, sig=T.b64u(E.sign(self.c.op_secret, V.canon(body).encode())))
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ledger = os.path.join(self.tmp.name, "ledger.json")
        with open(self.ledger, "w", encoding="utf-8") as f:
            json.dump(self.c.entries, f)

    def write(self, value):
        path = os.path.join(self.tmp.name, "cps.json")
        with open(path, "w", encoding="utf-8") as f:
            f.write(value if isinstance(value, str) else json.dumps(value))
        return path

    def test_checkpoints_file_the_wrapped_form_of_spec_5_is_read(self):
        # Control: the bare array is verified.
        code, out, _ = run_cli(["--file", self.ledger, "--checkpoints", self.write([self.cp])])
        self.assertEqual(code, 0, out)
        # Spec 5: "A checkpoints file is a JSON array of checkpoints, or { "checkpoints": [...] }".
        code, out, _ = run_cli(["--file", self.ledger, "--checkpoints", self.write({"checkpoints": [self.cp]})])
        self.assertEqual(code, 0, "a valid checkpoint in the { \"checkpoints\": [...] } form ended with exit %d (the reference "
                                  "verifier: verified, exit 0):\n%s" % (code, out))

    def test_crash_a_checkpoints_file_that_is_not_a_list_is_a_report_not_a_traceback(self):
        code, out, err = run_cli(["--file", self.ledger, "--checkpoints", self.write("5")])
        self.assertNotIn("Traceback", err, "verify.py died with an unhandled exception on a checkpoints file holding 5")
        self.assertIn("verdict:", out)
        self.assertIn(code, (1, 2))


class TestCrash(unittest.TestCase):
    def test_crash_deeply_nested_json_is_a_report_not_a_traceback(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.json")
            with open(path, "w", encoding="utf-8") as f:
                f.write("[" * 100000 + "]" * 100000)
            code, out, err = run_cli(["--file", path])
        # Exit 1 means "mismatch" (the usage text): an unhandled exception also exits 1, with no report at all.
        self.assertNotIn("RecursionError", err, "verify.py died with an unhandled RecursionError on a 200 kB file of nested arrays")
        self.assertIn("verdict:", out, "no report was printed")
        self.assertIn(code, (1, 2))


class TestResultHidesMismatch(unittest.TestCase):
    def build(self):
        """A clean closed season whose season_result holds a float, followed by a ping "by alice" with a made up signature."""
        c, _ = T.scenario()
        es = json.loads(json.dumps(c.entries))
        result = next(i for i, e in enumerate(es) if e["kind"] == "season_result")
        es[result]["payload"]["citizens"]["count"] = 2.5
        alice, end = c.agents["alice"]["id"], es[-1]["at"]
        es.append({"seq": 0, "at": end, "kind": "ping", "actor": alice, "payload": {},
                   "auth": {"method": "POST", "path": "/v1/ping", "nonce": "forged", "ts": end, "seq": 9999, "sig": T.b64u(bytes(64))},
                   "prev_hash": "", "entry_hash": ""})
        prev = "0" * 64
        for i, e in enumerate(es):
            e["seq"], e["prev_hash"] = i + 1, prev
            if i == result:
                e["entry_hash"] = "ab" * 32      # not canonical JSON, so it has no hash: any 64 hex will do
            elif isinstance(e["auth"], dict) and "key_id" in e["auth"]:
                e["auth"]["sig"] = ""
                e["entry_hash"] = V.entry_hash_of(e)
                e["auth"]["sig"] = T.b64u(E.sign(c.op_secret, bytes.fromhex(e["entry_hash"])))
            else:
                e["entry_hash"] = V.entry_hash_of(e)
            prev = e["entry_hash"]
        return es

    def test_result_float_a_float_in_the_season_result_does_not_hide_a_forged_agent_entry(self):
        es = self.build()
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(es, f)
            code, out, err = run_cli(["--file", path, "--json"], timeout=120)
        self.assertNotIn("Traceback", err)
        rep = json.loads(out)
        ids = sorted(set(x["id"] for x in rep["checks"] if x["verdict"] == "mismatch"))
        self.assertIn("agent_signature", ids,
                      "the ledger holds a ping with a made up signature (seq %d); the whole report was %r with exit %d, because "
                      "canon() raised on the season_result payload outside any handler" % (len(es), rep["checks"][:2], code))
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
