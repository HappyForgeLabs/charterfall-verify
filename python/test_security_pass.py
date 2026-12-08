#!/usr/bin/env python3
"""Security review 2026-11: ledgers the independent verifier PASSES and must not.

Run: cd verifier-py && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest test_security_pass

Regression tests from the review (52 H2, H3, H4). TestHouseCap belongs to the house rules package and is not here.

  VER-02  an empty ledger ([] or { "entries": [] }) is "verified", exit 0
  VER-03  a ledger with no genesis entry is "verified" (seq 1 is never required to be genesis)
  VER-01  nothing anchors the ledger: a history rewritten from seq 1 under another operator key, or cut short,
          is "verified" when the reader brings no checkpoint
"""
import contextlib
import io
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ed25519 as E  # noqa: E402
import verify as V  # noqa: E402
import test_verify as T  # noqa: E402  (its Chain builds signed ledgers)


def cli(text):
    """Runs the command line on a ledger file holding `text`. Returns (exit code, stdout)."""
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "ledger.json")
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = V.main(["--file", path])
        return code, out.getvalue()


def history(c, alice_pings):
    """What a small world said: alice and bob registered, alice pinged, the operator wrote a note."""
    c.genesis(T.A)
    c.register(T.A + 10, "alice")
    c.register(T.A + 20, "bob")
    for i in range(alice_pings):
        c.agent(T.A + 30 + i, "alice", "ping", {})
    c.operator(T.A + 100, "operator_note", {"text": "hello"})


def checkpoint(c, e):
    body = {"seq": e["seq"], "entry_hash": e["entry_hash"], "at": e["at"], "key_id": c.op_id}
    return dict(body, sig=T.b64u(E.sign(c.op_secret, V.canon(body).encode())))


class TestEmptyLedger(unittest.TestCase):
    def test_empty_ledger_an_empty_array_is_not_verified(self):
        rep = V.verify_text("[]")
        self.assertNotEqual(rep["verdict"], "verified",
                            "an empty ledger was reported verified with %r: nothing was checked, so the answer is could_not_check "
                            "(spec 6; the reference verifier says could_not_check, 'no entries supplied')" % (rep["counts"],))

    def test_empty_ledger_the_command_line_does_not_exit_0(self):
        for text in ("[]", '{"entries": []}', '{"entries": [], "head": {"seq": 9, "entry_hash": "%s"}}' % ("ab" * 32)):
            code, out = cli(text)
            self.assertNotEqual(code, 0, "verify.py --file exited 0 (verified) on the ledger %s; it printed: %s" % (text, out.strip()))


class TestMissingGenesis(unittest.TestCase):
    def test_no_genesis_a_ledger_that_starts_with_an_agent_entry_is_not_verified(self):
        # Spec 4: seq 1 is the genesis entry, the only place operator keys are published. A ledger with none has no
        # operator at all, yet every check that ran here passed.
        c = T.Chain()
        c.register(T.A + 10, "alice")
        c.register(T.A + 20, "bob")
        c.agent(T.A + 30, "alice", "ping", {})
        self.assertNotEqual(c.entries[0]["kind"], "genesis")
        rep = V.verify_entries(c.entries)
        self.assertNotEqual(rep["verdict"], "verified",
                            "a ledger whose seq 1 is %s (no genesis entry anywhere) was reported verified; the reference "
                            "verifier reports a genesis mismatch" % c.entries[0]["kind"])
        self.assertEqual(T.verdicts(rep).get("genesis"), "mismatch")


class TestAnchor(unittest.TestCase):
    def test_anchor_a_history_rewritten_under_a_fresh_operator_key_is_not_plainly_verified_without_a_checkpoint(self):
        published = T.Chain()
        history(published, 3)
        cp = checkpoint(published, published.entries[-1])

        rewritten = T.Chain()
        rewritten.op_secret = V.hashlib.sha256(b"another operator").digest()
        rewritten.op_pub = E.public_key(rewritten.op_secret)
        rewritten.op_id = V.operator_id_of(rewritten.op_pub)
        history(rewritten, 0)
        self.assertNotEqual(rewritten.op_id, published.op_id)

        # Control (passes today): the checkpoint published outside the world catches the rewrite.
        self.assertEqual(V.verify_entries(rewritten.entries, [cp])["verdict"], "mismatch")
        # The finding: with no checkpoint the only trust root is the ledger's own genesis entry.
        rep = V.verify_entries(rewritten.entries)
        self.assertNotEqual(rep["verdict"], "verified",
                            "a ledger rewritten from seq 1 under operator key %s (published: %s) was reported verified; with no "
                            "pinned operator key, genesis hash or checkpoint the verifier could not check that this is the "
                            "published history and must say so" % (rewritten.op_id, published.op_id))

    def test_anchor_a_ledger_cut_short_is_not_plainly_verified_without_a_checkpoint(self):
        c = T.Chain()
        history(c, 3)
        cut = c.entries[:3]
        rep = V.verify_entries(cut)
        self.assertNotEqual(rep["verdict"], "verified",
                            "the first %d of %d entries were reported verified: nothing anchors the head, so a dropped tail is "
                            "invisible unless the reader brings a checkpoint" % (len(cut), len(c.entries)))


if __name__ == "__main__":
    unittest.main()
