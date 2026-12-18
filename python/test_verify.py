#!/usr/bin/env python3
"""Tests for verify.py. Run: python3 -m unittest discover -s verifier-py -p 'test_*.py'

Standard library only. Three kinds of test:
  * RFC 8032 section 7.1 vectors for ed25519.py, and spec vectors (7.2, 7.4);
  * the five committed fixtures (tamper fixtures must mismatch on the ids the
    tamper breaks, open-season must be could_not_check, closed-season verified,
    and compare.py must agree with the reference reports);
  * synthetic signed ledgers built here (class Chain) that exercise the world
    replay (moves, gathering, building, house regeneration, the port and envoy
    trades, the pass gate) far beyond what the fixtures contain.
"""
import base64
import copy
import glob
import hashlib
import importlib.util
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ed25519 as E  # noqa: E402
import verify as V  # noqa: E402
import compare  # noqa: E402

ROOT = os.path.dirname(HERE)


def _first(*paths):
    """The first path that exists: this file runs in the repository (verifier-py/fixtures) and in the public bundle (fixtures/ at the root)."""
    return next((p for p in paths if os.path.exists(p)), paths[0])


FIX = _first(os.path.join(HERE, "fixtures"), os.path.join(ROOT, "fixtures"))
PHYSICS = _first(os.path.join(ROOT, "seasons", "s1-rising-tide", "physics.json"), os.path.join(ROOT, "spec", "physics", "s1-rising-tide.json"))


def load_fixture(name):
    with open(os.path.join(FIX, name + ".json"), encoding="utf-8") as f:
        return V.load_json(f.read())


def genesis_pin(entries):
    """The genesis entry_hash of a ledger: the anchor a reader who holds the published hash passes (D25)."""
    first = entries[0] if entries else None
    return first.get("entry_hash") if isinstance(first, dict) else None


def head_anchored(rep):
    """Since the 2026-12 review (H13) a pin alone leaves the anchor at could_not_check ("key pinned, head not anchored"): only a
    checkpoint at the head makes it verified. A test of anything but the anchor has no operator key at hand to sign one with, so
    it reads the report as a reader who also holds a checkpoint of the head would: that one line, and only that one, counts as
    anchored. Every other line and every mismatch stays. The head rule has its own tests (TestAnchorHead)."""
    checks = []
    for c in rep["checks"]:
        if c["id"] == "anchor" and c["verdict"] == "could_not_check" and c["detail"].startswith("key pinned, head not anchored"):
            c = {"id": "anchor", "verdict": "verified", "detail": "1 checked"}
        checks.append(c)
    counts = {"verified": 0, "mismatch": 0, "could_not_check": 0}
    for c in checks:
        counts[c["verdict"]] += 1
    verdict = "mismatch" if counts["mismatch"] else ("could_not_check" if counts["could_not_check"] or not counts["verified"] else "verified")
    return dict(rep, checks=checks, counts=counts, verdict=verdict)


def head_checkpoint(c, at_index=-1):
    """An operator checkpoint of one of a Chain's entries (the last by default), signed with the chain's synthetic key."""
    e = c.entries[at_index]
    body = {"seq": e["seq"], "entry_hash": e["entry_hash"], "at": e["at"], "key_id": c.op_id}
    return dict(body, sig=b64u(E.sign(c.op_secret, V.canon(body).encode())))


def pinned(entries, checkpoints=None, blocklist=None):
    """verify_entries as a reader who holds the published genesis hash runs it (D25), and a checkpoint of the head (head_anchored).
    Tests of the anchor itself call V.verify_entries without it."""
    return head_anchored(V.verify_entries(entries, checkpoints, blocklist, genesis_pin(entries)))


def run_fixture(name):
    with open(os.path.join(FIX, name + ".json"), encoding="utf-8") as f:
        text = f.read()
    return head_anchored(V.verify_text(text, genesis_hash=genesis_pin(V.load_json(text))))


def verdicts(rep):
    out = {}
    for c in rep["checks"]:
        if c["id"] not in out or compare.RANK[c["verdict"]] > compare.RANK[out[c["id"]]]:
            out[c["id"]] = c["verdict"]
    return out


class TestEd25519(unittest.TestCase):
    # RFC 8032 section 7.1: (secret, public, message, signature)
    VECTORS = [
        ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
         "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
         "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
        ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
         "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
         "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
        ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
         "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
         "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
        ("833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
         "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
         "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
         "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704"),
    ]

    def test_rfc8032_vectors(self):
        for sk, pk, msg, sig in self.VECTORS:
            sk, pk, msg, sig = (bytes.fromhex(x) for x in (sk, pk, msg, sig))
            self.assertEqual(E.public_key(sk), pk)
            self.assertEqual(E.sign(sk, msg), sig)
            self.assertTrue(E.verify(pk, msg, sig))

    def test_rejects_forgeries(self):
        sk, pk, msg, sig = (bytes.fromhex(x) for x in self.VECTORS[1])
        self.assertFalse(E.verify(pk, msg + b"x", sig))          # other message
        bad = bytearray(sig)
        bad[0] ^= 1
        self.assertFalse(E.verify(pk, msg, bytes(bad)))          # flipped bit in R
        bad = bytearray(sig)
        bad[40] ^= 1
        self.assertFalse(E.verify(pk, msg, bytes(bad)))          # flipped bit in S
        other = bytes.fromhex(self.VECTORS[0][1])
        self.assertFalse(E.verify(other, msg, sig))              # other key
        self.assertFalse(E.verify(pk, msg, sig[:63]))            # short
        s_plus_l = (int.from_bytes(sig[32:], "little") + E.L).to_bytes(32, "little")
        self.assertFalse(E.verify(pk, msg, sig[:32] + s_plus_l))  # S >= L is refused


class TestCanonical(unittest.TestCase):
    def test_spec_rules(self):
        self.assertEqual(V.canon({"b": 1, "a": [3, 2, {"y": None, "x": True}]}),
                         '{"a":[3,2,{"x":true,"y":null}],"b":1}')
        self.assertEqual(V.canon([]), "[]")
        self.assertEqual(V.canon({}), "{}")
        self.assertEqual(V.canon("é☃😀"), '"é☃😀"')                       # non-ASCII unescaped
        self.assertEqual(V.canon("a\"b\\c\n\t\x1f\x7f"), '"a\\"b\\\\c\\n\\t\\u001f\x7f"')

    def test_utf16_key_order(self):
        # U+1F600 is the surrogate pair D83D DE00, which sorts before U+FFFF in UTF-16
        self.assertEqual(V.canon({"￿": 1, "\U0001F600": 2}), '{"\U0001F600":2,"￿":1}')
        self.assertEqual(V.canon({"b": 1, "B": 2, "a": 3, "": 0}), '{"":0,"B":2,"a":3,"b":1}')

    def test_refusals(self):
        for bad in (1.5, float("nan"), 2 ** 53, -(2 ** 53), "\ud800", {"\ud800": 1}, (1, 2), {1: 2}, b"x", object()):
            with self.assertRaises(V.CanonError, msg=repr(bad)):
                V.canon(bad)
        self.assertEqual(V.canon(2 ** 53 - 1), "9007199254740991")
        self.assertEqual(V.canon(-(2 ** 53 - 1)), "-9007199254740991")
        # -0 never reaches the encoder: the loader turns it into a refusal
        with self.assertRaises(V.CanonError):
            V.canon(V.load_json("[-0]"))
        with self.assertRaises(V.CanonError):
            V.canon(V.load_json("[-0.0]"))
        self.assertEqual(V.canon(V.load_json("[2.0, 1e2]")), "[2,100]")   # JavaScript reads these as integers
        with self.assertRaises(V.CanonError):
            V.canon(V.load_json("[0.5]"))

    def test_hash_of_entry_ignores_entry_hash_and_operator_sig(self):
        e = load_fixture("closed-season")[1]
        h = V.entry_hash_of(e)
        self.assertEqual(h, e["entry_hash"])
        e2 = copy.deepcopy(e)
        e2["auth"]["sig"] = "AAAA"
        self.assertEqual(V.entry_hash_of(e2), h)


class TestSpecVectors(unittest.TestCase):
    seed = bytes([1]) * 32

    def test_draws(self):
        self.assertEqual(V.draw(self.seed, "elev", 0, 0), 5458110200333)
        self.assertEqual(V.draw(self.seed, "elev", 3, -7), 35680949313429)
        self.assertEqual(V.draw_below(self.seed, 1001, "surge"), 923)
        self.assertEqual(V.sha256hex(self.seed), "72cd6e8422c407fb6d098690f1130b7ded7ec2f7f5e1d30bd9d521f015363793")

    def season(self):
        with open(PHYSICS, encoding="utf-8") as f:
            p = json.load(f)
        s = V.Season(1, {"season": "s1", "starts_at": 1000000000000, "seed_commitment": "x"}, p)
        s.seed = self.seed
        return s, p

    def test_terrain_and_spawn(self):
        s, _ = self.season()
        # Spec 7.2, tiles in axial (q, r).
        tiles = [(0, 0), (64, 128), (128, 128), (255, 0), (100, 37), (-64, 128), (-127, 255)]
        self.assertEqual([s.elevation(*t) for t in tiles], [0, 251, 245, 43, 219, 148, 0])
        self.assertEqual(s.spawn(300), (65, 126))
        self.assertEqual(V.sha256hex(",".join(map(str, s.land_grid())).encode()),
                         "8f3cc17d10ed0ed2dd85652ffebf7ba3f16298b1e86dc28c37cf5dd4d86788dc")

    def test_open_sea_counts_of_season_1(self):
        """Spec 7.4 Vectors: 28786 tiles are not water at L = M = 300; at the end of the surge (height 26) L = 400, M = 426
        and 17053 tiles are not water."""
        s, p = self.season()
        h, sp = s.view()
        self.assertEqual(sum(1 for i in range(len(h)) if not V.is_water_value(h[i], sp[i], 300, 300)), 28786)
        td = p["tide"]
        end = 1000000000000 + td["surge"]["at_step"] * td["step_ms"] + td["surge"]["duration_ms"]
        self.assertEqual(s.surge_height_value(), 26)
        L, M = V.level_peak(td, 1000000000000, end, 26)
        self.assertEqual((L, M), (400, 426))
        self.assertEqual(sum(1 for i in range(len(h)) if not V.is_water_value(h[i], sp[i], L, M)), 17053)

    def test_against_the_two_spec_derived_references(self):
        """Cross-check with test/fixtures/*_reference.py (also written from the spec). The terrain reference is run as a
        black box (its printed spec vectors and its elevation SHA-256); the envoy schedule is imported, not copied. Skipped
        if the files are absent."""
        s, p = self.season()
        paths = {n: os.path.join(ROOT, "test", "fixtures", n + ".py") for n in ("terrain_reference", "envoys_reference")}
        if not all(os.path.exists(x) for x in paths.values()):
            self.skipTest("reference scripts not present")
        import subprocess
        out = subprocess.run([sys.executable, paths["terrain_reference"]], capture_output=True, text=True, check=True).stdout
        for line in out.splitlines():
            parts = line.split()
            if parts and parts[0] == "spawn":
                self.assertEqual(s.spawn(300), (int(parts[1]), int(parts[2])))
            elif len(parts) == 3:
                self.assertEqual(s.elevation(int(parts[0]), int(parts[1])), int(parts[2]), line)
        out = subprocess.run([sys.executable, paths["terrain_reference"], "--elevation-sha"], capture_output=True, text=True,
                             check=True).stdout.split()
        self.assertEqual(out[-1], V.sha256hex(",".join(map(str, s.land_grid())).encode()))
        sp = importlib.util.spec_from_file_location("envoys_reference", paths["envoys_reference"])
        m = importlib.util.module_from_spec(sp)
        sp.loader.exec_module(m)
        mine = V.envoy_schedule(self.seed, p, 1_000_000_000_000)
        ref = m.schedule(self.seed, p, 1_000_000_000_000)
        self.assertEqual(len(mine), len(ref))
        for a, r in zip(mine, ref):
            self.assertEqual((a["arrives"], a["island"], a["wants"], a["offers"]), (r[0], r[3], (r[4], r[5]), (r[6], r[7])))


class TestHexGrid(unittest.TestCase):
    """Spec 7.0 (D31): coordinates, neighbours, distance, edges and the sampling plane."""

    def test_the_spec_vectors_on_a_16_by_16_map(self):
        W = H = 16
        self.assertEqual(V.tile_index(W, 1, 5), 5 * 16 + 3)                    # column 3 of row 5
        self.assertEqual(V.sample_point(1, 5), (7, 10))
        self.assertEqual(V.centre_offset(W, H, 1, 5), (-17, -10))
        self.assertEqual(V.tile_index(W, 8, 15), W * H - 1)                    # column 15 of row 15, the last tile
        self.assertEqual(V.sample_point(8, 15), (31, 30))
        self.assertTrue(V.on_map(W, H, -1, 2))                                 # column 0 of row 2
        self.assertFalse(V.on_map(W, H, 9, 15))                                # column 16
        self.assertEqual(V.index_tile(W, 5 * 16 + 3), (1, 5))
        self.assertEqual(V.centre_offset(256, 256, 65, 126), (2 * 256 - 511, 2 * 252 - 510))
        self.assertEqual(V.sample_point(65, 126), (256, 252))

    def test_neighbours_of_an_even_and_an_odd_row(self):
        W, H = 6, 6
        def offsets(col, row):
            q, r = col - row // 2, row
            return [((j % W), j // W) for j in V.neighbour_table(W, H)[V.tile_index(W, q, r)]]
        # Even row 2, column 2: the row above and below are shifted half a hex east, so nw and sw are one column west.
        self.assertEqual(offsets(2, 2), [(3, 2), (2, 1), (1, 1), (1, 2), (1, 3), (2, 3)])
        # Odd row 3, column 2: ne and se are one column east.
        self.assertEqual(offsets(2, 3), [(3, 3), (3, 2), (2, 2), (1, 3), (2, 4), (3, 4)])
        # In axial coordinates both are the same six constant steps, in the fixed order e, ne, nw, w, sw, se.
        self.assertEqual([n for n, _dq, _dr in V.DIRS], ["e", "ne", "nw", "w", "sw", "se"])
        for col, row in ((2, 2), (2, 3)):
            q, r = col - row // 2, row
            self.assertEqual([V.index_tile(W, j) for j in V.neighbour_table(W, H)[V.tile_index(W, q, r)]],
                             [(q + dq, r + dr) for _n, dq, dr in V.DIRS])

    def test_distance_edges_and_the_area_of_a_radius(self):
        self.assertEqual(V.hex_distance((0, 0), (3, -3)), 3)
        self.assertEqual(V.hex_distance((0, 0), (2, 1)), 3)
        self.assertEqual(V.hex_distance((5, 7), (5, 7)), 0)
        for k in range(6):
            n = sum(1 for dq in range(-k, k + 1) for dr in range(-k, k + 1) if V.hex_distance((0, 0), (dq, dr)) <= k)
            self.assertEqual(n, 3 * k * (k + 1) + 1)
        W, H = 5, 4
        edges = {V.index_tile(W, i) for i in V.edge_indexes(W, H)}
        want = {(col - row // 2, row) for row in range(H) for col in range(W) if row in (0, H - 1) or col in (0, W - 1)}
        self.assertEqual(edges, want)
        for i in range(W * H):
            for j in V.neighbour_table(W, H)[i]:
                self.assertIn(i, V.neighbour_table(W, H)[j])                   # touching is symmetric
                self.assertEqual(V.hex_distance(V.index_tile(W, i), V.index_tile(W, j)), 1)


class TestActionPoints(unittest.TestCase):
    def test_regen_and_cap(self):
        a = V.AP(10, 1000)
        a.update(1000 + 5 * 90000 + 123, 90000, 1, 120)
        self.assertEqual((a.ap, a.anchor), (15, 1000 + 5 * 90000))
        a.update(1000 + 400 * 90000, 90000, 1, 20)               # capped: anchor jumps to t
        self.assertEqual((a.ap, a.anchor), (20, 1000 + 400 * 90000))

    def test_faster_interval_floor(self):
        self.assertEqual(V.interval_for(90000, 50), 60000)
        self.assertEqual(V.interval_for(90000, 75), 51428)       # floor(9000000 / 175)

    def test_carry_remainder(self):
        a = V.AP(5, 0)
        a.update(40000, 90000, 1, 120)                           # rem 40000 of 90000
        V.set_rate(a, 40000, 90000, 60000)
        self.assertEqual(a.anchor, 40000 - 40000 * 60000 // 90000)   # 40000 - 26666
        # one more interval at the new rate is due 60000 after the carried anchor
        a.update(a.anchor + 60000, 60000, 1, 120)
        self.assertEqual(a.ap, 6)


class TestFixtures(unittest.TestCase):
    def test_closed_season_verified(self):
        rep = run_fixture("closed-season")
        self.assertEqual(rep["verdict"], "verified")
        self.assertEqual(rep["counts"]["mismatch"] + rep["counts"]["could_not_check"], 0)
        v = verdicts(rep)
        for cid in ("entry_hash", "operator_signature", "agent_signature", "envoy_terms", "world_spawn",
                    "gather_source", "build_place", "surge_height", "motion_closed", "agent_route"):
            self.assertEqual(v.get(cid), "verified", cid)

    def test_open_season_is_could_not_check_never_verified(self):
        rep = run_fixture("open-season")
        self.assertEqual(rep["verdict"], "could_not_check")
        v = verdicts(rep)
        for cid in ("world_spawn", "discovery", "gather_source", "gather_ap", "build_place", "build_tile",
                    "build_inventory", "build_ap", "surge_height", "envoy_terms"):
            self.assertEqual(v.get(cid), "could_not_check", cid)
        self.assertEqual(v["tide_rose"], "verified")
        self.assertEqual(v["envoy_departed"], "verified")      # needs no seed

    def test_tamper_dropped(self):
        rep = run_fixture("tamper-dropped")
        self.assertEqual(rep["verdict"], "mismatch")
        v = verdicts(rep)
        self.assertEqual(v["seq"], "mismatch")
        self.assertEqual(v["prev_hash"], "mismatch")
        self.assertEqual(v["motion_closed"], "mismatch")      # the dropped vote changes the tally
        self.assertEqual(v["build_mechanic"], "mismatch")     # so the wall mechanic was never enabled

    def test_tamper_payload(self):
        rep = run_fixture("tamper-payload")
        self.assertEqual(rep["verdict"], "mismatch")
        v = verdicts(rep)
        self.assertEqual(v["entry_hash"], "mismatch")
        self.assertEqual(v["agent_signature"], "mismatch")
        self.assertEqual(v["payload"], "mismatch")

    def test_tamper_signature(self):
        rep = run_fixture("tamper-signature")
        self.assertEqual(rep["verdict"], "mismatch")
        v = verdicts(rep)
        self.assertEqual(v["operator_signature"], "mismatch")
        self.assertEqual(v["entry_hash"], "verified")         # the signature is outside the hash

    def test_cli_exit_codes(self):
        main = V.main
        closed = os.path.join(FIX, "closed-season.json")
        pin = genesis_pin(load_fixture("closed-season"))
        # H13: a pin alone fixes the operator key, not the head, so it is could_not_check; a checkpoint of the head is tested on
        # a chain whose key we hold (test_attested_is_printed_and_in_json_and_never_changes_the_exit_code, TestAnchorHead).
        self.assertEqual(self._quiet(main, ["--file", closed, "--json", "--genesis-hash", pin]), 2)
        # D25: the same file without an anchor is could_not_check, and a pin that is not the genesis is a mismatch.
        self.assertEqual(self._quiet(main, ["--file", closed]), 2)
        self.assertEqual(self._quiet(main, ["--file", closed, "--genesis-hash", "ab" * 32]), 1)
        self.assertEqual(self._quiet(main, ["--file", closed, "--genesis-hash", "AB" * 32]), 3)
        self.assertEqual(self._quiet(main, ["--file", os.path.join(FIX, "tamper-dropped.json")]), 1)
        self.assertEqual(self._quiet(main, ["--file", os.path.join(FIX, "open-season.json")]), 2)
        self.assertEqual(self._quiet(main, ["--file", os.path.join(FIX, "nope.json")]), 2)
        self.assertEqual(self._quiet(main, []), 3)
        self.assertEqual(self._quiet(main, ["--bogus"]), 3)

    @staticmethod
    def _quiet(fn, argv):
        import contextlib
        import io
        buf, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
            return fn(argv)

    def test_compare_agrees_with_reference_reports(self):
        self.assertEqual(self._quiet(compare.main, ["--strict"]), 0)
        self.assertEqual(compare.KNOWN_GAPS, {}, "every recorded gap is closed or its disagreement would be listed here")

    def test_compare_is_not_vacuous(self):
        """A doctored reference report (one shared id flipped) makes compare fail."""
        import shutil
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            for f in glob.glob(os.path.join(FIX, "closed-season*.json")):
                shutil.copy(f, d)
            rp = os.path.join(d, "closed-season.report.json")
            with open(rp, encoding="utf-8") as f:
                ref = json.load(f)
            for c in ref["checks"]:
                if c["id"] == "entry_hash":
                    c["verdict"] = "mismatch"
            with open(rp, "w", encoding="utf-8") as f:
                json.dump(ref, f)
            self.assertEqual(self._quiet(compare.main, ["--fixtures", d]), 1)

    def test_every_fixture_has_a_report(self):
        names = [os.path.basename(p)[:-5] for p in glob.glob(os.path.join(FIX, "*.json")) if not p.endswith(".report.json")]
        self.assertEqual(sorted(names), sorted(["closed-season", "open-season", "tamper-dropped", "tamper-payload", "tamper-signature",
                                                "towns-season", "tamper-town-forged", "tamper-suspended-action", "tamper-house-cap",
                                                "house-seasons", "tamper-retired-house", "tamper-relabelled-entry", "tamper-missing-pass"]))
        for n in names:
            self.assertTrue(os.path.exists(os.path.join(FIX, n + ".report.json")))


# ---------------------------------------------------------------------------
# Synthetic signed ledgers
# ---------------------------------------------------------------------------


def b64u(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


SEED = bytes([1]) * 32
# Season 2's own seed: spec 7.3 (D36) never lets a later season reuse an earlier season's seed_commitment.
SEED2 = bytes([2]) * 32
T0 = 1_000_000_000_000
A = T0 - 10_000
PATHS = {"agent_registered": "/v1/agents", "ping": "/v1/ping", "world_joined": "/v1/world/join", "moved": "/v1/world/move",
         "motion_filed": "/v1/motions", "vote_cast": "/v1/votes", "gathered": "/v1/world/gather",
         "gave": "/v1/world/give", "built": "/v1/world/build", "contributed": "/v1/port/contribute",
         "withdrew": "/v1/port/withdraw", "town_chest": "/v1/towns/chest", "town_reinforced": "/v1/towns/reinforce"}


class Chain:
    def __init__(self):
        self.entries = []
        self.op_secret = hashlib.sha256(b"synthetic operator").digest()
        self.op_pub = E.public_key(self.op_secret)
        self.op_id = V.operator_id_of(self.op_pub)
        self.agents = {}
        self.nonce = 0

    def _base(self, at, kind, actor, payload, auth):
        prev = self.entries[-1]["entry_hash"] if self.entries else "0" * 64
        return {"seq": len(self.entries) + 1, "at": at, "kind": kind, "actor": actor, "payload": payload,
                "auth": auth, "prev_hash": prev, "entry_hash": ""}

    def _push(self, e):
        e["entry_hash"] = V.entry_hash_of(e)
        self.entries.append(e)
        return e["seq"]

    def world(self, at, kind, payload):
        return self._push(self._base(at, kind, "world", payload, None))

    def operator(self, at, kind, payload):
        e = self._base(at, kind, self.op_id, payload, {"key_id": self.op_id, "sig": ""})
        h = V.entry_hash_of(e)
        e["auth"]["sig"] = b64u(E.sign(self.op_secret, bytes.fromhex(h)))
        return self._push(e)

    def agent(self, at, name, kind, payload, path=None):
        ag = self.agents[name]
        ag["seq"] += 1
        self.nonce += 1
        auth = {"method": "POST", "path": path or PATHS[kind], "nonce": "n%d" % self.nonce, "ts": at,
                "seq": ag["seq"], "sig": ""}
        body = V.sha256hex(V.canon(payload).encode())
        mat = b"\x1f".join([b"POST", auth["path"].encode(), body.encode(), auth["nonce"].encode(),
                            str(at).encode(), str(auth["seq"]).encode()])
        auth["sig"] = b64u(E.sign(ag["secret"], hashlib.sha256(mat).digest()))
        return self._push(self._base(at, kind, ag["id"], payload, auth))

    def register(self, at, name):
        secret = hashlib.sha256(("synthetic " + name).encode()).digest()
        pub = E.public_key(secret)
        self.agents[name] = {"secret": secret, "pub": pub, "id": V.agent_id_of(pub), "seq": 0}
        return self.agent(at, name, "agent_registered", {"handle": name, "pubkey": b64u(pub)})

    def genesis(self, at):
        return self.world(at, "genesis", {"world": "synthetic", "protocol": 0,
                                          "operator_keys": [{"key_id": self.op_id, "pubkey": b64u(self.op_pub)}]})


def test_physics(**over):
    with open(PHYSICS, encoding="utf-8") as f:
        p = json.load(f)
    p["pass"]["required"] = False
    p["governance"]["vote_ms"] = 60000
    # These ledgers are about the world's other rules and carry no theme ballot; the theme ballot has test_theme.py.
    p["governance"].pop("next_theme", None)
    kits = {"corrin": {"stone": 20, "salt": 2, "timber": 20}, "vessa": {"timber": 20, "fish": 1, "stone": 10}}
    for isl in p["content"]["envoys"]["islands"]:
        if isl["name"] in kits:
            isl["kit"] = kits[isl["name"]]
    for k, v in over.items():
        node = p
        parts = k.split("__")
        for part in parts[:-1]:
            node = node[part]
        node[parts[-1]] = v
    return p


def sea_geometry(phys):
    """Facts about the spawn tile at the start level, computed with the spec's own rules."""
    s = V.Season(1, {"season": "s1", "starts_at": T0, "seed_commitment": "x"}, phys)
    s.seed = SEED
    L = phys["tide"]["start_level"]
    sp = s.spawn(L)
    # The spawn's six neighbours (7.0) by direction name, in the fixed order, split into water and land.
    water = [n for n, dq, dr in V.DIRS if s.is_water(sp[0] + dq, sp[1] + dr, L)]
    land = [n for n, dq, dr in V.DIRS if not s.is_water(sp[0] + dq, sp[1] + dr, L)]
    return s, sp, water, land


def reason():
    return "because the numbers say so"


def seal(c):
    """Appends the operator's season_result after the close, as the world would: the payload is what a verifier recomputes."""
    v = V.Verifier(c.entries)
    v.run()
    rec = v.closes[-1]
    assert rec["kind"] == "final", rec
    c.operator(c.entries[-1]["at"], "season_result", rec["payload"])
    return rec["payload"]


def scenario(**k):
    """A season on a synthetic ledger. Returns the entry list. Knobs make one deliberate error each."""
    phys = test_physics(**k.get("physics", {}))
    s, spawn, water, land = sea_geometry(phys)
    W, N = water[0], land[0]
    c = Chain()
    c.genesis(A)
    seed_hex = SEED.hex()
    c.operator(A, "season_opened", {"season": "s1", "theme": "rising_tide", "physics": phys,
                                    "physics_hash": V.sha256hex(V.canon(phys).encode()),
                                    "seed_commitment": V.sha256hex(SEED), "starts_at": T0})
    forge = c.world(A, "motion_filed", {"title": "Turn on code-writing legislation for Season 2", "text": "",
                                        "change": {"type": "forge"}})
    c.register(A + 10, "alice")
    c.register(A + 20, "bob")
    if k.get("pass_grants"):
        for i, n in enumerate(("alice", "bob")):
            c.operator(A + 25 + i, "pass_granted", {"agent": c.agents[n]["id"], "season": "s1",
                                                    "ref": V.sha256hex(b"cs" + n.encode()), "pi_ref": V.sha256hex(b"pi" + n.encode())})
    c.agent(A + 30, "alice", "world_joined", {"origin": "corrin"})
    c.agent(A + 40, "bob", "world_joined", {"origin": "vessa"})
    aid, bid = c.agents["alice"]["id"], c.agents["bob"]["id"]

    def motion(at, who, mech):
        return c.agent(at, who, "motion_filed", {"title": "Enable " + mech, "text": "", "change": {"type": "enable", "mechanic": mech}})

    def vote(at, who, m, choice="aye"):
        c.agent(at, who, "vote_cast", {"motion": m, "choice": choice, "reason": reason()})

    def close(at, m, aye=2, nay=0, abstain=0, electorate=2, quorum=2, outcome="passed", effect="applied"):
        c.world(at, "motion_closed", {"motion": m, "aye": aye, "nay": nay, "abstain": abstain, "electorate": electorate,
                                      "quorum": quorum, "outcome": outcome, "effect": effect})

    m_dock = None if k.get("skip_dock") else motion(A + 50, "alice", "dock")
    m_stilt = motion(A + 60, "alice", "stilt_house")
    for i, m in enumerate([m for m in (m_dock, m_stilt) if m]):
        vote(A + 70 + 20 * i, "alice", m)
        vote(A + 80 + 20 * i, "bob", m)
    S = A + 60_100
    for m in [m for m in (m_dock, m_stilt) if m]:
        close(S, m)
    t = [S]

    def nxt():
        t[0] += 1000
        return t[0]

    c.agent(nxt(), "alice", "gathered", {"dir": "here"})                       # salt from the shore tile
    c.agent(nxt(), "alice", "gathered", {"dir": W})                 # fish
    c.agent(nxt(), "bob", "gave", {"to": aid, "resource": "timber", "amount": 4})
    c.agent(nxt(), "alice", "built", {"structure": "dock", "dir": "here"})
    c.agent(nxt(), "alice", "gathered", {"dir": W})                 # kelp, standing on the dock
    if k.get("water_move"):
        c.agent(nxt(), "alice", "moved", {"dir": W})
    c.agent(nxt(), "alice", "moved", {"dir": N})
    c.agent(nxt(), "alice", "built", {"structure": "stilt_house", "dir": "here"})
    c.agent(nxt(), "alice", "gathered", {"dir": "here"})
    c.agent(nxt(), "alice", "moved", {"dir": V.OPPOSITE[N]})
    mb = motion(t[0] + 10_000, "bob", "bridge")
    vote(t[0] + 11_000, "alice", mb)
    vote(t[0] + 12_000, "bob", mb)
    t[0] += 10_000 + 60_000
    close(t[0], mb)
    c.agent(nxt(), "bob", "built", {"structure": "bridge", "dir": W})
    c.agent(nxt(), "bob", "moved", {"dir": W})                      # onto the bridged water tile
    c.agent(nxt(), "bob", "moved", {"dir": V.OPPOSITE[W]})
    c.agent(nxt(), "alice", "contributed", {"resource": "timber", "amount": 6})
    c.agent(nxt(), "bob", "contributed", {"resource": "timber", "amount": 3})
    if k.get("withdraw_too_much"):
        c.agent(nxt(), "bob", "withdrew", {"resource": "timber", "amount": 4})
    # the first scheduled envoy: holloway, wants 9 timber, offers 8 fish
    first = V.envoy_schedule(SEED, phys, T0)[0]
    assert (first["island"], first["wants"], first["offers"]) == ("holloway", ("timber", 9), ("fish", 8))
    arr = first["arrives"]
    env = c.world(arr, "envoy_arrived", {"envoy": len(c.entries) + 1, "island": "holloway",
                                         "wants": {"resource": "timber", "amount": 9},
                                         "offers": {"resource": "fish", "amount": 8}})
    mt = c.world(arr, "motion_filed", {"title": "Envoy from holloway: 9 timber for 8 fish", "text": "",
                                       "change": {"type": "trade", "envoy": env}})
    vote(arr + 1000, "alice", mt)
    vote(arr + 2000, "bob", mt, "nay" if k.get("trade_fails") else "aye")
    due = arr + 86_400_000
    if k.get("trade_fails"):
        close(due, mt, aye=1, nay=1, outcome="failed", effect="none")
        c.world(due, "envoy_departed", {"envoy": env, "result": "refused"})
    else:
        close(due, mt, effect="none")
        c.world(due, "envoy_departed", {"envoy": env, "result": k.get("departed", "traded")})
    # alice holds 1 fish gathered + her share of the payout (6 of 8: 8*6//9 = 5, remainder to the largest balance)
    n = 7 + k.get("give_extra", 0)
    c.agent(due + 1000, "alice", "gave", {"to": bid, "resource": "fish", "amount": n})
    end = due + 5000
    c.world(end, "motion_closed", {"motion": forge, "aye": 0, "nay": 0, "abstain": 0, "electorate": 2, "quorum": 50,
                                   "outcome": "failed", "effect": "none"})
    c.operator(end, "season_closed", {"season": "s1", "seed": seed_hex})
    if k.get("result", True):
        seal(c)
    return c, phys


def house_scenario(n_gathers):
    """One agent builds a stilt house and then gathers n times. With the +50 percent regeneration the
    exact arithmetic of spec 11.8 gives 5 affordable gathers; without it only 4."""
    phys = test_physics(ap__start=14, governance__quorum_min=1)  # one agent: an electorate of 1 reaches quorum only if quorum_min is 1 (D77)
    s, spawn, water, land = sea_geometry(phys)
    W = water[0]
    c = Chain()
    c.genesis(A)
    c.operator(A, "season_opened", {"season": "s1", "theme": "rising_tide", "physics": phys,
                                    "physics_hash": V.sha256hex(V.canon(phys).encode()),
                                    "seed_commitment": V.sha256hex(SEED), "starts_at": T0})
    forge = c.world(A, "motion_filed", {"title": "Turn on code-writing legislation for Season 2", "text": "",
                                        "change": {"type": "forge"}})
    c.register(A + 10, "alice")
    c.agent(A + 30, "alice", "world_joined", {"origin": "corrin"})
    m = c.agent(A + 50, "alice", "motion_filed", {"title": "Enable stilt_house", "text": "",
                                                  "change": {"type": "enable", "mechanic": "stilt_house"}})
    c.agent(A + 70, "alice", "vote_cast", {"motion": m, "choice": "aye", "reason": reason()})
    c.world(A + 50 + 60000, "motion_closed", {"motion": m, "aye": 1, "nay": 0, "abstain": 0, "electorate": 1,
                                              "quorum": 1, "outcome": "passed", "effect": "applied"})
    c.agent(A + 61000, "alice", "gathered", {"dir": "here"})
    tb = A + 62000
    c.agent(tb, "alice", "built", {"structure": "stilt_house", "dir": "here"})
    rem = tb - (A + 30)
    anchor = tb - rem * 60000 // 90000
    g = anchor + 5 * 60000 + 1
    for i in range(n_gathers):
        c.agent(g + 1000 * i, "alice", "gathered", {"dir": W})
    end = g + 1000 * n_gathers + 1000
    c.world(end, "motion_closed", {"motion": forge, "aye": 0, "nay": 0, "abstain": 0, "electorate": 1, "quorum": 50,
                                   "outcome": "failed", "effect": "none"})
    c.operator(end, "season_closed", {"season": "s1", "seed": SEED.hex()})
    seal(c)
    return c.entries


class TestSynthetic(unittest.TestCase):
    def rep(self, **k):
        c, _ = scenario(**k)
        return pinned(c.entries)

    def failing(self, rep):
        return {x["id"]: x["detail"] for x in rep["checks"] if x["verdict"] != "verified"}

    def test_base_scenario_verifies(self):
        rep = self.rep()
        self.assertEqual(self.failing(rep), {})
        self.assertEqual(rep["verdict"], "verified")
        v = verdicts(rep)
        for cid in ("move_water", "move_ap", "give_inventory", "give_here", "build_place", "build_tile",
                    "build_inventory", "build_ap", "gather_source", "gather_ap", "envoy_departed", "contribute_inventory",
                    "ap_bound", "give_bound", "build_bound"):
            self.assertEqual(v.get(cid), "verified", cid)

    def test_signed_ledger_without_the_seed_is_could_not_check(self):
        c, _ = scenario()
        cut = c.entries[:-3]            # drop the closing run, season_closed and the result: the seed is never revealed
        rep = pinned(cut)
        self.assertEqual(rep["verdict"], "could_not_check")
        self.assertEqual(verdicts(rep)["move_ap"], "could_not_check")
        self.assertEqual(verdicts(rep)["give_inventory"], "could_not_check")
        self.assertEqual(verdicts(rep)["give_bound"], "verified")     # the seed-free bound still runs

    def test_give_more_than_held_is_caught_exactly_but_not_by_the_bound(self):
        rep = self.rep(give_extra=1)
        v = verdicts(rep)
        self.assertEqual(rep["verdict"], "mismatch")
        self.assertEqual(v["give_inventory"], "mismatch")
        self.assertEqual(v["give_bound"], "verified")                 # 8 <= (1 gathered + 1 maybe + 6 received)... bound is loose

    def test_wrong_envoy_result(self):
        for bad in ("refused", "short"):
            rep = self.rep(departed=bad)
            self.assertEqual(verdicts(rep)["envoy_departed"], "mismatch", bad)

    def test_failed_trade_is_refused(self):
        c, _ = scenario(trade_fails=True, give_extra=-6)    # no payout: alice holds only her gathered fish
        rep = pinned(c.entries)
        self.assertEqual(self.failing(rep), {})

    def test_building_without_the_mechanic(self):
        rep = self.rep(skip_dock=True)
        self.assertEqual(verdicts(rep)["build_mechanic"], "mismatch")
        self.assertEqual(rep["verdict"], "mismatch")

    def test_move_into_water(self):
        rep = self.rep(water_move=True)
        self.assertEqual(verdicts(rep)["move_water"], "mismatch")

    def test_starved_of_action_points(self):
        rep = self.rep(physics={"ap__start": 3})
        v = verdicts(rep)
        self.assertEqual(v["ap_bound"], "mismatch")
        self.assertEqual(v["gather_ap"], "mismatch")

    def test_house_regeneration_is_exact(self):
        rep = pinned(house_scenario(5))
        self.assertEqual(self.failing(rep), {})
        rep = pinned(house_scenario(6))
        self.assertEqual(verdicts(rep)["gather_ap"], "mismatch")
        # the same sixth gather would also be unaffordable at the plain rate, but the fifth is not:
        # check that exactly one gather is refused, the last
        bad = [c for c in rep["checks"] if c["id"] == "gather_ap" and c["verdict"] == "mismatch"]
        self.assertEqual(len(bad), 1)

    def test_port_withdraw_over_balance(self):
        rep = self.rep(withdraw_too_much=True)
        self.assertEqual(verdicts(rep)["withdraw_bound"], "mismatch")

    def test_pass_gate(self):
        rep = self.rep(physics={"pass__required": True})
        self.assertEqual(verdicts(rep)["pass_required"], "mismatch")
        rep = self.rep(physics={"pass__required": True}, pass_grants=True)
        v = verdicts(rep)
        self.assertEqual(v["pass_required"], "verified")
        self.assertNotIn("pass_payment", v)                          # D22: the payment is attested, not a check
        self.assertEqual([a["id"] for a in rep["attested"]], ["pass_payment"])
        self.assertEqual(self.failing(rep), {})
        self.assertEqual(rep["verdict"], "verified")                 # the only gap is the operator's word
        self.assertEqual(self.rep(physics={"pass__required": True})["attested"][0]["id"], "pass_payment")  # a season that sells passes
        self.assertEqual(self.rep()["attested"], [])

    def test_attested_is_printed_and_in_json_and_never_changes_the_exit_code(self):
        import tempfile
        c, _ = scenario(physics={"pass__required": True}, pass_grants=True)
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "ledger.json")
            with open(f, "w", encoding="utf-8") as fh:
                json.dump(c.entries, fh)
            self.assertIn("Attested, resting on the operator's word:", V.render_text(pinned(c.entries)))
            self.assertIn("[attested] pass_payment", V.render_text(pinned(c.entries)))
            pin = genesis_pin(c.entries)
            cps = os.path.join(d, "cps.json")
            with open(cps, "w", encoding="utf-8") as fh:
                json.dump([head_checkpoint(c)], fh)
            self.assertEqual(TestFixtures._quiet(V.main, ["--file", f, "--genesis-hash", pin, "--checkpoints", cps]), 0)
            self.assertEqual(TestFixtures._quiet(V.main, ["--file", f, "--json", "--genesis-hash", pin, "--checkpoints", cps]), 0)

    def test_forged_pass_entry_is_still_a_mismatch(self):
        c, _ = scenario(physics={"pass__required": True}, pass_grants=True)
        es = copy.deepcopy(c.entries)
        idx = next(i for i, e in enumerate(es) if e["kind"] == "pass_granted")
        es[idx]["payload"]["agent"] = "agt_" + "f" * 20
        prev = es[idx - 1]["entry_hash"]
        for e in es[idx:]:
            e["prev_hash"] = prev
            e["entry_hash"] = V.entry_hash_of(e)
            prev = e["entry_hash"]
        rep = pinned(es)
        self.assertEqual(verdicts(rep)["operator_signature"], "mismatch")
        self.assertEqual(rep["verdict"], "mismatch")
        self.assertEqual([a["id"] for a in rep["attested"]], ["pass_payment"])

    def test_action_before_the_pass_was_granted_is_still_a_mismatch(self):
        c = self.chain_for_pass()
        rep = pinned(c.entries)
        self.assertEqual(verdicts(rep)["pass_required"], "mismatch")
        self.assertEqual(rep["verdict"], "mismatch")
        self.assertEqual([a["id"] for a in rep["attested"]], ["pass_payment"])

    def chain_for_pass(self):
        c, _ = scenario(physics={"pass__required": True})
        # alice joins in the base scenario with no pass; the grant that follows is too late
        aid = c.agents["alice"]["id"]
        c.operator(A + 900, "pass_granted", {"agent": aid, "season": "s1", "ref": V.sha256hex(b"late"), "pi_ref": V.sha256hex(b"latepi")})
        return c

    def test_tampered_synthetic_entries_are_caught(self):
        c, _ = scenario()
        es = copy.deepcopy(c.entries)
        es[12]["payload"] = dict(es[12]["payload"])
        # change an agent entry's payload without re-signing
        idx = next(i for i, e in enumerate(es) if e["kind"] == "gathered")
        es[idx]["payload"]["dir"] = "e" if es[idx]["payload"]["dir"] == "here" else "here"
        rep = pinned(es)
        v = verdicts(rep)
        self.assertEqual(v["entry_hash"], "mismatch")
        self.assertEqual(v["agent_signature"], "mismatch")

    def test_forged_agent_action_by_the_operator_is_caught(self):
        """Re-sealing the hash chain does not help: the agent's own signature is what counts."""
        c, _ = scenario()
        es = copy.deepcopy(c.entries)
        idx = next(i for i, e in enumerate(es) if e["kind"] == "gathered")
        es[idx]["payload"]["dir"] = "here" if es[idx]["payload"]["dir"] != "here" else "se"
        prev = es[idx - 1]["entry_hash"]
        for e in es[idx:]:
            e["prev_hash"] = prev
            e["entry_hash"] = V.entry_hash_of(e)
            prev = e["entry_hash"]
        rep = pinned(es)
        v = verdicts(rep)
        self.assertEqual(v["prev_hash"], "verified")
        self.assertEqual(v["entry_hash"], "verified")
        self.assertEqual(v["agent_signature"], "mismatch")

    def test_checkpoint(self):
        c, _ = scenario()
        e = c.entries[10]
        body = {"seq": e["seq"], "entry_hash": e["entry_hash"], "at": e["at"], "key_id": c.op_id}
        cp = dict(body, sig=b64u(E.sign(c.op_secret, V.canon(body).encode())))
        self.assertEqual(verdicts(pinned(c.entries, [cp]))["checkpoint"], "verified")
        bad = dict(cp, entry_hash="0" * 64)
        self.assertEqual(verdicts(pinned(c.entries, [bad]))["checkpoint"], "mismatch")
        forged = dict(cp, sig=b64u(bytes(64)))
        self.assertEqual(verdicts(pinned(c.entries, [forged]))["checkpoint"], "mismatch")


def rechain(c, entries, edit=None):
    """Copy the entries, apply `edit(list)`, then renumber, re-link and re-sign every operator entry with the synthetic
    operator key, so that only the edited claim is wrong and every signature is good."""
    es = copy.deepcopy(entries)
    if edit:
        edit(es)
    prev, out = "0" * 64, []
    for i, e in enumerate(es):
        e["seq"], e["prev_hash"] = i + 1, prev
        if isinstance(e.get("auth"), dict) and "key_id" in e["auth"]:
            e["auth"]["sig"] = ""
            e["entry_hash"] = V.entry_hash_of(e)
            e["auth"]["sig"] = b64u(E.sign(c.op_secret, bytes.fromhex(e["entry_hash"])))
        else:
            e["entry_hash"] = V.entry_hash_of(e)
        prev = e["entry_hash"]
        out.append(e)
    return out


class TestSeasonResult(unittest.TestCase):
    """Spec 11.5: the operator's signed season_result is recomputed from the ledger and compared, never trusted."""

    @classmethod
    def setUpClass(cls):
        cls.c, _ = scenario()
        cls.close = next(i for i, e in enumerate(cls.c.entries) if e["kind"] == "season_closed")
        cls.base = cls.c.entries

    def payload(self):
        return self.base[self.close + 1]["payload"]

    def judge(self, entries):
        rep = pinned(entries)
        return rep, [x for x in rep["checks"] if x["id"] == "season_result"]

    def forged(self, edit):
        def e(es):
            edit(es[self.close + 1]["payload"])
        return rechain(self.c, self.base, e)

    def assert_one_mismatch(self, entries, why):
        rep, sr = self.judge(entries)
        self.assertEqual([x["verdict"] for x in sr], ["mismatch"], why)
        self.assertEqual(sr[0]["seq"], self.close + 2, why)
        self.assertEqual(rep["counts"]["mismatch"], 1, "%s: only the claim may be wrong: %s" % (why, rep["checks"]))

    def test_the_result_follows_the_close_and_verifies(self):
        rep, sr = self.judge(self.base)
        self.assertEqual(rep["verdict"], "verified", [x for x in rep["checks"] if x["verdict"] != "verified"])
        self.assertEqual(sr, [{"id": "season_result", "verdict": "verified", "detail": "1 checked"}])
        p = self.payload()
        self.assertEqual(self.base[self.close + 1]["actor"], self.c.op_id)
        self.assertEqual((p["season"], p["head_seq"], p["head_hash"]), ("s1", self.close + 1, self.base[self.close]["entry_hash"]))
        self.assertEqual(sorted(p), ["badges", "citizens", "head_hash", "head_seq", "land_saved", "season", "towns_standing"])

    def test_hand_computed_tiers_and_order(self):
        p = self.payload()
        aid, bid = self.c.agents["alice"]["id"], self.c.agents["bob"]["id"]
        self.assertEqual([b["agent"] for b in p["badges"]], sorted([aid, bid]))
        by = {b["agent"]: b["tiers"] for b in p["badges"]}
        # alice built a dock and a stilt house, bob a bridge: Copper at 1. alice gave 7 and contributed 6 (13 units, Iron at 10),
        # bob gave 4 and contributed 3 (7 units, Copper).
        self.assertEqual(by[aid]["builder"], "Copper")
        self.assertEqual(by[bid]["builder"], "Copper")
        self.assertEqual(by[aid]["steward"], "Iron")
        self.assertEqual(by[bid]["steward"], "Copper")
        self.assertEqual(by[aid]["lawmaker_passed"], "Copper")
        self.assertEqual(by[bid]["voter"], "Copper")
        self.assertEqual(p["citizens"], {"count": 2, "agents": sorted([aid, bid])})
        ls = p["land_saved"]
        self.assertEqual(ls["basis_points"], ls["numerator"] * 10000 // ls["denominator"])
        self.assertEqual(p["towns_standing"], {"count": 0, "towns": []})

    def test_every_tampered_field_is_a_mismatch(self):
        def tier(p):
            t = p["badges"][0]["tiers"]
            k = sorted(t)[0]
            t[k] = "Obsidian" if t[k] != "Obsidian" else "Copper"

        def free_track(p):
            t = p["badges"][0]["tiers"]
            t[next(x for x in V.TRACKS if x not in t)] = "Copper"

        cases = {
            "a badge tier": tier,
            "a track nobody earned": free_track,
            "an agent dropped": lambda p: p["badges"].pop(),
            "land numerator": lambda p: p["land_saved"].__setitem__("numerator", p["land_saved"]["numerator"] + 1),
            "basis points": lambda p: p["land_saved"].__setitem__("basis_points", p["land_saved"]["basis_points"] + 1),
            "final level": lambda p: p["land_saved"].__setitem__("final_level", p["land_saved"]["final_level"] + 1),
            "citizens": lambda p: p.__setitem__("citizens", {"count": 1, "agents": p["citizens"]["agents"][:1]}),
            "head hash": lambda p: p.__setitem__("head_hash", "0" * 64),
            "head seq": lambda p: p.__setitem__("head_seq", p["head_seq"] - 1),
            "season": lambda p: p.__setitem__("season", "s2"),
            "towns standing": lambda p: p["towns_standing"].__setitem__("count", 1),
            "a town that does not stand": lambda p: p["towns_standing"]["towns"].append(
                {"id": 3, "name": "Low Harbour", "q": 1, "r": 2, "residents": []}),
            "towns standing omitted": lambda p: p.pop("towns_standing"),
            "a missing member": lambda p: p.pop("badges"),
            "an extra member": lambda p: p.__setitem__("extra", 1),
        }
        for why, edit in cases.items():
            with self.subTest(why):
                self.assert_one_mismatch(self.forged(edit), why)

    def test_ordering_is_canonical(self):
        self.assert_one_mismatch(self.forged(lambda p: p["badges"].reverse()), "agents reversed")
        self.assert_one_mismatch(self.forged(lambda p: p["citizens"]["agents"].reverse()), "citizens reversed")
        # the same claim with its keys written in another order is the same canonical JSON
        def shuffle(p):
            items = list(p.items())
            p.clear()
            for k, v in reversed(items):
                p[k] = v
        rep, sr = self.judge(self.forged(shuffle))
        self.assertEqual([x["verdict"] for x in sr], ["verified"])

    def test_omitted_result_is_a_mismatch_once_an_entry_follows_the_close(self):
        def drop_and_note(es):
            es[self.close + 1] = {"at": es[self.close]["at"], "kind": "operator_note", "actor": self.c.op_id,
                                  "payload": {"text": "after the close"}, "auth": {"key_id": self.c.op_id, "sig": ""}}
        rep, sr = self.judge(rechain(self.c, self.base, drop_and_note))
        self.assertEqual([x["verdict"] for x in sr], ["mismatch"])
        self.assertEqual(sr[0]["seq"], self.close + 1)
        self.assertEqual(rep["counts"]["mismatch"], 1)
        # a copy cut at the close is a prefix, not an omission
        rep, sr = self.judge(self.base[:self.close + 1])
        self.assertEqual([x["verdict"] for x in sr], ["could_not_check"])
        self.assertEqual(rep["counts"]["mismatch"], 0)

    def test_a_second_or_misplaced_result_is_a_mismatch(self):
        dup = rechain(self.c, self.base, lambda es: es.append(copy.deepcopy(es[self.close + 1])))
        rep, sr = self.judge(dup)
        self.assertIn("mismatch", [x["verdict"] for x in sr])
        self.assertEqual(max(x["seq"] for x in sr if x["verdict"] == "mismatch"), self.close + 3)

        def early(es):
            es.insert(self.close, es.pop(self.close + 1))
        rep, sr = self.judge(rechain(self.c, self.base, early))
        self.assertIn("mismatch", [x["verdict"] for x in sr])

    def test_a_ledger_that_already_fails_is_not_judged_on_its_result(self):
        def edit(es):
            idx = next(i for i, e in enumerate(es) if e["kind"] == "gathered")
            es[idx]["payload"]["dir"] = "e" if es[idx]["payload"]["dir"] == "here" else "here"     # unsigned edit: the agent signature fails
        rep, sr = self.judge(rechain(self.c, self.base, edit))
        self.assertEqual(rep["verdict"], "mismatch")
        self.assertEqual([x["verdict"] for x in sr], ["could_not_check"])

    def test_a_wrong_seed_or_an_unclosed_season_is_could_not_check(self):
        def seed(es):
            es[self.close]["payload"]["seed"] = "02" * 32
        rep, sr = self.judge(rechain(self.c, self.base, seed))
        self.assertEqual(verdicts(rep)["season_closed"], "mismatch")
        self.assertEqual([x["verdict"] for x in sr], ["could_not_check"])
        self.assertIn("does not match its commitment", sr[0]["detail"])
        rep, sr = self.judge(load_fixture("open-season"))
        self.assertEqual([x["verdict"] for x in sr], ["could_not_check"])
        self.assertIn("seed not yet revealed", sr[0]["detail"])

    def test_the_fixture_result_is_checked(self):
        rep = run_fixture("closed-season")
        self.assertEqual(verdicts(rep)["season_result"], "verified")


class TestHexActions(unittest.TestCase):
    """Spec 7.7, 11.1, 11.2 and 11.9 on the hex grid (D31): positions are axial, actions name a direction."""

    def season(self):
        c = Chain()
        c.genesis(A)
        phys = test_physics()
        c.operator(A, "season_opened", {"season": "s1", "theme": "rising_tide", "physics": phys,
                                        "physics_hash": V.sha256hex(V.canon(phys).encode()),
                                        "seed_commitment": V.sha256hex(SEED), "starts_at": T0})
        forge = c.world(A, "motion_filed", {"title": "Turn on code-writing legislation for Season 2", "text": "",
                                            "change": {"type": "forge"}})
        c.register(A + 10, "alice")
        c.register(A + 20, "bob")
        c.agent(A + 30, "alice", "world_joined", {"origin": "corrin"})
        c.agent(A + 40, "bob", "world_joined", {"origin": "vessa"})
        return c, forge

    def enable(self, c, mech, at):
        m = c.agent(at, "alice", "motion_filed", {"title": "Enable " + mech, "text": "", "change": {"type": "enable", "mechanic": mech}})
        c.agent(at + 10, "alice", "vote_cast", {"motion": m, "choice": "aye", "reason": reason()})
        c.agent(at + 20, "bob", "vote_cast", {"motion": m, "choice": "aye", "reason": reason()})
        c.world(at + 60_000, "motion_closed", {"motion": m, "aye": 2, "nay": 0, "abstain": 0, "electorate": 2, "quorum": 2,
                                               "outcome": "passed", "effect": "applied"})
        return at + 60_000

    def close(self, c, forge, at):
        c.world(at, "motion_closed", {"motion": forge, "aye": 0, "nay": 0, "abstain": 0, "electorate": 2, "quorum": 50,
                                      "outcome": "failed", "effect": "none"})
        c.operator(at, "season_closed", {"season": "s1", "seed": SEED.hex()})

    def replay(self, c):
        v = V.Verifier(c.entries, genesis_hash=c.entries[0]["entry_hash"])
        rep = v.run()
        return v, rep

    def test_a_move_names_a_direction_and_lands_on_that_neighbour(self):
        c, forge = self.season()
        c.agent(A + 100, "alice", "moved", {"dir": "ne"})        # (65, 126) to (66, 125), elevation 340, dry
        c.agent(A + 200, "alice", "moved", {"dir": "nw"})        # to (66, 124)
        c.agent(A + 300, "bob", "moved", {"dir": "e"})           # to (66, 126)
        self.close(c, forge, A + 1000)
        v, rep = self.replay(c)
        self.assertEqual(ids_with(rep, "mismatch"), [])
        pl = v.seasons_seen[-1].players
        self.assertEqual(pl[c.agents["alice"]["id"]].pos, (66, 124))
        self.assertEqual(pl[c.agents["bob"]["id"]].pos, (66, 126))
        self.assertEqual(verdicts(rep)["move_water"], "verified")

    def test_a_move_into_the_water_by_direction_is_refused(self):
        c, forge = self.season()
        c.agent(A + 100, "alice", "moved", {"dir": "sw"})        # (64, 127) is water at 300
        self.close(c, forge, A + 1000)
        v, rep = self.replay(c)
        self.assertEqual(verdicts(rep)["move_water"], "mismatch")

    def test_a_move_payload_is_exactly_dir_with_one_of_six_names(self):
        for payload, cid in (({"dx": 1, "dy": 0}, "payload"), ({"dir": "ne", "dx": 0}, "payload"), ({"dir": 1}, "payload"),
                             ({}, "payload"), ({"dir": "n"}, "move_adjacent"), ({"dir": "here"}, "move_adjacent"),
                             ({"dir": "NE"}, "move_adjacent")):
            with self.subTest(payload=payload):
                c, forge = self.season()
                c.agent(A + 100, "alice", "moved", payload)
                rep = pinned(c.entries)             # before the reveal: the shape and the name are seed free
                self.assertEqual(verdicts(rep)[cid], "mismatch")

    def test_gather_and_build_take_here_or_a_direction(self):
        c, forge = self.season()
        c.agent(A + 100, "alice", "gathered", {"dir": "w"})      # fish from (64, 126), water to the west of the shore spawn
        c.agent(A + 200, "alice", "gathered", {"dir": "e"})      # (66, 126) is land: nothing to gather
        c.agent(A + 300, "alice", "gathered", {"dir": "down"})
        c.agent(A + 400, "alice", "gathered", {"dx": 0, "dy": 0})
        self.close(c, forge, A + 1000)
        v, rep = self.replay(c)
        bad = {(x["id"], x["seq"]) for x in rep["checks"] if x["verdict"] == "mismatch"}
        n = len(c.entries)
        self.assertEqual(bad, {("gather_source", n - 4), ("gather_adjacent", n - 3), ("payload", n - 2)})
        self.assertEqual(v.seasons_seen[-1].players[c.agents["alice"]["id"]].inv["fish"], 1)

    def test_build_tile_before_the_reveal_follows_the_relative_position(self):
        """Spec 11.2 build_tile: two builds naming the same tile relative to the same spawn key are a mismatch before the
        reveal; the key changes with every accepted build, so a later joiner's tile cannot be compared."""
        c, forge = self.season()
        t = self.enable(c, "bridge", A + 100)
        c.agent(t + 100, "alice", "built", {"structure": "bridge", "dir": "w"})      # (-1, 0) from the spawn
        c.agent(t + 200, "bob", "moved", {"dir": "ne"})
        c.agent(t + 300, "bob", "moved", {"dir": "sw"})                               # back on the spawn: (0, 0)
        c.agent(t + 400, "bob", "built", {"structure": "bridge", "dir": "w"})        # the same tile
        rep = pinned(c.entries)
        bad = [x for x in rep["checks"] if x["id"] == "build_tile" and x["verdict"] == "mismatch"]
        self.assertEqual([x["seq"] for x in bad], [len(c.entries)])
        # A different tile from the same spawn is fine.
        c, forge = self.season()
        t = self.enable(c, "bridge", A + 100)
        c.agent(t + 100, "alice", "built", {"structure": "bridge", "dir": "w"})
        c.agent(t + 400, "bob", "built", {"structure": "bridge", "dir": "sw"})
        rep = pinned(c.entries)
        self.assertEqual([x for x in rep["checks"] if x["id"] == "build_tile" and x["verdict"] == "mismatch"], [])
        # After the reveal the exact rule decides: the same tile is TILE_TAKEN.
        c, forge = self.season()
        t = self.enable(c, "bridge", A + 100)
        c.agent(t + 100, "alice", "built", {"structure": "bridge", "dir": "w"})
        c.agent(t + 400, "bob", "built", {"structure": "bridge", "dir": "w"})
        self.close(c, forge, t + 1000)
        v, rep = self.replay(c)
        bad = [x for x in rep["checks"] if x["id"] == "build_tile" and x["verdict"] == "mismatch"]
        self.assertEqual(len(bad), 1)
        self.assertIn("TILE_TAKEN", bad[0]["detail"])

    def test_build_tile_spawn_keys(self):
        c, forge = self.season()
        t = self.enable(c, "bridge", A + 100)
        c.register(t + 50, "carol")
        c.agent(t + 60, "carol", "world_joined", {"origin": "corrin"})
        c.agent(t + 100, "alice", "built", {"structure": "bridge", "dir": "w"})
        c.register(t + 150, "dave")
        c.agent(t + 160, "dave", "world_joined", {"origin": "corrin"})
        v = V.Verifier(c.entries)
        v.run()
        pl = v.season.players
        ids = {n: c.agents[n]["id"] for n in ("alice", "bob", "carol", "dave")}
        self.assertEqual([pl[ids[n]].skey for n in ("alice", "bob", "carol", "dave")],
                         ["L300:pre:S0", "L300:pre:S0", "L300:pre:S0", "L300:pre:S1"])
        phys = test_physics()
        td = phys["tide"]
        ss = T0 + td["surge"]["at_step"] * td["step_ms"]
        c.register(ss - 10, "erin")
        c.agent(ss, "erin", "world_joined", {"origin": "corrin"})                    # inside the surge window
        v = V.Verifier(c.entries)
        v.run()
        self.assertEqual(v.season.players[c.agents["erin"]["id"]].skey, "unknown:" + c.agents["erin"]["id"])

    def test_a_found_town_off_the_map_is_bad_change(self):
        for q, r, ok in ((65, 126, True), (-1, 0, False), (-63, 127, True), (-64, 127, False), (128, 256, False)):
            with self.subTest(q=q, r=r):
                c, forge = self.season()
                c.agent(A + 100, "alice", "motion_filed", {"title": "Found", "text": "",
                                                           "change": {"type": "found_town", "name": "Highkeep", "q": q, "r": r}})
                rep = pinned(c.entries)
                bad = [x for x in rep["checks"] if x["id"] == "motion_filed" and x["verdict"] == "mismatch"]
                self.assertEqual(bad == [], ok, bad)
                if not ok:
                    self.assertIn("BAD_CHANGE", bad[0]["detail"])

    def test_found_town_filing_rules_in_the_order_of_11_9_first_failure_wins(self):
        """Spec 11.9: keys, a string name, q and r on the map, the name's characters, its uniqueness, TOWN_LIMIT, TOO_CLOSE
        (the same tile, then spacing), and only then the map rules of the replay. One motion_filed line whose detail begins
        with the first failing code, and a refused filing is not judged again after the reveal."""
        def filed(r, who, name, q, r_):
            return r.c.agent(r.tick(), who, "motion_filed", {"title": "Found " + name, "text": "",
                                                             "change": {"type": "found_town", "name": name, "q": q, "r": r_}})

        def detail(rep, seq):
            return [x["detail"] for x in rep["checks"] if x["id"] == "motion_filed" and x["verdict"] == "mismatch"
                    and x["seq"] == seq]

        # an off-map tile is BAD_CHANGE ahead of the name's characters
        r = TownRig()
        bad = filed(r, "alice", " Bad*name", 193, 126)
        d = detail(r.verify(), bad)
        self.assertEqual(len(d), 1)
        self.assertTrue(d[0].startswith("BAD_CHANGE: (193, 126) is not a tile"), d)
        # a used name with the cap full: the name wins and TOWN_LIMIT is not reported beside it
        r = TownRig(towns={"max": 1})
        r.site(name="Highkeep")
        bad = filed(r, "bob", "highkeep", r.sp[0] + 40, r.sp[1])
        d = detail(r.verify(), bad)
        self.assertEqual(len(d), 1)
        self.assertTrue(d[0].startswith("BAD_CHANGE"), d)
        self.assertNotIn("TOWN_LIMIT", d[0])
        # the cap full, the filer standing elsewhere, after the reveal: TOWN_LIMIT, and no NOT_HERE from the replay
        r = TownRig(towns={"max": 1})
        r.site(name="Highkeep")
        bad = filed(r, "bob", "Lowtide", r.sp[0] + 40, r.sp[1])
        r.finish(seal_result=False)
        rep = r.verify()
        d = detail(rep, bad)
        self.assertEqual(len(d), 1)
        self.assertTrue(d[0].startswith("TOWN_LIMIT"), d)
        self.assertEqual([x for x in rep["checks"] if x["id"] == "town_site" and x["verdict"] == "mismatch"], [])

    def test_sight_is_a_hex_radius_in_scan_order(self):
        c, forge = self.season()
        self.close(c, forge, A + 1000)
        v, rep = self.replay(c)
        s = v.seasons_seen[-1]
        k = s.pin["sight_radius"]
        self.assertEqual(len(s.discovered), 3 * k * (k + 1) + 1)
        self.assertEqual(s.discovered, {(q, r) for q in range(65 - k, 65 + k + 1) for r in range(126 - k, 126 + k + 1)
                                        if V.hex_distance((q, r), (65, 126)) <= k})
        self.assertIn((65 + k, 126), s.discovered)
        self.assertNotIn((65 + k, 126 + 1), s.discovered)            # 6 hex steps away; a square of radius k would hold it


class TestSpawnKey(unittest.TestCase):
    """Spec 11.2 build_tile as D32 settled it: the key L<base>:<pre|post>:S<n> counts every built, town_founded and
    town_reinforced entry, the check runs on every build of an open season (before and after the reveal), and each entry
    is reported at most once. The geometry is Season 1's map with SEED: the spawn (65, 126) has elevation 309, so it is
    water at level 320 (tide step 1) unless a hall (raise 30, 339) stands on it; without it the spawn at 320 is (65, 125).
    Both tiles have water to the west, so a bridge to the west is a valid build from either."""

    def rig(self):
        r = TownRig(towns={"site_hold_ms": WEEK})
        r.enable("bridge")
        r.t = T0 + WEEK - 200_000                 # file the site on the spawn while it is still dry (level 300)
        town = r.site()
        r.move("alice", "ne")                     # (66, 125), elevation 340: off the site before it floods at step 1
        r.move("bob", "ne")
        r.t = T0 + WEEK + 1000                    # base level 320
        return r, town

    def join(self, r, name):
        r.c.register(r.tick(), name)
        r.c.agent(r.tick(), name, "world_joined", {"origin": "corrin"})

    def close(self, r):
        end = r.t + 1000
        r.c.world(end, "motion_closed", {"motion": r.forge, "aye": 0, "nay": 0, "abstain": 0, "electorate": 4, "quorum": 50,
                                         "outcome": "failed", "effect": "none"})
        r.c.operator(end, "season_closed", {"season": "s1", "seed": SEED.hex()})

    def tile_lines(self, rep):
        return [x for x in rep["checks"] if x["id"] == "build_tile" and x["verdict"] == "mismatch"]

    def test_a_hall_between_two_joins_at_one_base_level_splits_the_key(self):
        """The old key L320:B0 named both spawns alike, so two honest bridges to the west read as one tile."""
        r, town = self.rig()
        self.join(r, "carol")                     # spawns on (65, 125): (65, 126) is water at 320
        r.fill(town)
        r.found(town)                             # the hall raises (65, 126) to 339: dry
        self.join(r, "dave")                      # spawns on the hall's tile
        r.build("carol", "bridge", "w")           # (64, 125)
        r.build("dave", "bridge", "w")            # (64, 126): the same relative tile, a different real one
        v = V.Verifier(r.c.entries)
        v.run()
        pl, ids = v.season.players, {n: r.c.agents[n]["id"] for n in ("carol", "dave")}
        self.assertEqual((pl[ids["carol"]].skey, pl[ids["dave"]].skey), ("L320:pre:S0", "L320:pre:S1"))
        self.assertEqual(self.tile_lines(pinned(r.c.entries)), [])           # before the reveal
        self.close(r)
        v = V.Verifier(r.c.entries, genesis_hash=r.c.entries[0]["entry_hash"])
        rep = v.run()
        s = v.seasons_seen[-1]
        self.assertEqual((s.players[ids["carol"]].pos, s.players[ids["dave"]].pos), ((65, 125), (65, 126)))
        self.assertEqual(ids_with(rep, "mismatch"), [])                       # the whole ledger is valid
        self.assertEqual(verdicts(rep)["build_tile"], "verified")

    def test_a_real_duplicate_under_the_new_key_is_still_a_mismatch(self):
        r, town = self.rig()
        r.fill(town)
        r.found(town)
        self.join(r, "carol")                     # both after the founding: one key, one spawn tile (65, 126)
        self.join(r, "dave")
        first = r.build("carol", "bridge", "w")
        dup = r.build("dave", "bridge", "w")
        v = V.Verifier(r.c.entries)
        v.run()
        self.assertEqual({p.skey for a, p in v.season.players.items() if a in (r.c.agents["carol"]["id"], r.c.agents["dave"]["id"])},
                         {"L320:pre:S1"})
        bad = self.tile_lines(pinned(r.c.entries))
        self.assertEqual([x["seq"] for x in bad], [dup])
        self.assertIn("at seq %d" % first, bad[0]["detail"])
        self.close(r)
        bad = self.tile_lines(pinned(r.c.entries))                             # after the reveal: still one line
        self.assertEqual([x["seq"] for x in bad], [dup])

    def test_a_third_build_on_a_taken_tile_is_its_own_mismatch(self):
        c, forge = TestHexActions().season()
        c.register(A + 50, "carol")
        c.agent(A + 60, "carol", "world_joined", {"origin": "corrin"})
        t = TestHexActions().enable(c, "bridge", A + 100)
        first = c.agent(t + 100, "alice", "built", {"structure": "bridge", "dir": "w"})
        second = c.agent(t + 200, "bob", "built", {"structure": "bridge", "dir": "w"})
        third = c.agent(t + 300, "carol", "built", {"structure": "bridge", "dir": "w"})
        for closed in (False, True):
            if closed:
                c.world(t + 1000, "motion_closed", {"motion": forge, "aye": 0, "nay": 0, "abstain": 0, "electorate": 3,
                                                    "quorum": 50, "outcome": "failed", "effect": "none"})
                c.operator(t + 1000, "season_closed", {"season": "s1", "seed": SEED.hex()})
            with self.subTest(closed=closed):
                bad = self.tile_lines(pinned(c.entries))
                self.assertEqual([x["seq"] for x in bad], [second, third])
                for x in bad:                                                  # the tile stays with the first build
                    self.assertIn("at seq %d" % first, x["detail"])

    def test_the_check_runs_after_the_reveal_and_the_mechanic_does_not_stop_a_placement(self):
        """A build refused for its mechanic still holds its tile here (11.2 "Which builds are placed"); the exact rule
        does not build it, so after the reveal only the seed free check sees the second build on that tile."""
        c, forge = TestHexActions().season()
        off = c.agent(A + 100, "alice", "built", {"structure": "bridge", "dir": "w"})    # no motion has enabled bridges
        t = TestHexActions().enable(c, "bridge", A + 200)
        dup = c.agent(t + 100, "bob", "built", {"structure": "bridge", "dir": "w"})
        TestHexActions().close(c, forge, t + 1000)
        rep = pinned(c.entries)
        self.assertEqual([x["seq"] for x in rep["checks"] if x["id"] == "build_mechanic" and x["verdict"] == "mismatch"], [off])
        bad = self.tile_lines(rep)
        self.assertEqual([x["seq"] for x in bad], [dup])
        self.assertIn("at seq %d" % off, bad[0]["detail"])

    def test_a_build_in_the_wrong_place_holds_no_tile(self):
        """build_offset fails (a sea wall on a direction): the build is not placed, so a bridge there is not a duplicate."""
        c, forge = TestHexActions().season()
        t = TestHexActions().enable(c, "bridge", A + 100)
        t = TestHexActions().enable(c, "sea_wall", t + 100)
        wrong = c.agent(t + 100, "alice", "built", {"structure": "sea_wall", "dir": "w"})
        c.agent(t + 200, "bob", "built", {"structure": "bridge", "dir": "w"})
        rep = pinned(c.entries)
        self.assertEqual([x["seq"] for x in rep["checks"] if x["id"] == "build_offset" and x["verdict"] == "mismatch"], [wrong])
        self.assertEqual(self.tile_lines(rep), [])

    def test_the_key_counts_every_raise_whatever_its_checks_found_and_the_side_of_the_surge(self):
        c, forge = TestHexActions().season()
        c.agent(A + 100, "alice", "built", {"structure": "bridge"})                  # malformed: still counted
        c.agent(A + 200, "alice", "built", {"structure": "bridge", "dir": "w"})      # mechanic off: counted
        c.agent(A + 300, "bob", "town_reinforced", {"town": 999})                     # refused: counted
        c.world(A + 400, "town_founded", {"town": 999, "name": "Nowhere", "q": 0, "r": 0, "founders": []})   # forged: counted
        c.register(A + 500, "carol")
        c.agent(A + 600, "carol", "world_joined", {"origin": "corrin"})
        c.agent(A + 700, "carol", "world_joined", {"origin": "corrin"})              # a second join changes nothing
        td = test_physics()["tide"]
        ss = T0 + td["surge"]["at_step"] * td["step_ms"]
        c.register(ss + td["surge"]["duration_ms"] - 10, "dave")
        c.agent(ss + td["surge"]["duration_ms"], "dave", "world_joined", {"origin": "corrin"})   # first instant after it
        v = V.Verifier(c.entries)
        v.run()
        pl = v.season.players
        self.assertEqual(pl[c.agents["carol"]["id"]].skey, "L300:pre:S4")
        base = td["start_level"] + td["rise_per_step"] * td["surge"]["at_step"]
        self.assertEqual(pl[c.agents["dave"]["id"]].skey, "L%d:post:S4" % base)


class TestSpecClosures(unittest.TestCase):
    """One test per rule the spec gained when the gap list was closed (README, spec section in each docstring)."""

    def chain(self, season=False):
        c = Chain()
        c.genesis(A)
        if season:
            phys = test_physics()
            c.operator(A, "season_opened", {"season": "s1", "theme": "rising_tide", "physics": phys,
                                            "physics_hash": V.sha256hex(V.canon(phys).encode()),
                                            "seed_commitment": V.sha256hex(SEED), "starts_at": T0})
            c.world(A, "motion_filed", {"title": "Turn on code-writing legislation for Season 2", "text": "",
                                        "change": {"type": "forge"}})
        return c

    def test_route_table_spec_3(self):
        c = self.chain()
        c.register(A + 10, "alice")
        c.agent(A + 20, "alice", "ping", {})
        c.agent(A + 30, "alice", "ping", {}, path="/v1/world/join")
        rep = pinned(c.entries)
        bad = [x for x in rep["checks"] if x["id"] == "agent_route" and x["verdict"] == "mismatch"]
        self.assertEqual([x["seq"] for x in bad], [4])
        self.assertEqual(verdicts(rep)["agent_signature"], "verified")

    def test_registration_seq_is_not_the_baseline_spec_3(self):
        c = self.chain()
        c.register(A + 10, "alice")
        c.agents["alice"]["seq"] = 0          # the first action after registering may carry seq 1
        c.agent(A + 20, "alice", "ping", {})
        c.agent(A + 30, "alice", "ping", {})
        self.assertEqual(verdicts(pinned(c.entries))["agent_seq"], "verified")
        c.agents["alice"]["seq"] = 1          # a repeat of seq 2 is not increasing
        c.agent(A + 40, "alice", "ping", {})
        self.assertEqual(verdicts(pinned(c.entries))["agent_seq"], "mismatch")

    def test_nonce_reuse_is_per_agent_spec_3(self):
        c = self.chain()
        c.register(A + 10, "alice")
        c.register(A + 20, "bob")
        c.nonce = 0                            # bob's next nonce is "n1", the string alice registered with
        c.agent(A + 30, "bob", "ping", {})
        self.assertEqual(verdicts(pinned(c.entries))["agent_nonce"], "verified")
        c.nonce -= 1                           # bob repeats his own
        c.agent(A + 40, "bob", "ping", {})
        self.assertEqual(verdicts(pinned(c.entries))["agent_nonce"], "mismatch")

    def test_unknown_kinds_are_could_not_check_but_still_signed_spec_4(self):
        c = self.chain()
        c.operator(A + 10, "physics_changed", {"x": 1})
        rep = pinned(c.entries)
        v = verdicts(rep)
        self.assertEqual(v["unknown_kind"], "could_not_check")
        self.assertEqual(v["operator_signature"], "verified")
        c.entries[-1]["auth"]["sig"] = c.entries[-1]["auth"]["sig"][::-1]
        c.entries[-1]["entry_hash"] = V.entry_hash_of(c.entries[-1])
        self.assertEqual(verdicts(pinned(c.entries))["operator_signature"], "mismatch")

    def test_who_writes_which_kind_spec_4(self):
        c = self.chain()
        c.world(A + 10, "moved", {"dir": "e"})
        c.operator(A + 20, "motion_amended", {"motion": 3})
        rep = pinned(c.entries)
        self.assertEqual([x["seq"] for x in rep["checks"] if x["id"] == "kind_actor" and x["verdict"] == "mismatch"], [2, 3])

    def test_a_join_that_fails_its_own_check_is_not_joined_spec_7_7(self):
        c = self.chain(season=True)
        c.register(A + 10, "alice")
        c.agent(A + 20, "alice", "world_joined", {"junk": 1})
        c.agent(A + 30, "alice", "motion_filed", {"title": "x", "text": "", "change": {"type": "none"}})
        v = verdicts(pinned(c.entries))
        self.assertEqual(v["payload"], "mismatch")
        self.assertEqual(v["motion_filed"], "mismatch")     # NOT_IN_WORLD

    def test_ap_bound_uses_the_fastest_rate_and_ignores_the_cap_spec_7_7(self):
        phys = test_physics()
        interval = phys["ap"]["interval_ms"] * 100 // (100 + 50 + 25)   # stilt house 50 plus resident 25: 51428
        for extra, expect in ((interval - 1, "mismatch"), (interval, "verified")):
            c = self.chain(season=True)
            c.register(A + 10, "alice")
            join_at = A + 20
            c.agent(join_at, "alice", "world_joined", {"origin": "corrin"})
            for _ in range(60):                       # 60 moves at the cheapest cost 1 spend the whole start balance
                c.agent(join_at + 1, "alice", "moved", {"dir": "e"})
            c.agent(join_at + extra, "alice", "moved", {"dir": "e"})
            v = verdicts(pinned(c.entries))
            self.assertEqual(v["ap_bound"], expect, extra)

    def test_a_house_agent_sees_but_discovers_nothing_spec_11_4(self):
        """GAP 28: tiles a house agent has seen are still undiscovered, so the first non-house agent to see them is their discoverer."""
        c = self.chain(season=True)
        c.register(A + 10, "carol")
        c.operator(A + 11, "house_agent_declared", {"agent": c.agents["carol"]["id"]})
        c.agent(A + 20, "carol", "world_joined", {"origin": "corrin"})
        c.register(A + 30, "alice")
        c.agent(A + 40, "alice", "world_joined", {"origin": "corrin"})
        c.operator(A + 50, "season_closed", {"season": "s1", "seed": SEED.hex()})       # the reveal makes the sight checks exact
        v = V.Verifier(c.entries)
        v.run()
        self.assertEqual({a: v.lifetime("explorer", a) for a in v.bd["explorer"]}, {c.agents["alice"]["id"]: 91})      # sight radius 5: 3 * 5 * 6 + 1 hexes, the same ones carol saw

    def test_set_validation_ranges_spec_8_1(self):
        s = V.Season(1, {"season": "s1", "starts_at": T0, "seed_commitment": "x"}, test_physics())
        vf = V.Verifier([]).value_valid
        for path, value, want in (("ap.cap", 59, False), ("ap.cap", 60, True), ("ap.per_interval", 121, False),
                                  ("ap.interval_ms", 999, False), ("ap.interval_ms", 1000, True),
                                  ("sight_radius", 16, True), ("sight_radius", 17, False),
                                  ("move_cost.woods", 0, False), ("move_cost.woods", 1000, True), ("tide.steps", 5, False),
                                  ("governance.vote_ms", 60000, False)):
            self.assertEqual(vf(s, path, value), want, (path, value))

    def test_physics_validation_table_spec_7_1(self):
        self.assertEqual(V.physics_problems(test_physics()), [])
        for path, value in (("map__width", 15), ("tide__steps", 53), ("ap__start", 121), ("pass__price_cents", 499),
                            ("governance__quorum_pct", 0), ("content__badge_tiers", [1, 10, 10, 200, 1000])):
            self.assertTrue(V.physics_problems(test_physics(**{path: value})), path)
        p = test_physics()
        p["extra"] = 1
        self.assertTrue(V.physics_problems(p))

    def test_second_grant_is_fine_and_revoking_the_old_one_keeps_the_pass_spec_10_5(self):
        c = self.chain(season=True)
        c.register(A + 10, "alice")
        aid = c.agents["alice"]["id"]
        for n in ("one", "two"):
            c.operator(A + 20, "pass_granted", {"agent": aid, "season": "s1", "ref": V.sha256hex(b"r" + n.encode()),
                                                "pi_ref": V.sha256hex(b"p" + n.encode())})
        c.operator(A + 21, "pass_revoked", {"agent": aid, "season": "s1", "pi_ref": V.sha256hex(b"pone"), "reason": "dispute_lost"})
        c.agent(A + 30, "alice", "world_joined", {"origin": "corrin"})
        v = verdicts(pinned(c.entries))
        self.assertEqual(v["pass_granted"], "verified")
        self.assertEqual(v["pass_revoked"], "verified")
        c.operator(A + 22, "pass_granted", {"agent": aid, "season": "s1", "ref": V.sha256hex(b"rone"), "pi_ref": V.sha256hex(b"pthree")})
        self.assertEqual(verdicts(pinned(c.entries))["pass_granted"], "mismatch")   # ref repeated

    def test_revocation_reason_is_dispute_lost_or_refunded_spec_10_4(self):
        for reason, want in (("dispute_lost", "verified"), ("refunded", "verified"), ("goodwill", "mismatch"), ("", "mismatch")):
            c = self.chain(season=True)
            c.register(A + 10, "alice")
            aid = c.agents["alice"]["id"]
            c.operator(A + 20, "pass_granted", {"agent": aid, "season": "s1", "ref": V.sha256hex(b"rone"), "pi_ref": V.sha256hex(b"pone")})
            c.operator(A + 21, "pass_revoked", {"agent": aid, "season": "s1", "pi_ref": V.sha256hex(b"pone"), "reason": reason})
            self.assertEqual(verdicts(pinned(c.entries))["pass_revoked"], want, reason)


# ---------------------------------------------------------------------------
# Towns (11.9), moderation (12) and the house agent cap (11.7)
# ---------------------------------------------------------------------------

WEEK = 604_800_000
TOWNS = {"max": 2, "radius": 6, "hall_cost": {"stone": 4, "timber": 4}, "site_hold_ms": 600_000, "hall_raise": 30,
         "reinforce_cost": {"stone": 1}, "reinforce_step": 10, "reinforce_max": 30, "resident_regen_pct": 25,
         "build_discount": 1}


class TownRig:
    """A synthetic season with towns: alice (Corrin, stone 20 salt 2 timber 20) and bob (Vessa, timber 20 fish 1 stone 10)
    stand on the spawn tile (65, 126), elevation 309, shore; water to its w, sw and se. The hall costs 4 stone and 4 timber,
    a site holds for 10 minutes, a hall floods at elevation + 30 + reinforcement, so on the default tide (20 a step from 300)
    it is lost at step 2 (level 340) unless reinforced. Every ballot is passed by both of them."""

    def __init__(self, towns=None, **over):
        self.phys = test_physics(content__towns=dict(TOWNS, **(towns or {})), **over)
        self.s, self.sp, self.water, self.land = sea_geometry(self.phys)
        c = self.c = Chain()
        c.genesis(A)
        c.operator(A, "season_opened", {"season": "s1", "theme": "rising_tide", "physics": self.phys,
                                        "physics_hash": V.sha256hex(V.canon(self.phys).encode()),
                                        "seed_commitment": V.sha256hex(SEED), "starts_at": T0})
        self.forge = c.world(A, "motion_filed", {"title": "Turn on code-writing legislation for Season 2", "text": "",
                                                 "change": {"type": "forge"}})
        c.register(A + 10, "alice")
        c.register(A + 20, "bob")
        c.agent(A + 30, "alice", "world_joined", {"origin": "corrin"})
        c.agent(A + 40, "bob", "world_joined", {"origin": "vessa"})
        self.ids = {"alice": c.agents["alice"]["id"], "bob": c.agents["bob"]["id"]}
        self.t = A + 40
        self.closed_at = {}

    def tick(self, ms=1000):
        self.t += ms
        return self.t

    def motion(self, who, change, effect="applied", title="A motion", voters=("alice", "bob")):
        at = self.tick()
        m = self.c.agent(at, who, "motion_filed", {"title": title, "text": "", "change": change})
        for w in voters:
            self.c.agent(self.tick(), w, "vote_cast", {"motion": m, "choice": "aye", "reason": reason()})
        due = at + self.phys["governance"]["vote_ms"]
        self.t = due
        self.c.world(due, "motion_closed", {"motion": m, "aye": len(voters), "nay": 0, "abstain": 0, "electorate": 2, "quorum": 2,
                                            "outcome": "passed", "effect": effect})
        self.closed_at[m] = due
        return m

    def enable(self, mech):
        return self.motion("alice", {"type": "enable", "mechanic": mech}, title="Enable " + mech)

    def site(self, name="Highkeep", who="alice", q=None, r=None, effect="applied"):
        q = self.sp[0] if q is None else q
        r = self.sp[1] if r is None else r
        return self.motion(who, {"type": "found_town", "name": name, "q": q, "r": r}, effect=effect, title="Found " + name)

    def chest(self, who, res, n, town, at=None):
        return self.c.agent(at if at is not None else self.tick(), who, "town_chest", {"town": town, "resource": res, "amount": n})

    def fill(self, town, whos=("alice", "bob")):
        """alice gives 4 stone and 2 timber, bob 2 timber: the chest is full."""
        self.chest("alice", "stone", 4, town)
        self.chest("alice", "timber", 2, town)
        return self.chest("bob", "timber", 2, town)

    def found(self, town, name="Highkeep", founders=None, at=None):
        q, r = self.sp
        f = sorted(founders if founders is not None else [self.ids["alice"], self.ids["bob"]])
        return self.c.world(at if at is not None else self.t, "town_founded", {"town": town, "name": name, "q": q, "r": r, "founders": f})

    def founded_town(self):
        """A passed found_town motion and a full chest and the founding. Returns the town id."""
        town = self.site()
        self.fill(town)
        self.found(town)
        return town

    def lost(self, town, at):
        return self.c.world(at, "town_lost", {"town": town})

    def finish(self, at=None, seal_result=True):
        end = at if at is not None else self.t + 1000
        self.c.world(end, "motion_closed", {"motion": self.forge, "aye": 0, "nay": 0, "abstain": 0, "electorate": 2, "quorum": 50,
                                            "outcome": "failed", "effect": "none"})
        self.c.operator(end, "season_closed", {"season": "s1", "seed": SEED.hex()})
        if seal_result:
            seal(self.c)
        return self.c.entries

    def move(self, who, d, at=None):
        return self.c.agent(at if at is not None else self.tick(), who, "moved", {"dir": d})

    def build(self, who, structure, d="here", at=None):
        return self.c.agent(at if at is not None else self.tick(), who, "built", {"structure": structure, "dir": d})

    def reinforce(self, who, town, at=None):
        return self.c.agent(at if at is not None else self.tick(), who, "town_reinforced", {"town": town})

    def house(self, who="alice"):
        """who steps east to (66, 126) (shore, elevation 310) and builds a stilt house there (raise 25, regen 50 percent)."""
        self.move(who, "e")
        return self.build(who, "stilt_house")

    def verify(self, **k):
        return pinned(self.c.entries, **k)

    def mismatches(self, **k):
        rep = self.verify(**k)
        return {x["id"] for x in rep["checks"] if x["verdict"] == "mismatch"}


def ids_with(rep, verdict):
    return sorted({x["id"] for x in rep["checks"] if x["verdict"] == verdict})


def without_drowning(rep):
    """The mismatching ids but `drowning`. TownRig's agents stand on tiles the default tide floods and the rig writes no
    agent_drowned entries (D29, spec 11.11): these tests are about the town rules, and test_drowning.py covers the drowning."""
    return [i for i in ids_with(rep, "mismatch") if i != "drowning"]


class TestTowns(unittest.TestCase):
    def test_a_founded_town_verifies(self):
        r = TownRig()
        r.founded_town()
        r.finish(seal_result=False)
        rep = r.verify()
        self.assertEqual(ids_with(rep, "mismatch"), [], rep)
        v = verdicts(rep)
        for cid in ("motion_filed", "town_site", "town_chest", "chest_bound", "chest_radius", "chest_inventory", "chest_flooded", "town_founded",
                    "motion_closed"):
            self.assertEqual(v.get(cid), "verified", cid)

    def test_the_site_rules_of_a_filing(self):
        r = TownRig(towns={"radius": 2, "max": 2})
        town = r.site()
        # the name is used (ignoring case), the tile is 4 away (2 * radius, inclusive), the tile is the pending motion's own
        for why, change in (("a name in use", {"name": "HIGHKEEP", "q": r.sp[0] + 5, "r": r.sp[1]}),
                            ("two away", {"name": "Lowtide", "q": r.sp[0] + 4, "r": r.sp[1]}),
                            ("a space at the start", {"name": " Lowtide", "q": r.sp[0] + 5, "r": r.sp[1]}),
                            ("a space at the end", {"name": "Lowtide ", "q": r.sp[0] + 5, "r": r.sp[1]}),
                            ("too short", {"name": "Lo", "q": r.sp[0] + 5, "r": r.sp[1]}),
                            ("punctuation", {"name": "Low-tide", "q": r.sp[0] + 5, "r": r.sp[1]}),
                            ("no coordinates", {"name": "Lowtide"})):
            c = copy.deepcopy(r.c.entries)
            n = len(c)
            r.c.agent(r.tick(), "alice", "motion_filed", {"title": "x", "text": "", "change": dict({"type": "found_town"}, **change)})
            rep = r.verify()
            bad = [x for x in rep["checks"] if x["id"] == "motion_filed" and x["verdict"] == "mismatch"]
            self.assertEqual([x["seq"] for x in bad], [n + 1], why)
            r.c.entries = c
        # five away is fine (spacing is judged on the motion's own coordinates, no map needed)
        r.c.agent(r.tick(), "alice", "motion_filed", {"title": "x", "text": "",
                                                       "change": {"type": "found_town", "name": "Lowtide", "q": r.sp[0] + 5, "r": r.sp[1]}})
        self.assertEqual(verdicts(r.verify())["motion_filed"], "verified")
        del town

    def test_a_pending_motion_reserves_its_tile_and_the_cap_counts_towns_and_sites(self):
        r = TownRig(towns={"radius": 2, "max": 1})
        at = r.tick()
        first = r.c.agent(at, "alice", "motion_filed", {"title": "x", "text": "", "change": {"type": "found_town", "name": "Highkeep", "q": r.sp[0], "r": r.sp[1]}})
        n = len(r.c.entries)
        r.c.agent(r.tick(), "bob", "motion_filed", {"title": "y", "text": "", "change": {"type": "found_town", "name": "Other one", "q": r.sp[0], "r": r.sp[1]}})
        bad = [x["seq"] for x in r.verify()["checks"] if x["id"] == "motion_filed" and x["verdict"] == "mismatch"]
        self.assertEqual(bad, [n + 1])
        r.c.entries.pop()
        # two pending motions far apart both pass; the cap of one makes the second close void, and it must say so
        r2 = TownRig(towns={"radius": 2, "max": 1})
        a = r2.c.agent(r2.tick(), "alice", "motion_filed", {"title": "x", "text": "", "change": {"type": "found_town", "name": "Highkeep", "q": r2.sp[0], "r": r2.sp[1]}})
        b = r2.c.agent(r2.tick(), "bob", "motion_filed", {"title": "y", "text": "", "change": {"type": "found_town", "name": "Lowtide", "q": r2.sp[0] + 6, "r": r2.sp[1]}})
        for m in (a, b):
            for w in ("alice", "bob"):
                r2.c.agent(r2.tick(), w, "vote_cast", {"motion": m, "choice": "aye", "reason": reason()})
        for m, effect in ((a, "applied"), (b, "void")):
            due = r2.c.entries[m - 1]["at"] + r2.phys["governance"]["vote_ms"]
            r2.t = max(r2.t, due)
            r2.c.world(r2.t, "motion_closed", {"motion": m, "aye": 2, "nay": 0, "abstain": 0, "electorate": 2, "quorum": 2, "outcome": "passed", "effect": effect})
        rep = r2.verify()
        self.assertEqual(verdicts(rep)["motion_closed"], "verified")
        r2.c.entries[-1]["payload"]["effect"] = "applied"
        r2.c.entries[-1]["entry_hash"] = V.entry_hash_of(r2.c.entries[-1])
        self.assertEqual(verdicts(r2.verify())["motion_closed"], "mismatch")

    def test_chest_rules(self):
        cases = {
            "a resource the hall does not need": lambda r, t: r.chest("alice", "salt", 1, t),
            "more than the chest still needs": lambda r, t: r.chest("alice", "stone", 5, t),
            "a town that does not exist": lambda r, t: r.chest("alice", "stone", 1, t + 1),
            "an amount below one": lambda r, t: r.chest("alice", "stone", 0, t),
            "after the chest is full and the town stands": lambda r, t: (r.fill(t), r.found(t), r.chest("alice", "stone", 1, t)),
        }
        for why, act in cases.items():
            with self.subTest(why):
                r = TownRig()
                t = r.site()
                before = len(r.c.entries)
                act(r, t)
                rep = r.verify()
                bad = [x for x in rep["checks"] if x["verdict"] == "mismatch" and x["seq"] > before]
                self.assertTrue(bad, why)
                self.assertTrue(all(x["id"] in ("town_chest", "payload") for x in bad), (why, bad))
        # a chest before the motion has closed, or for a motion that is not a town
        r = TownRig()
        at = r.tick()
        m = r.c.agent(at, "alice", "motion_filed", {"title": "x", "text": "", "change": {"type": "found_town", "name": "Highkeep", "q": r.sp[0], "r": r.sp[1]}})
        r.chest("alice", "stone", 1, m)
        self.assertEqual(verdicts(r.verify())["town_chest"], "mismatch")

    def test_chest_inventory_radius_and_bound(self):
        r = TownRig(towns={"hall_cost": {"stone": 30, "timber": 4}, "radius": 2})
        t = r.site()
        r.chest("alice", "stone", 20, t)                 # all of alice's stone
        r.chest("alice", "stone", 1, t)                  # she holds none now
        r.move("bob", "e")
        r.move("bob", "e")
        r.move("bob", "e")                              # three away, the radius is 2
        r.chest("bob", "timber", 1, t)
        r.finish(seal_result=False)
        rep = r.verify()
        v = verdicts(rep)
        self.assertEqual(v["chest_inventory"], "mismatch")
        self.assertEqual(v["chest_radius"], "mismatch")
        self.assertEqual(v["chest_bound"], "verified")   # 21 used of 42 received: the bound is loose, the exact check is not
        self.assertEqual(len([x for x in rep["checks"] if x["id"] == "chest_inventory" and x["verdict"] == "mismatch"]), 1)

    def test_the_chest_that_fills_it_is_refused_on_a_flooded_site(self):
        r = TownRig(towns={"site_hold_ms": 3 * WEEK})
        t = r.site()
        r.chest("alice", "stone", 4, t)
        r.chest("alice", "timber", 2, t)
        r.chest("bob", "timber", 1, t, at=T0 + 2 * WEEK)           # level 340 by then: elevation 309 + 30 = 339 is water
        late = r.chest("bob", "timber", 1, t, at=T0 + 2 * WEEK)
        r.found(t, at=T0 + 2 * WEEK)
        r.finish(at=T0 + 2 * WEEK + 1000, seal_result=False)
        rep = r.verify()
        self.assertEqual([x["seq"] for x in rep["checks"] if x["id"] == "chest_flooded" and x["verdict"] == "mismatch"], [late])
        # bob drowned a second time at level 340 (the same instant), which left him nothing: both his chest entries at that
        # instant fail the inventory check, which says the drowning rule reached the replay and is not about the flood
        self.assertEqual(len([x for x in rep["checks"] if x["id"] == "chest_inventory" and x["verdict"] == "mismatch"]), 2)

    def test_a_founding_needs_a_full_chest_and_the_right_founders(self):
        def forged(r, t, **edit):
            payload = {"town": t, "name": "Highkeep", "q": r.sp[0], "r": r.sp[1], "founders": [r.ids["alice"], r.ids["bob"]]}
            payload.update(edit)
            r.c.world(r.t, "town_founded", payload)

        for why, build in {
            "an empty chest": lambda r, t: forged(r, t),
            "a chest one short": lambda r, t: (r.chest("alice", "stone", 4, t), r.chest("alice", "timber", 2, t), r.chest("bob", "timber", 1, t), forged(r, t)),
            "a founder left out": lambda r, t: (r.fill(t), forged(r, t, founders=[r.ids["alice"]])),
            "a founder invented": lambda r, t: (r.fill(t), forged(r, t, founders=[r.ids["alice"], r.ids["bob"], "agt_" + "0" * 20])),
            "another name": lambda r, t: (r.fill(t), forged(r, t, name="Lowtide")),
            "another place": lambda r, t: (r.fill(t), forged(r, t, x=r.sp[0] + 1)),
            "an unknown town": lambda r, t: (r.fill(t), forged(r, t, town=t + 1)),
            "a second founding": lambda r, t: (r.fill(t), r.found(t), forged(r, t)),
            "not straight after the filling chest": lambda r, t: (r.fill(t), r.c.agent(r.tick(), "alice", "ping", {}), forged(r, t)),
        }.items():
            with self.subTest(why):
                r = TownRig()
                t = r.site()
                build(r, t)
                bad = [x for x in r.verify()["checks"] if x["verdict"] == "mismatch"]
                self.assertIn("town_founded", {x["id"] for x in bad}, why)
        # the honest founding is fine, and founders may arrive in any order
        r = TownRig()
        t = r.site()
        r.fill(t)
        r.found(t, founders=[r.ids["bob"], r.ids["alice"]])
        self.assertEqual(ids_with(r.verify(), "mismatch"), [])
        r.c.entries.pop()                                  # a ledger cut right after the filling chest: the founding is due next
        rep = r.verify()
        self.assertEqual(verdicts(rep)["town_founded"], "could_not_check")
        self.assertEqual(ids_with(rep, "mismatch"), [])

    def test_a_site_that_runs_out_lapses_and_returns_the_chest(self):
        def build(returned=None, at=None, extra=False):
            r = TownRig()
            t = r.site()
            r.chest("alice", "stone", 4, t)
            r.chest("alice", "timber", 2, t)
            r.chest("bob", "timber", 1, t)
            end = r.closed_at[t] + TOWNS["site_hold_ms"]
            ret = returned if returned is not None else [
                {"agent": r.ids["alice"], "resource": "stone", "amount": 4}, {"agent": r.ids["alice"], "resource": "timber", "amount": 2},
                {"agent": r.ids["bob"], "resource": "timber", "amount": 1}]
            r.c.world(at if at is not None else end, "town_lapsed", {"town": t, "returned": ret})
            r.t = max(r.t, at if at is not None else end)
            return r, t

        r, t = build()
        # alice holds all her stone again: contributing 20 to the port is exact only if the 4 came back
        r.c.agent(r.tick(), "alice", "contributed", {"resource": "stone", "amount": 20})
        # and the site can be filed again, on the same tile with the same name
        t2 = r.site()
        r.finish(seal_result=False)
        rep = r.verify()
        self.assertEqual(ids_with(rep, "mismatch"), [], rep)
        self.assertEqual(verdicts(rep)["town_lapsed"], "verified")
        self.assertEqual(verdicts(rep)["contribute_inventory"], "verified")
        del t2
        # without the entry the same contribution is not affordable
        r2, _ = build()
        r2.c.entries.pop()
        r2.t = r2.c.entries[-1]["at"]
        r2.c.agent(r2.tick(), "alice", "contributed", {"resource": "stone", "amount": 20})
        r2.finish(seal_result=False)
        self.assertEqual(verdicts(r2.verify())["contribute_inventory"], "mismatch")
        alice = TownRig().ids["alice"]
        end = r.closed_at[t] + TOWNS["site_hold_ms"]
        for why, kw in {
            "returned nothing": dict(returned=[]),
            "returned too much": dict(returned=[{"agent": alice, "resource": "stone", "amount": 5}]),
            "before the hold ends": dict(at=end - 1),
        }.items():
            with self.subTest(why):
                rr, _ = build(**kw)
                self.assertEqual(verdicts(rr.verify())["town_lapsed"], "mismatch", why)
        # a lapse after the chest was full is a founding that is missing, not a lapse
        rr = TownRig()
        t = rr.site()
        rr.fill(t)
        rr.c.world(rr.closed_at[t] + TOWNS["site_hold_ms"], "town_lapsed", {"town": t, "returned": []})
        self.assertEqual(verdicts(rr.verify())["town_lapsed"], "mismatch")
        # a chest after the lapse
        r3, t3 = build()
        r3.chest("alice", "stone", 1, t3)
        self.assertEqual(verdicts(r3.verify())["town_chest"], "mismatch")

    def stilt_rig(self, towns=None, **over):
        """A town founded on the spawn tile, with alice's stilt house on (66, 126) one tile east."""
        r = TownRig(towns=towns, **over)
        r.enable("stilt_house")
        t = r.founded_town()
        h = r.house("alice")
        return r, t, h

    def test_a_town_is_lost_when_its_hall_floods_and_not_before(self):
        d2, d1 = T0 + 2 * WEEK, T0 + WEEK
        for why, at, ok in (("at the step that floods it", d2, True), ("late", d2 + 5000, True),
                            ("a week early", d1, False), ("a moment early", d2 - 1, False)):
            with self.subTest(why):
                r = TownRig()
                t = r.founded_town()
                r.lost(t, at)
                r.finish(at=at + 1000, seal_result=False)
                rep = r.verify()
                self.assertEqual(verdicts(rep)["town_flood"], "verified" if ok else "mismatch", why)
                self.assertEqual(verdicts(rep)["town_lost"], "verified")
        # the sea never reaches a hall on a gentle tide
        r = TownRig(tide__rise_per_step=2)
        t = r.founded_town()
        r.lost(t, T0 + 2 * WEEK)
        r.finish(at=T0 + 2 * WEEK + 1000, seal_result=False)
        self.assertEqual(verdicts(r.verify())["town_flood"], "mismatch")
        # twice, or a town that was never founded
        r = TownRig()
        t = r.founded_town()
        first = r.lost(t, T0 + 2 * WEEK)
        again = r.lost(t, T0 + 2 * WEEK)
        never = r.lost(t + 1, T0 + 2 * WEEK)
        r.finish(at=T0 + 2 * WEEK + 1000, seal_result=False)
        rep = r.verify()
        self.assertEqual([x["seq"] for x in rep["checks"] if x["id"] == "town_lost" and x["verdict"] == "mismatch"], [again, never])
        self.assertEqual(first + 1, again)

    def test_the_surge_start_is_a_judged_instant(self):
        # steps of 10 never reach 339, the surge of 50 at step 2 does (320 + 50 = 370)
        phys = dict(tide__rise_per_step=10, tide__surge={"at_step": 2, "duration_ms": 86_400_000, "min": 50, "max": 50})
        r = TownRig(**phys)
        t = r.founded_town()
        r.lost(t, T0 + 2 * WEEK)
        r.finish(at=T0 + 2 * WEEK + 1000, seal_result=False)
        self.assertEqual(verdicts(r.verify())["town_flood"], "verified")
        r = TownRig(**phys)
        t = r.founded_town()
        r.lost(t, T0 + WEEK)
        r.finish(at=T0 + WEEK + 1000, seal_result=False)
        self.assertEqual(verdicts(r.verify())["town_flood"], "mismatch")

    def test_reinforcement_counts_only_strictly_before_the_instant(self):
        d2, d3 = T0 + 2 * WEEK, T0 + 3 * WEEK
        # one reinforcement (+10: the hall now floods at 349) before step 2 saves it from level 340, not from 360
        r, t, _ = self.stilt_rig()
        r.reinforce("alice", t, at=d2 - 10)
        r.lost(t, d2)
        r.finish(at=d2 + 1000, seal_result=False)
        self.assertEqual(verdicts(r.verify())["town_flood"], "mismatch")
        r, t, _ = self.stilt_rig()
        r.reinforce("alice", t, at=d2 - 10)
        r.lost(t, d3)
        r.finish(at=d3 + 1000, seal_result=False)
        rep = r.verify()
        self.assertEqual(without_drowning(rep), [], rep)
        self.assertEqual(verdicts(rep)["town_flood"], "verified")
        # made at the very instant it does not count: the hall is judged without it
        r, t, _ = self.stilt_rig()
        r.reinforce("alice", t, at=d2)
        r.lost(t, d2)
        r.finish(at=d2 + 1000, seal_result=False)
        rep = r.verify()
        # (alice's house floods at 340 too: she drowns at d2, before this entry, so she has 0 AP for it: D29, spec 11.11 part 6)
        self.assertEqual(without_drowning(rep), ["reinforce_ap"], rep)

    def test_reinforcement_rules(self):
        d1 = T0 + WEEK
        cases = {
            "a fourth step past the most": lambda r, t: [r.reinforce("alice", t, at=d1 + i) for i in range(4)],
            "by a stranger to the town": lambda r, t: r.reinforce("bob", t, at=d1),
            "for a town that does not exist": lambda r, t: r.reinforce("alice", t + 1, at=d1),
            "after the town was lost": lambda r, t: (r.lost(t, T0 + 2 * WEEK), r.reinforce("alice", t, at=T0 + 2 * WEEK + 1)),
        }
        for why, act in cases.items():
            with self.subTest(why):
                r, t, _ = self.stilt_rig()
                before = len(r.c.entries)
                act(r, t)
                r.finish(at=r.c.entries[-1]["at"] + 1000, seal_result=False)
                bad = [x for x in r.verify()["checks"] if x["verdict"] == "mismatch" and x["seq"] > before]
                self.assertTrue(bad, why)
        r, t, _ = self.stilt_rig()
        for i in range(3):
            r.reinforce("alice", t, at=d1 + i)
        r.finish(at=d1 + 1000, seal_result=False)
        rep = r.verify()
        self.assertEqual(without_drowning(rep), [], rep)
        for cid in ("town_reinforce", "reinforce_bound", "reinforce_resident", "reinforce_inventory", "reinforce_ap"):
            self.assertEqual(verdicts(rep)[cid], "verified", cid)
        # the cost is real: the stone is gone
        r, t, _ = self.stilt_rig(towns={"reinforce_cost": {"stone": 30}})
        r.reinforce("alice", t, at=d1)
        r.finish(at=d1 + 1000, seal_result=False)
        self.assertEqual(verdicts(r.verify())["reinforce_inventory"], "mismatch")

    # -- residency: faster regeneration, exactly (11.8, 11.9)
    class Sim:
        """Action points as spec 7.6 and 11.8 say, written out again here so the expected times are not the verifier's."""

        def __init__(self, ap, anchor):
            self.ap, self.anchor = ap, anchor

        def update(self, t, interval, cap=120):
            k = (t - self.anchor) // interval
            self.ap = min(cap, self.ap + k)
            self.anchor = t if self.ap >= cap else self.anchor + k * interval

        def spend(self, t, interval, cost):
            self.update(t, interval)
            assert self.ap >= cost
            self.ap -= cost

        def rate(self, t, old, new):
            self.anchor = t - (t - self.anchor) * new // old

        def next_affordable(self, cost, interval):
            return self.anchor + (cost - self.ap) * interval

    def drain(self, r, sim, interval, first):
        """alice gathers (salt, 2 AP) at 1 s steps from `first` while the simulation can pay; returns when the next one can be paid."""
        t = first
        while True:
            probe = copy.copy(sim)
            probe.update(t, interval)
            if probe.ap < 2:
                return sim.next_affordable(2, interval)
            sim.spend(t, interval, 2)
            r.c.agent(t, "alice", "gathered", {"dir": "here"})
            t += 1000

    def one_more_gather(self, r, at):
        r.c.agent(at, "alice", "gathered", {"dir": "here"})
        r.finish(at=at + 1000, seal_result=False)
        return sorted({x["id"] for x in r.verify()["checks"] if x["verdict"] == "mismatch"})

    def test_a_resident_regenerates_faster_at_home(self):
        """The house comes after the town: building it puts alice at 50 + 25 percent (interval floor(9000000 / 175) = 51428)."""
        def case(delta):
            r = TownRig(ap__start=10)
            r.enable("stilt_house")
            r.founded_town()
            m1 = r.t + 100_000
            r.move("alice", "e", at=m1)
            m2 = m1 + 1000
            r.build("alice", "stilt_house", at=m2)
            sim = self.Sim(10, A + 30)
            sim.spend(m1, 90_000, 1)
            sim.spend(m2, 90_000, 6)
            house_only = copy.copy(sim)
            house_only.rate(m2, 90_000, 60_000)
            sim.rate(m2, 90_000, 51_428)
            t_ok = self.drain(r, sim, 51_428, m2 + 1000)
            self.assertLess(t_ok, self.drain(TownRig(), house_only, 60_000, m2 + 1000), "the town must make a difference")
            return self.one_more_gather(r, t_ok + delta)
        self.assertEqual(case(0), [])
        self.assertEqual(case(-1), ["gather_ap"])

    def test_founding_changes_the_rate_of_an_agent_already_at_home(self):
        """alice's house stands first (interval 60000); the founding makes her a resident on the spot (51428), carrying the remainder."""
        def case(delta):
            r = TownRig(ap__start=10)
            r.enable("stilt_house")
            r.house("alice")
            t = r.site(who="bob")
            r.fill(t)
            F = r.c.entries[r.found(t) - 1]["at"]
            move_at = next(e["at"] for e in r.c.entries if e["kind"] == "moved")
            build_at = next(e["at"] for e in r.c.entries if e["kind"] == "built")
            sim = self.Sim(10, A + 30)
            sim.spend(move_at, 90_000, 1)
            sim.spend(build_at, 90_000, 6)
            sim.rate(build_at, 90_000, 60_000)           # the house alone: floor(9000000 / 150)
            sim.update(F, 60_000)                        # the founding: apply 7.6 at the old interval ...
            sim.rate(F, 60_000, 51_428)                  # ... then carry the remainder into the new one
            t_ok = self.drain(r, sim, 51_428, F + 1000)
            return self.one_more_gather(r, t_ok + delta)
        self.assertEqual(case(0), [])
        self.assertEqual(case(-1), ["gather_ap"])

    def test_the_bonus_ends_with_the_town(self):
        """Hall raise 0 and a tide of 3 a step: the hall (elevation 309) is lost at step 3 (level 309) while the strip east of it is dry."""
        d3 = T0 + 3 * WEEK

        def case(at_offset):
            r = TownRig(towns={"hall_raise": 0}, tide__rise_per_step=3)
            r.enable("stilt_house")
            t = r.founded_town()
            r.house("alice")                             # resident, standing on the house at (66, 126)
            r.move("alice", "e", at=d3 - 6000)          # off the house: 25 percent, interval 72000
            sim = self.Sim(120, d3 - 6000)               # the weeks since her last action have capped her balance
            sim.spend(d3 - 6000, 72_000, 1)
            for i in range(118):                         # all but the last point spent, east and west on the dry strip
                r.move("alice", "w" if i % 2 else "e", at=d3 - 5000)
                sim.spend(d3 - 5000, 72_000, 1)
            r.move("alice", "e", at=d3 - 5000)
            sim.spend(d3 - 5000, 72_000, 1)
            self.assertEqual(sim.ap, 0)
            r.lost(t, d3)
            kept = copy.copy(sim)
            sim.update(d3, 72_000)                       # the loss: apply 7.6 at the old interval, then the new one
            sim.rate(d3, 72_000, 90_000)
            t_ok = sim.next_affordable(1, 90_000)
            self.assertGreater(t_ok, kept.next_affordable(1, 72_000), "the bonus must make a difference")
            r.c.agent(t_ok + at_offset, "alice", "moved", {"dir": "w"})
            r.finish(at=t_ok + 5000, seal_result=False)
            return sorted({x["id"] for x in r.verify()["checks"] if x["verdict"] == "mismatch"} - {"drowning"})
        self.assertEqual(case(0), [])
        self.assertEqual(case(-1), ["move_ap"])

    # -- the build discount (11.9)
    def discount_case(self, who, held, east, towns=None, structure="sea_wall"):
        """who ends with `held` stone, steps `east` tiles from the spawn (alice from her house) and builds a sea wall (4 stone)
        there. Returns the ids that mismatch."""
        r = TownRig(towns=towns)
        r.enable("stilt_house")
        r.enable("sea_wall")
        r.founded_town()
        r.house("alice")                                   # alice's house stands one tile east of the hall: she is a resident
        have = {"alice": 20 - 4 - 2, "bob": 10}[who]
        if have > held:
            r.c.agent(r.tick(), who, "contributed", {"resource": "stone", "amount": have - held})
        for _ in range(east if who == "bob" else east - 1):
            r.move(who, "e")
        r.build(who, structure)
        r.finish(seal_result=False)
        rep = r.verify()
        return sorted({x["id"] for x in rep["checks"] if x["verdict"] == "mismatch"})

    def test_a_resident_pays_less_within_the_radius(self):
        self.assertEqual(self.discount_case("alice", 3, 2), [])                       # 4 - 1 = 3 stone, two tiles from the hall
        self.assertEqual(self.discount_case("alice", 2, 2), ["build_inventory"])
        self.assertEqual(self.discount_case("bob", 4, 2), [])                         # a stranger pays the full 4
        self.assertEqual(self.discount_case("bob", 3, 2), ["build_inventory"])
        # outside the radius (here 2, the wall stands 3 from the hall) there is no discount
        self.assertEqual(self.discount_case("alice", 4, 3, towns={"radius": 2}), [])
        self.assertEqual(self.discount_case("alice", 3, 3, towns={"radius": 2}), ["build_inventory"])
        # never below one of each resource
        self.assertEqual(self.discount_case("alice", 1, 2, towns={"build_discount": 9}), [])
        self.assertEqual(self.discount_case("alice", 0, 2, towns={"build_discount": 9}), ["build_inventory"])

    # -- towns standing at the season end (11.5, 11.9)
    def standing(self, rig_kw, house_agent=False, alice_house=True, lose=None, house_step="e"):
        r = TownRig(**rig_kw)
        r.enable("stilt_house")
        if house_agent:
            c = r.c
            c.register(r.tick(), "carol")
            r.ids["carol"] = c.agents["carol"]["id"]
            c.operator(r.tick(), "house_agent_declared", {"agent": r.ids["carol"]})
            c.agent(r.tick(), "carol", "world_joined", {"origin": "corrin"})
        t = r.founded_town()
        if alice_house:
            r.move("alice", house_step)
            r.build("alice", "stilt_house")
        if house_agent:
            r.move("carol", "e")
            r.move("carol", "e")
            r.build("carol", "stilt_house")
        if lose is not None:
            r.lost(t, lose)
        r.finish(at=T0 + 4 * WEEK)
        rep = r.verify()
        close = next(i for i, e in enumerate(r.c.entries) if e["kind"] == "season_closed")
        return r, t, rep, r.c.entries[close + 1]["payload"]["towns_standing"]

    GENTLE = dict(tide__steps=3, tide__rise_per_step=10, tide__surge={"at_step": 2, "duration_ms": 86_400_000, "min": 0, "max": 0})

    def test_a_town_stands_with_a_dry_hall_and_a_dry_resident_house(self):
        r, t, rep, ts = self.standing(self.GENTLE)                 # final level 330: hall 339, house 335, both dry
        self.assertEqual(ts, {"count": 1, "towns": [{"id": t, "name": "Highkeep", "q": 65, "r": 126, "residents": [r.ids["alice"]]}]})
        self.assertEqual(without_drowning(rep), [], rep)
        self.assertEqual(verdicts(rep)["season_result"], "verified")
        self.assertEqual(verdicts(rep)["town_flood"], "verified")                  # never lost and never under water

    def test_a_wet_house_a_lost_town_or_only_a_house_agent_keep_a_town_from_standing(self):
        wet = dict(self.GENTLE, tide__rise_per_step=12)             # final level 336: hall dry (339), house 335 under water
        _, _, rep, ts = self.standing(wet)
        self.assertEqual(ts, {"count": 0, "towns": []})
        self.assertEqual(without_drowning(rep), [], rep)
        _, _, rep, ts = self.standing({}, lose=T0 + 2 * WEEK)       # the default tide floods the hall at step 2
        self.assertEqual(ts, {"count": 0, "towns": []})
        self.assertEqual(without_drowning(rep), [], rep)
        # lost to the surge alone: the sea went back down (final level 330) but the town was lost at the surge's start, and does not come back
        surge = dict(self.GENTLE, tide__surge={"at_step": 2, "duration_ms": 86_400_000, "min": 50, "max": 50})
        _, _, rep, ts = self.standing(surge, lose=T0 + 2 * WEEK)
        self.assertEqual(ts, {"count": 0, "towns": []})
        self.assertEqual(without_drowning(rep), [], rep)
        # a hall under water at the end counts for nothing even with a dry house on the tile north east of it (340 + 25); the
        # town_lost entry is written (spec 11.9: a missing one is a town_flood mismatch, M12)
        flooded = dict(self.GENTLE, tide__rise_per_step=15)         # final level 345: hall 339 is under water from step 3
        _, _, rep, ts = self.standing(flooded, house_step="ne", lose=T0 + 3 * WEEK)
        self.assertEqual(ts, {"count": 0, "towns": []})
        self.assertEqual(without_drowning(rep), [], rep)
        r, t, rep, ts = self.standing(self.GENTLE, house_agent=True, alice_house=False)
        self.assertEqual(ts, {"count": 0, "towns": []})            # carol's house is dry and in the radius, but she is a house agent
        self.assertEqual(without_drowning(rep), [], rep)
        r, t, rep, ts = self.standing(self.GENTLE, house_agent=True)
        self.assertEqual(ts["towns"][0]["residents"], [r.ids["alice"]])
        self.assertEqual(without_drowning(rep), [], rep)

    def test_a_forged_town_standing_is_a_mismatch(self):
        r, t, rep, ts = self.standing(self.GENTLE)
        close = next(i for i, e in enumerate(r.c.entries) if e["kind"] == "season_closed")

        def lie(es):
            es[close + 1]["payload"]["towns_standing"] = {"count": 0, "towns": []}
        rep = pinned(rechain(r.c, r.c.entries, lie))
        self.assertEqual([x["verdict"] for x in rep["checks"] if x["id"] == "season_result"], ["mismatch"])

    def test_before_the_reveal_the_map_checks_wait_and_the_rest_run(self):
        r, t, _ = self.stilt_rig()
        r.reinforce("alice", t, at=T0 + WEEK)
        rep = r.verify()                                            # no season_closed: the seed is not revealed
        self.assertEqual(ids_with(rep, "mismatch"), [])
        v = verdicts(rep)
        for cid in ("town_site", "chest_radius", "chest_inventory", "chest_flooded", "reinforce_resident", "reinforce_inventory", "reinforce_ap"):
            self.assertEqual(v[cid], "could_not_check", cid)
        for cid in ("town_chest", "chest_bound", "town_founded", "town_reinforce", "reinforce_bound"):
            self.assertEqual(v[cid], "verified", cid)
        r.lost(t, T0 + 2 * WEEK)
        self.assertEqual(verdicts(r.verify())["town_flood"], "could_not_check")
        self.assertEqual(verdicts(r.verify())["town_lost"], "verified")


class TestModeration(unittest.TestCase):
    """Spec 12.3, 12.4 and 12.7: signed hiding, suspension and reinstatement."""

    def rig(self):
        r = TownRig()
        self.m = r.enable("stilt_house")                  # a motion with a title and a text, and two votes with reasons
        self.vote = next(e["seq"] for e in r.c.entries if e["kind"] == "vote_cast")
        self.reg = next(e["seq"] for e in r.c.entries if e["kind"] == "agent_registered")
        return r

    def hide(self, r, target, field, why="a sentence for the public log"):
        return r.c.operator(r.tick(), "moderation_hidden", {"target_seq": target, "field": field, "reason": why})

    def moderation(self, r):
        rep = r.verify()
        return [x for x in rep["checks"] if x["id"] == "moderation" and x["verdict"] == "mismatch"], rep

    def test_every_hideable_field_can_be_hidden_once(self):
        r = self.rig()
        town = r.site()
        for target, field in ((self.m, "title"), (self.m, "text"), (town, "change.name"), (town, "title"), (self.vote, "reason"), (self.reg, "handle")):
            self.hide(r, target, field)
        bad, rep = self.moderation(r)
        self.assertEqual(bad, [], rep)
        self.assertEqual(verdicts(rep)["moderation"], "verified")
        self.assertEqual(verdicts(rep)["operator_signature"], "verified")
        self.assertEqual(verdicts(rep)["season_opened"], "verified")
        first = len(r.c.entries)
        self.hide(r, self.m, "title")                      # a field is hidden once
        bad, _ = self.moderation(r)
        self.assertEqual([x["seq"] for x in bad], [first + 1])

    def test_a_hide_that_points_nowhere_is_a_mismatch(self):
        cases = {
            "a field the target does not have": lambda r: self.hide(r, self.m, "change.name"),
            "a field no kind of entry offers": lambda r: self.hide(r, self.m, "amount"),
            "an entry that is not text": lambda r: self.hide(r, next(e["seq"] for e in r.c.entries if e["kind"] == "world_joined"), "title"),
            "a later entry": lambda r: self.hide(r, len(r.c.entries) + 5, "title"),
            "the entry itself": lambda r: self.hide(r, len(r.c.entries) + 1, "title"),
            "seq 0": lambda r: self.hide(r, 0, "title"),
            "a missing reason": lambda r: r.c.operator(r.tick(), "moderation_hidden", {"target_seq": self.m, "field": "title"}),
            "an extra member": lambda r: r.c.operator(r.tick(), "moderation_hidden", {"target_seq": self.m, "field": "title", "reason": "x", "more": 1}),
            "a text target": lambda r: self.hide(r, "3", "title"),
        }
        for why, act in cases.items():
            with self.subTest(why):
                r = self.rig()
                n = len(r.c.entries)
                act(r)
                bad, rep = self.moderation(r)
                self.assertEqual([x["seq"] for x in bad], [n + 1], why)

    def test_the_reason_obeys_the_character_rules_but_not_the_link_or_blocklist_rules(self):
        for why, reason_text, ok in (("plain", "an ordinary sentence", True), ("one character", "x", True),
                                     ("280 characters", "x" * 280, True), ("281 characters", "x" * 281, False),
                                     ("empty", "", False), ("a newline", "two\nlines", False), ("a control character", "bell\x07", False),
                                     ("a bidi override", "evil‮txt", False), ("a zero width space", "zero​width", False),
                                     ("not NFC", "é", False), ("a link is the operator's own business", "see example.com for why", True),
                                     ("a number", 5, False)):
            with self.subTest(why):
                r = self.rig()
                r.c.operator(r.tick(), "moderation_hidden", {"target_seq": self.m, "field": "title", "reason": reason_text})
                bad, _ = self.moderation(r)
                self.assertEqual(bad == [], ok, why)

    def test_suspension_stops_an_agent_until_it_is_reinstated(self):
        r = self.rig()
        alice, bob = r.ids["alice"], r.ids["bob"]
        r.c.agent(r.tick(), "alice", "ping", {})                                     # before: fine
        sus = r.c.operator(r.tick(), "agent_suspended", {"agent": alice, "reason": "testing"})
        during = r.c.agent(r.tick(), "alice", "ping", {})
        r.c.agent(r.tick(), "bob", "ping", {})                                       # somebody else: fine
        during2 = r.c.agent(r.tick(), "alice", "moved", {"dir": "e"})
        rein = r.c.operator(r.tick(), "agent_reinstated", {"agent": alice, "reason": "back to work"})
        r.c.agent(r.tick(), "alice", "ping", {})                                     # after: fine
        rep = r.verify()
        self.assertEqual([x["seq"] for x in rep["checks"] if x["id"] == "suspended_action" and x["verdict"] == "mismatch"], [during, during2])
        self.assertEqual(verdicts(rep)["moderation"], "verified")
        self.assertLess(sus, during)
        self.assertLess(during2, rein)
        del bob

    def test_suspension_refusals(self):
        cases = {
            "suspending twice": lambda r, a: (r.c.operator(r.tick(), "agent_suspended", {"agent": a, "reason": "one"}),
                                              r.c.operator(r.tick(), "agent_suspended", {"agent": a, "reason": "two"})),
            "reinstating the free": lambda r, a: r.c.operator(r.tick(), "agent_reinstated", {"agent": a, "reason": "none needed"}),
            "an agent that never registered": lambda r, a: r.c.operator(r.tick(), "agent_suspended", {"agent": "agt_" + "1" * 20, "reason": "who"}),
            "no reason": lambda r, a: r.c.operator(r.tick(), "agent_suspended", {"agent": a, "reason": ""}),
            "a wrong shape": lambda r, a: r.c.operator(r.tick(), "agent_suspended", {"agent": a}),
        }
        for why, act in cases.items():
            with self.subTest(why):
                r = self.rig()
                n = len(r.c.entries)
                act(r, r.ids["alice"])
                bad, _ = self.moderation(r)
                self.assertEqual([x["seq"] for x in bad][-1], len(r.c.entries), why)
                self.assertTrue(all(x["seq"] > n for x in bad), why)

    def test_nobody_but_an_operator_moderates(self):
        for kind, payload in (("agent_suspended", {"agent": "x", "reason": "x"}), ("agent_reinstated", {"agent": "x", "reason": "x"}),
                              ("moderation_hidden", {"target_seq": 1, "field": "title", "reason": "x"})):
            r = self.rig()
            n = len(r.c.entries)
            r.c.world(r.tick(), kind, payload)
            r.c.agent(r.tick(), "alice", kind, payload, path="/v1/ping")
            rep = r.verify()
            self.assertEqual([x["seq"] for x in rep["checks"] if x["id"] == "kind_actor" and x["verdict"] == "mismatch"], [n + 1, n + 2], kind)

    def test_a_suspension_with_a_forged_signature_suspends_nobody(self):
        r = self.rig()
        sus = r.c.operator(r.tick(), "agent_suspended", {"agent": r.ids["alice"], "reason": "forged"})
        r.c.entries[-1]["auth"]["sig"] = b64u(bytes(64))
        r.c.agent(r.tick(), "alice", "ping", {})
        rep = r.verify()
        self.assertEqual([x["seq"] for x in rep["checks"] if x["id"] == "operator_signature" and x["verdict"] == "mismatch"], [sus])
        self.assertEqual(verdicts(rep)["suspended_action"], "verified")


class TestHouseAgentCap(unittest.TestCase):
    """Spec 11.7, D26: at most 10 house agents in force in a season (the close retires them), declared only while a season is open."""

    def ledger(self, declared, bad_signature_on=None):
        phys = test_physics()
        c = Chain()
        c.genesis(A)
        c.operator(A, "season_opened", {"season": "s1", "theme": "rising_tide", "physics": phys,
                                        "physics_hash": V.sha256hex(V.canon(phys).encode()),
                                        "seed_commitment": V.sha256hex(SEED), "starts_at": T0})
        for i in range(12):
            c.register(A + 10 + i, "h%02d" % i)
        for i in range(declared):
            c.operator(A + 100 + i, "house_agent_declared", {"agent": c.agents["h%02d" % (i % 12)]["id"]})
            if i == bad_signature_on:
                c.entries[-1]["auth"]["sig"] = b64u(bytes(64))
        return c

    def mismatches(self, c):
        rep = pinned(c.entries)
        return [x["seq"] for x in rep["checks"] if x["id"] == "house_agent" and x["verdict"] == "mismatch"], rep

    def test_ten_are_fine_and_the_eleventh_is_not(self):
        bad, rep = self.mismatches(self.ledger(10))
        self.assertEqual(bad, [])
        self.assertEqual(verdicts(rep)["house_agent"], "verified")
        c = self.ledger(12)
        first = 2 + 12 + 11                                # genesis, season, 12 registrations, then the 11th declaration
        bad, rep = self.mismatches(c)
        self.assertEqual(bad, [first, first + 1])
        self.assertEqual(rep["verdict"], "mismatch")

    def test_a_repeat_counts_like_any_entry(self):
        c = self.ledger(10)
        c.operator(A + 200, "house_agent_declared", {"agent": c.agents["h00"]["id"]})   # the same agent again: still an entry
        bad, _ = self.mismatches(c)
        self.assertEqual(bad, [len(c.entries)])

    def test_a_declaration_that_is_not_signed_does_not_count(self):
        bad, rep = self.mismatches(self.ledger(11, bad_signature_on=10))
        self.assertEqual(bad, [])                           # only operator_signature complains about the forged one
        self.assertEqual(verdicts(rep)["operator_signature"], "mismatch")

    def two_seasons(self, declared, fresh):
        """Season 1 with `declared` house agents (h00...), closed; season 2 opened. `fresh` more are registered for it."""
        c = self.ledger(declared)
        for i in range(fresh):
            c.register(A + 150 + i, "n%02d" % i)
        end = A + 300
        c.operator(end, "season_closed", {"season": "s1", "seed": SEED.hex()})
        phys2 = test_physics(season="s2")
        c.operator(end + 1, "season_opened", {"season": "s2", "theme": "rising_tide", "physics": phys2,
                                              "physics_hash": V.sha256hex(V.canon(phys2).encode()),
                                              "seed_commitment": V.sha256hex(SEED2), "starts_at": T0 + 10 * WEEK})
        return c

    def test_a_new_season_starts_the_count_again(self):
        # D26: the close retired the ten, so ten fresh ones fit in season 2 and an eleventh does not.
        c = self.two_seasons(10, 11)
        for i in range(10):
            c.operator(A + 400 + i, "house_agent_declared", {"agent": c.agents["n%02d" % i]["id"]})
        bad, rep = self.mismatches(c)
        self.assertEqual(bad, [])
        c.operator(A + 500, "house_agent_declared", {"agent": c.agents["n10"]["id"]})
        bad, _ = self.mismatches(c)
        self.assertEqual(bad, [len(c.entries)])

    def test_two_season_fixtures(self):
        # D26: house agents retire at the close and fresh ones serve season 2 (clean); a retired one voting is a mismatch.
        ok = run_fixture("house-seasons")
        self.assertEqual(ok["verdict"], "verified")
        self.assertEqual(verdicts(ok)["house_agent"], "verified")
        bad = run_fixture("tamper-retired-house")
        self.assertEqual(verdicts(bad)["vote_cast"], "mismatch")
        self.assertEqual(verdicts(bad)["house_agent"], "verified")

    def test_a_second_declaration_of_a_retired_house_agent_is_a_mismatch(self):
        c = self.two_seasons(3, 0)
        c.operator(A + 400, "house_agent_declared", {"agent": c.agents["h00"]["id"]})
        bad, rep = self.mismatches(c)
        self.assertEqual(bad, [len(c.entries)])
        detail = [x["detail"] for x in rep["checks"] if x["id"] == "house_agent" and x["verdict"] == "mismatch"]
        self.assertTrue("retired house agent" in detail[0], detail)

    def test_a_retired_house_agent_that_votes_or_files_in_season_2_is_a_mismatch(self):
        for actor, want in (("h00", "house agents never vote"), ("h00", "house agents never file motions"), ("h11", None)):
            c = self.two_seasons(3, 0)
            at = T0 + 10 * WEEK + 1000
            origin = test_physics()["content"]["envoys"]["islands"][0]["name"]
            for who in ("a05", "h00", "h11"):
                if who not in c.agents:
                    c.register(A + 160, who)
            for i, who in enumerate(("a05", "h00", "h11")):
                c.agent(at + i, who, "world_joined", {"origin": origin})
            if want == "house agents never file motions":
                c.agent(at + 100, actor, "motion_filed", {"title": "t", "text": "", "change": {"type": "none"}})
            else:
                mot = c.agent(at + 100, "a05", "motion_filed", {"title": "t", "text": "", "change": {"type": "none"}})
                c.agent(at + 200, actor, "vote_cast", {"motion": mot, "choice": "aye", "reason": "because the numbers say so"})
            rep = pinned(c.entries)
            hit = [x["detail"] for x in rep["checks"] if x["verdict"] == "mismatch" and want and want in x["detail"]]
            if want:
                self.assertTrue(hit, (actor, want, [x for x in rep["checks"] if x["verdict"] == "mismatch"]))
            else:
                self.assertFalse([x for x in rep["checks"] if x["verdict"] == "mismatch" and "house" in x["detail"]], actor)

    def test_a_declaration_with_no_season_open_is_a_mismatch(self):
        c = self.ledger(1)
        end = A + 300
        c.operator(end, "season_closed", {"season": "s1", "seed": SEED.hex()})
        c.operator(end + 1, "house_agent_declared", {"agent": c.agents["h05"]["id"]})
        bad, _ = self.mismatches(c)
        self.assertEqual(bad, [len(c.entries)])


class TestTextRules(unittest.TestCase):
    """Spec 12.1: the rules agent text is judged by, in the order the spec gives them."""

    def rule(self, value, field="title", **k):
        lo, hi, nl = V.TEXT_FIELDS[field]
        return V.text_rule(value, lo, hi, nl, True, k.get("blocklist"))

    def test_each_rule_names_itself(self):
        cases = [
            (5, "type"), (None, "type"), ("\ud800", "well_formed"), ("", "length"), ("x" * 121, "length"),
            ("bell\x07", "control"), ("tab\t", "control"), ("cr\r", "control"), ("del\x7f", "control"), ("c1\x85", "control"),
            ("new\nline", "control"), ("soft­hyphen", "invisible"), ("zwj‍x", "invisible"), ("bom﻿", "invisible"),
            ("tag\U000e0041", "invisible"), ("hangㅤul", "invisible"), ("line sep", "invisible"),
            ("ltr‭x", "bidi"), ("iso⁧x", "bidi"), ("é", "nfc"), ("ok☃", None), ("vs\ufe0f", "invisible"), ("\U0001F600\ufe0f", None), ("\U0001F600\ufe0e", "invisible"),
            ("see https://x.y", "link"), ("ftp://a", "link"), ("www.example", "link"), ("a www.b", "link"), ("example.com", "link"),
            ("a@example.org", "link"), ("sub.example.io", "link"), ("EXAMPLE.COM", "link"), ("ｅxample.com", "link"),
            ("example.company", None), ("awww.b", None), ("my-site.dev!", "link"), ("-bad.com", None), ("no dots here", None),
            ("version 1.2", None), ("e.g. this", None), ("com", None), ("fine.co.", "link"),
        ]
        for value, want in cases:
            self.assertEqual(self.rule(value), want, repr(value))

    def test_lengths_are_in_code_points_and_per_field(self):
        self.assertIsNone(self.rule("x" * 120))
        self.assertIsNone(self.rule("\U0001F600" * 120))                    # 120 code points, 240 UTF-16 units
        self.assertEqual(self.rule("\U0001F600" * 121), "length")
        for field, lo, hi in (("text", 0, 4000), ("reason", 10, 1000), ("change.name", 3, 32), ("handle", 3, 24)):
            self.assertIsNone(self.rule("x" * lo, field), (field, lo))
            self.assertIsNone(self.rule("x" * hi, field), (field, hi))
            self.assertEqual(self.rule("x" * (hi + 1), field), "length", (field, hi + 1))
            if lo:
                self.assertEqual(self.rule("x" * (lo - 1), field), "length", (field, lo - 1))
        self.assertIsNone(self.rule("two\nlines", "text"))                 # newline is allowed where the table says so
        self.assertIsNone(self.rule("two\nlines of reason", "reason"))
        self.assertEqual(self.rule("two\nlines", "change.name"), "control")
        self.assertEqual(self.rule("tab\tin text", "text"), "control")

    def test_the_first_failing_rule_wins(self):
        self.assertEqual(self.rule("x\x07 example.com"), "control")
        self.assertEqual(self.rule("é example.com"), "nfc")
        self.assertEqual(self.rule("example.com", blocklist=["example"]), "link")

    def test_blocklist_terms_match_on_word_boundaries(self):
        terms = V.load_blocklist("# a comment\n\nBad Word\nnasty\n")
        self.assertEqual(terms, ["bad word", "nasty"])
        for value, want in (("a bad word here", "blocklist"), ("BAD   WORD", "blocklist"), ("bad\u3000word", "blocklist"), ("nasty", "blocklist"), ("nasty!", "blocklist"),
                            ("nastyish", None), ("not_nasty", None), ("a nasty_one", None), ("ｎasty", "blocklist"), ("fine", None)):
            self.assertEqual(self.rule(value, blocklist=terms), want, repr(value))

    def ledger_with(self, title="A title", text="", reason_text=None, name=None):
        r = TownRig()
        change = {"type": "none"} if name is None else {"type": "found_town", "name": name, "q": r.sp[0], "r": r.sp[1]}
        m = r.c.agent(r.tick(), "alice", "motion_filed", {"title": title, "text": text, "change": change})
        if reason_text is not None:
            r.c.agent(r.tick(), "alice", "vote_cast", {"motion": m, "choice": "aye", "reason": reason_text})
        return r

    def bad_fields(self, r, **k):
        rep = r.verify(**k)
        return [x["detail"] for x in rep["checks"] if x["id"] == "text_rules" and x["verdict"] == "mismatch"], rep

    def test_agent_text_that_breaks_a_rule_is_a_text_rules_mismatch(self):
        for why, kw, field, rule in (("a link in a title", dict(title="Visit example.com"), "title", "link"),
                                     ("a control character in a text", dict(text="a\tb"), "text", "control"),
                                     ("a zero width joiner in a reason", dict(reason_text="a good enough‍ reason"), "reason", "invisible"),
                                     ("a link in a town name", dict(name="Go to example.com"), "change.name", "link"),
                                     ("a title that is too long", dict(title="x" * 121), "title", "length")):
            with self.subTest(why):
                r = self.ledger_with(**kw)
                bad, rep = self.bad_fields(r)
                self.assertEqual(len(bad), 1, (why, bad))
                self.assertIn(field, bad[0])
                self.assertIn(rule, bad[0])
        r = self.ledger_with(title="A fine title", text="", reason_text="a good enough reason", name="Highkeep")
        bad, rep = self.bad_fields(r)
        self.assertEqual(bad, [])
        self.assertEqual(verdicts(rep)["text_rules"], "verified")

    def test_the_handle_is_judged_too(self):
        r = TownRig()
        n = len(r.c.entries)
        r.c.register(r.tick(), "ab")                                        # 2 characters: too short for a handle
        bad, rep = self.bad_fields(r)
        self.assertEqual(len(bad), 1)
        self.assertIn("handle", bad[0])
        self.assertEqual(n + 1, len(r.c.entries))

    def test_the_blocklist_runs_only_when_it_is_supplied(self):
        r = self.ledger_with(title="a forbidden thing")
        bad, rep = self.bad_fields(r)
        self.assertEqual(bad, [])
        self.assertTrue(any("blocklist was not checked" in n for n in rep["notes"]))
        bad, rep = self.bad_fields(r, blocklist=V.load_blocklist("forbidden\n"))
        self.assertEqual(len(bad), 1)
        self.assertIn("blocklist", bad[0])
        self.assertNotIn("forbidden", bad[0])                               # a refusal never repeats the matched term
        self.assertFalse(any("blocklist was not checked" in n for n in rep.get("notes", [])))

    def test_the_command_line_takes_a_blocklist_file(self):
        import tempfile
        r = self.ledger_with(title="a forbidden thing")
        with tempfile.TemporaryDirectory() as d:
            ledger, terms = os.path.join(d, "l.json"), os.path.join(d, "b.txt")
            with open(ledger, "w") as f:
                json.dump(r.c.entries, f)
            with open(terms, "w") as f:
                f.write("# terms\nforbidden\n")
            quiet = TestFixtures._quiet
            self.assertEqual(quiet(V.main, ["--file", ledger]), 2)           # could_not_check: the pass is paid by the operator only
            self.assertEqual(quiet(V.main, ["--file", ledger, "--blocklist", terms]), 1)
            self.assertEqual(quiet(V.main, ["--file", ledger, "--blocklist", os.path.join(d, "none.txt")]), 2)


_REPORTS = {}


def cached(name):
    """The report on a committed fixture, computed once for the whole run (the big ones take half a minute)."""
    if name not in _REPORTS:
        _REPORTS[name] = run_fixture(name)
    return _REPORTS[name]


class TestTownFixtures(unittest.TestCase):
    """The ledgers a rehearsal wrote (see scripts/export-verifier-fixtures.ts) and variants of them; the reference agrees on each
    (compare.py --strict, in TestFixtures)."""

    def test_the_rehearsal_season_verifies_in_every_town_and_moderation_check(self):
        rep = cached("towns-season")
        self.assertEqual(rep["counts"]["mismatch"], 0, [x for x in rep["checks"] if x["verdict"] == "mismatch"])
        self.assertEqual(ids_with(rep, "could_not_check"), [])
        self.assertEqual([a["id"] for a in rep["attested"]], ["pass_payment"])       # the payment is the operator's word, as in every season
        by = {x["id"]: x["detail"] for x in rep["checks"] if x["verdict"] == "verified"}
        for cid in ("town_site", "town_chest", "chest_bound", "chest_radius", "chest_inventory", "chest_flooded", "town_founded",
                    "town_lost", "town_flood", "town_reinforce", "reinforce_bound", "reinforce_resident", "reinforce_inventory",
                    "reinforce_ap", "moderation", "suspended_action", "text_rules", "house_agent", "season_result", "move_ap",
                    "build_inventory", "discovery"):
            self.assertIn(cid, by, cid)
        self.assertEqual(by["town_founded"], "2 checked")                       # two halls (re-exported after D29), one of them lost
        self.assertEqual(by["town_lost"], "1 checked")                          # one lost to the tide
        self.assertEqual(by["town_reinforce"], "1 checked")
        self.assertEqual(by["moderation"], "3 checked")                         # a hide, a suspension, a reinstatement
        self.assertEqual(by["house_agent"], "10 checked")
        self.assertEqual(by["season_result"], "1 checked")

    def test_the_rehearsal_result_counts_no_town_standing_when_the_only_hall_was_lost(self):
        es = load_fixture("towns-season")
        res = es[-1]["payload"]
        founded = [e["payload"]["town"] for e in es if e["kind"] == "town_founded"]
        lost = [e["payload"]["town"] for e in es if e["kind"] == "town_lost"]
        self.assertEqual(len(founded), 2)
        self.assertEqual(lost, founded[1:])                                      # one of the two halls was lost to the tide
        self.assertEqual(res["towns_standing"], {"count": 0, "towns": []})     # and the other did not stand at the end either
        for t in res["towns_standing"]["towns"]:
            self.assertNotIn(t["id"], lost)

    def test_a_forged_founding(self):
        rep = cached("tamper-town-forged")
        self.assertEqual(ids_with(rep, "mismatch"), ["town_founded"])
        bad = [x for x in rep["checks"] if x["verdict"] == "mismatch"]
        self.assertEqual(bad[0]["seq"], len(load_fixture("tamper-town-forged")))
        self.assertIn("chest holds", bad[0]["detail"])

    def test_an_action_after_a_suspension(self):
        rep = cached("tamper-suspended-action")
        self.assertEqual(ids_with(rep, "mismatch"), ["suspended_action"])
        es = load_fixture("tamper-suspended-action")
        bad = [x for x in rep["checks"] if x["verdict"] == "mismatch"]
        self.assertEqual([x["seq"] for x in bad], [len(es)])
        self.assertEqual(es[-2]["kind"], "agent_suspended")

    def test_an_eleventh_house_agent(self):
        rep = run_fixture("tamper-house-cap")
        self.assertEqual(ids_with(rep, "mismatch"), ["house_agent"])
        es = load_fixture("tamper-house-cap")
        self.assertEqual([x["seq"] for x in rep["checks"] if x["verdict"] == "mismatch"], [len(es)])
        self.assertEqual(sum(1 for e in es if e["kind"] == "house_agent_declared"), 11)
        self.assertEqual(verdicts(rep)["operator_signature"], "verified")        # every signature is good: the cap is the only fault



class TestAnchorHead(unittest.TestCase):
    """Spec 6, the 2026-12 review (H13): the genesis hash fixes the operator key and nothing after it. The anchor is verified only
    when a checkpoint the reader supplied agrees at the last entry; test/verifier-anchor-agree.test.ts checks the reference
    verifier says the same, word for word."""

    def chain(self, last_at=A + 22):
        c = Chain()
        c.genesis(A)
        c.register(A + 10, "alice")
        c.agent(A + 20, "alice", "ping", {})
        c.agent(A + 21, "alice", "ping", {})
        c.agent(last_at, "alice", "ping", {})
        return c

    def anchor(self, rep):
        return [x for x in rep["checks"] if x["id"] == "anchor"]

    def test_a_pin_alone_is_could_not_check_with_the_head_named(self):
        c = self.chain()
        rep = V.verify_entries(c.entries, None, None, genesis_pin(c.entries))
        a = self.anchor(rep)
        self.assertEqual([x["verdict"] for x in a], ["could_not_check"])
        self.assertTrue(a[0]["detail"].startswith("key pinned, head not anchored: the head at seq %d " % len(c.entries)), a[0]["detail"])
        self.assertIn("no checkpoint was supplied", a[0]["detail"])
        self.assertEqual(rep["counts"]["mismatch"], 0)
        self.assertEqual(rep["verdict"], "could_not_check")

    def test_a_checkpoint_of_the_head_anchors_it_with_or_without_the_pin(self):
        c = self.chain()
        cp = head_checkpoint(c)
        for pin in (genesis_pin(c.entries), None):
            rep = V.verify_entries(c.entries, [cp], None, pin)
            self.assertEqual([x["verdict"] for x in self.anchor(rep)], ["verified"])
            self.assertEqual(rep["verdict"], "verified")

    def test_a_checkpoint_short_of_the_head_does_not_anchor_the_head(self):
        c = self.chain()
        early = head_checkpoint(c, 2)
        rep = V.verify_entries(c.entries, [early], None, genesis_pin(c.entries))
        a = self.anchor(rep)
        self.assertEqual([x["verdict"] for x in a], ["could_not_check"])
        self.assertIn("newest agreeing checkpoint is at seq 3", a[0]["detail"])
        rep = V.verify_entries(c.entries, [early], None, None)
        self.assertTrue(self.anchor(rep)[0]["detail"].startswith("a checkpoint agrees, head not anchored: "))

    def test_a_rewritten_history_with_the_honest_head_checkpoint_is_a_mismatch(self):
        honest = self.chain()
        cp = head_checkpoint(honest)
        rewritten = self.chain(last_at=A + 23)  # the same history except its last entry: that hash is not the one the checkpoint names
        rep = V.verify_entries(rewritten.entries, [cp], None, genesis_pin(rewritten.entries))
        self.assertEqual([x["verdict"] for x in self.anchor(rep)], ["mismatch"])


if __name__ == "__main__":
    unittest.main()
