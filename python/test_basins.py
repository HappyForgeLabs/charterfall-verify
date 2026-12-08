#!/usr/bin/env python3
"""Spec 7.4 (D27): water reaches a tile only from the open sea. The shared vectors in spec/vectors/basins.json run through
the very functions the replay uses (spill_heights, is_water_value, land_kind, level_peak), plus the replay's own wiring of
them (Season.view, terrain, hall judged at an instant) on small synthetic seasons."""
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import verify as V  # noqa: E402

ROOT = os.path.dirname(HERE)
with open(os.path.join(ROOT, "spec", "vectors", "basins.json")) as _f:
    VEC = json.load(_f)


def grid(case):
    """The vector's odd-r rows flattened in index order (7.0); structures are axial { q, r }."""
    el = case["elevation"]
    H, W = len(el), len(el[0])
    h = [v for row in el for v in row]
    flat = list(h)
    for s in case["structures"]:
        h[V.tile_index(W, s["q"], s["r"])] += s["raise"]
    return W, H, flat, h


def rows(case, L, M):
    W, H, flat, h = grid(case)
    sp = V.spill_heights(W, H, h)
    bridges = {(s["q"], s["r"]) for s in case["structures"] if s["structure"] == "bridge"}
    out = []
    for row in range(H):
        line = ""
        for col in range(W):
            i = row * W + col
            if V.is_water_value(h[i], sp[i], L, M):
                line += "b" if V.index_tile(W, i) in bridges else "~"
            else:
                line += {"shore": "s", "woods": "w", "highland": "h"}[V.land_kind(flat[i], L, VEC["terrain"])]
        out.append(line)
    return out


class TestBasinVectors(unittest.TestCase):
    def test_every_case_effective_spill_and_water(self):
        n = 0
        for case in VEC["cases"]:
            W, H, flat, h = grid(case)
            with self.subTest(case=case["name"], part="effective"):
                self.assertEqual([h[y * W:(y + 1) * W] for y in range(H)], case["effective"])
            sp = V.spill_heights(W, H, h)
            with self.subTest(case=case["name"], part="spill"):
                self.assertEqual([sp[y * W:(y + 1) * W] for y in range(H)], case["spill"])
            for w in case["water"]:
                with self.subTest(case=case["name"], level=w["level"], peak=w["peak"]):
                    self.assertEqual(rows(case, w["level"], w["peak"]), w["map"])
                n += 1
        self.assertGreater(n, 10)

    def test_level_and_peak_at_the_listed_instants(self):
        pk = VEC["peaks"]
        td = dict(pk["tide"])
        for i in pk["instants"]:
            with self.subTest(t=i["t"]):
                self.assertEqual(V.level_peak(td, pk["starts_at"], i["t"], pk["height"]), (i["level"], i["peak"]))

    def test_a_diagonal_gap_lets_no_water_through(self):
        sp = V.spill_heights(3, 3, [0, 0, 0, 0, 900, 0, 0, 0, 0])
        self.assertEqual(sp[4], 900)
        sp = V.spill_heights(5, 5, [0, 0, 0, 0, 0,
                                    0, 900, 900, 900, 0,
                                    0, 900, 5, 900, 0,
                                    0, 900, 900, 900, 0,
                                    0, 0, 0, 0, 0])
        self.assertEqual(sp[12], 900)

    def test_the_flood_is_six_connected_not_four_or_eight(self):
        # The pit is [2, 2] (column, row), an even row, so its six neighbours (7.0) are [3, 2], [2, 1] (ne), [1, 1] (nw),
        # [1, 2], [1, 3] (sw) and [2, 3] (se). [3, 1] and [3, 3] touch it only as a square's corners.
        def ring(low):
            h = [0] * 25
            for row in (1, 2, 3):
                for col in (1, 2, 3):
                    h[row * 5 + col] = 900
            h[12] = 5
            h[low[1] * 5 + low[0]] = 0
            return h
        # A gap at nw [1, 1]: a hex neighbour that is a square diagonal. A 4-connected flood would leave the pit at 900.
        sp = V.spill_heights(5, 5, ring((1, 1)))
        self.assertEqual(sp[12], 5)
        # A gap at [3, 1]: a square diagonal that is not a hex neighbour. An 8-connected flood would drain the pit to 5.
        sp = V.spill_heights(5, 5, ring((3, 1)))
        self.assertEqual(sp[12], 900)
        # On an odd row the diagonals swap: the pit [2, 1] of row 1 touches [3, 0] (ne) and [2, 0] (nw), not [1, 0]. A flood
        # that used the even row's offsets on an odd row would drain through [1, 0] and miss [3, 0].
        def top(open_col):
            h = [900, 900, 900, 900, 900,
                 0, 900, 5, 900, 0,
                 0, 900, 900, 900, 0,
                 0, 0, 0, 0, 0,
                 0, 0, 0, 0, 0]
            h[open_col] = 0
            return h
        self.assertEqual(V.spill_heights(5, 5, top(3))[7], 5)        # [3, 0] is ne of [2, 1]
        self.assertEqual(V.spill_heights(5, 5, top(2))[7], 5)        # [2, 0] is nw of [2, 1]
        self.assertEqual(V.spill_heights(5, 5, top(1))[7], 900)      # [1, 0] only touches a corner

    def test_an_edge_tile_spills_at_its_own_height(self):
        sp = V.spill_heights(3, 3, [7, 3, 9, 8, 1, 8, 8, 8, 8])
        self.assertEqual(sp[0], 7)
        self.assertEqual(sp[4], 3)               # out through the 3 on the top edge

    def test_a_lake_the_surge_left_drains_its_rim_only(self):
        # h = 100 floor, rim 300 (spill 300). L back to 250, M 400 earlier: floor is a lake, the rim tile is dry.
        h = [0, 0, 0, 0, 0,
             0, 300, 300, 300, 0,
             0, 300, 100, 300, 0,
             0, 300, 300, 300, 0,
             0, 0, 0, 0, 0]
        sp = V.spill_heights(5, 5, h)
        self.assertEqual(sp[12], 300)
        self.assertTrue(V.is_water_value(h[12], sp[12], 250, 400))      # a lake: the sea reached 300 once
        self.assertFalse(V.is_water_value(h[6], sp[6], 250, 400))       # the rim is its own spill height: dry
        self.assertFalse(V.is_water_value(h[12], sp[12], 250, 250))     # never reached
        self.assertTrue(V.is_water_value(h[6], sp[6], 300, 300))        # reached: rim floods with it


class TestBasinReplay(unittest.TestCase):
    """The replay's wiring: a Season built from the vector map and physics, no ledger."""

    @classmethod
    def setUpClass(cls):
        case = VEC["cases"][0]
        cls.case = case

    def season(self, case, structures=()):
        W, H, flat, h = grid(case)
        phys = {"map": {"width": W, "height": H}, "terrain": VEC["terrain"],
                "tide": {"start_level": 300, "rise_per_step": 20, "step_ms": 1000, "steps": 10,
                         "surge": {"at_step": 100, "duration_ms": 1, "min": 0, "max": 0}},
                "content": {"structures": {"sea_wall": {"raise": 40}, "bridge": {}, "dock": {}}, "towns": {"hall_raise": 30}}}
        s = V.Season.__new__(V.Season)
        s.phys, s.t0, s.structures, s.halls = phys, 0, {}, {}
        s._grid, s._views, s._bare, s.ver, s.struct_at = flat, {}, None, 0, {}
        s.seed, s._height, s.elev = None, 0, {}
        for (q, r, name, at) in structures:
            s.structures[(q, r)] = (name, "a")
            s.struct_at[(q, r)] = at
            s.ver += 1
        return s

    def elevation(self, q, r):
        return self.case["elevation"][r][q + r // 2]

    def test_terrain_follows_the_open_sea_rule(self):
        s = self.season(self.case)
        s.elevation = self.elevation
        self.assertEqual(s.terrain(2, 3, 0)[0], "shore")             # [3, 3], axial (2, 3): level 300, floor 150, still dry
        self.assertEqual(s.terrain(2, 3, 2000)[0], "water")          # level 340
        self.assertEqual(s.terrain(0, 0, 0)[0], "water")

    def test_a_bridge_in_the_basin_is_passable_water_and_holds_nothing(self):
        s = self.season(self.case, [(4, 3, "bridge", 0)])            # [5, 3], axial (4, 3)
        s.elevation = self.elevation
        self.assertEqual(s.terrain(4, 3, 2000), ("shore", True))
        self.assertEqual(s.terrain(2, 3, 2000)[0], "water")

    def test_a_wall_on_the_rim_is_judged_only_from_what_stood_before(self):
        s = self.season(self.case, [(4, 3, "sea_wall", 5000)])
        s.elevation = self.elevation
        i = V.tile_index(9, 2, 3)
        h, sp = s.view(cutoff=5000)
        self.assertEqual(sp[i], 340)                                 # not yet standing
        h, sp = s.view()
        self.assertEqual(sp[i], 380)
        h, sp = s.view(cutoff=5001)
        self.assertEqual(sp[i], 380)


if __name__ == "__main__":
    unittest.main()
