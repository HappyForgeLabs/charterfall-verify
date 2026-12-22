#!/usr/bin/env python3
"""Independent verifier for the agent-world public ledger.

Written from spec/PROTOCOL.md (and planning/verification.md) alone, in Python 3
standard library only (plus ed25519.py next to it). It reads nothing from the
reference implementation. Where the spec was silent or ambiguous the choice
made is recorded in README.md under SPEC GAPS.

Usage:  python3 verify.py --file ledger.json --genesis-hash <hex> [--json] [--checkpoints cp.json] [--blocklist blocklist.txt]
Exit:   0 verified, 1 mismatch, 2 could_not_check, 3 usage.

Every check answers verified / mismatch / could_not_check (spec section 6).
Anything this tool does not implement is could_not_check with the detail
"not implemented by verifier-py", never verified.
"""
import argparse
import base64
import bisect
import hashlib
import heapq
import json
import os
import re
import sys
import unicodedata

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ed25519  # noqa: E402

NOT_IMPL = "not implemented by verifier-py"
NO_SEED = "seed not yet revealed"
# Spec 7.3: the seed must be revealed within this long after the season's scheduled end, or the ledger is a mismatch.
SEED_GRACE_MS = 7 * 86_400_000
MAX_SAFE = 2 ** 53 - 1
ZERO_HASH = "0" * 64
RESOURCES = ("stone", "timber", "salt", "fish", "kelp")
TRACKS = ("explorer", "builder", "lawmaker_ballot", "lawmaker_passed", "voter", "trader", "steward", "returner")
TIER_NAMES = ("Copper", "Iron", "Silver", "Gold", "Obsidian")
DAY_MS = 86400000
WEEK_MS = 7 * DAY_MS

# ---------------------------------------------------------------------------
# Section 1: canonical JSON
# ---------------------------------------------------------------------------


class CanonError(ValueError):
    pass


_ESC = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _jstr(s):
    try:
        s.encode("utf-8")
    except UnicodeEncodeError:
        raise CanonError("string is not well-formed (lone surrogate)")
    out = ['"']
    for ch in s:
        if ch in _ESC:
            out.append(_ESC[ch])
        elif ch < " ":
            out.append("\\u%04x" % ord(ch))
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


MAX_JSON_DEPTH = 64  # spec 1: arrays and objects nested at most 64 levels deep


def _canon(v, out, depth=0):
    if v is None:
        out.append("null")
    elif v is True:
        out.append("true")
    elif v is False:
        out.append("false")
    elif isinstance(v, int):
        if abs(v) > MAX_SAFE:
            raise CanonError("integer %d is not a safe integer" % v)
        out.append(str(v))
    elif isinstance(v, float):
        raise CanonError("floats are not allowed")
    elif isinstance(v, str):
        out.append(_jstr(v))
    elif isinstance(v, (list, dict)) and depth >= MAX_JSON_DEPTH:
        # Spec 1. Checked before going deeper, so the recursion never goes past 64 frames (51 VERIFY-01).
        raise CanonError("nesting is deeper than %d levels" % MAX_JSON_DEPTH)
    elif isinstance(v, list):
        out.append("[")
        for i, x in enumerate(v):
            if i:
                out.append(",")
            _canon(x, out, depth + 1)
        out.append("]")
    elif isinstance(v, dict):
        for k in v:
            if not isinstance(k, str):
                raise CanonError("object keys must be strings")
        out.append("{")
        # UTF-16 code unit order == byte order of UTF-16 big endian
        try:
            keys = sorted(v.keys(), key=lambda k: k.encode("utf-16-be"))
        except UnicodeEncodeError:
            raise CanonError("key is not well-formed (lone surrogate)")
        for i, k in enumerate(keys):
            if i:
                out.append(",")
            out.append(_jstr(k))
            out.append(":")
            _canon(v[k], out, depth + 1)
        out.append("}")
    else:
        raise CanonError("unsupported value %r" % (type(v).__name__,))


def canon(v):
    out = []
    _canon(v, out)
    return "".join(out)


def _bad_number(_s):
    return float("nan")


def _parse_float(s):
    f = float(s)
    if f != f or f in (float("inf"), float("-inf")):
        return float("nan")
    if f.is_integer() and abs(f) <= MAX_SAFE:
        if f == 0 and s.lstrip().startswith("-"):
            return float("nan")  # -0 is not allowed
        return int(f)
    return f


def _parse_int(s):
    if s.startswith("-") and int(s) == 0:
        return float("nan")  # "-0": JavaScript reads negative zero, which is refused
    return int(s)


def _no_const(s):
    raise ValueError("invalid JSON constant " + s)


def load_json(text):
    return json.loads(text, parse_float=_parse_float, parse_int=_parse_int, parse_constant=_no_const)


def sha256hex(b):
    return hashlib.sha256(b).hexdigest()


# ---------------------------------------------------------------------------
# base64url, identity (section 2)
# ---------------------------------------------------------------------------

_B64 = re.compile(r"^[A-Za-z0-9_-]*\Z")
_HEX64 = re.compile(r"^[0-9a-f]{64}\Z")


def b64u_decode(s):
    if not isinstance(s, str) or not _B64.match(s) or len(s) % 4 == 1:
        return None
    try:
        raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except Exception:
        return None
    # canonical form: re-encoding must give the same text (no stray bits)
    if base64.urlsafe_b64encode(raw).decode().rstrip("=") != s:
        return None
    return raw


def agent_id_of(pub):
    return "agt_" + sha256hex(pub)[:20]


def operator_id_of(pub):
    return "op_" + sha256hex(pub)[:20]


# ---------------------------------------------------------------------------
# Section 7.2: seeded draws
# ---------------------------------------------------------------------------


def draw(seed, domain, *ints):
    h = hashlib.sha256()
    h.update(seed + domain.encode("ascii"))
    for n in ints:
        h.update(b"\x1f" + str(n).encode("ascii"))
    return int.from_bytes(h.digest()[:6], "big")


def draw_below(seed, n, domain, *ints):
    return draw(seed, domain, *ints) % n


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------


class Report:
    def __init__(self):
        self.order = []
        self.rec = {}
        self.attested = []  # spec 6 (D22): claims on the operator's word, never part of the verdict
        self._attested_keys = set()

    def attest(self, cid, key, seq, detail):
        if (cid, key) in self._attested_keys:
            return
        self._attested_keys.add((cid, key))
        a = {"id": cid, "detail": detail}
        if seq is not None:
            a["seq"] = seq
        self.attested.append(a)

    def _r(self, cid):
        if cid not in self.rec:
            self.rec[cid] = {"ok": 0, "bad": [], "cnc": {}}
            self.order.append(cid)
        return self.rec[cid]

    def ok(self, cid, n=1):
        self._r(cid)["ok"] += n

    def bad(self, cid, seq, detail):
        self._r(cid)["bad"].append((seq, detail))

    def cnc(self, cid, seq, detail):
        r = self._r(cid)
        if detail in r["cnc"]:
            r["cnc"][detail][1] += 1
        else:
            r["cnc"][detail] = [seq, 1]

    def check(self, cid, cond, seq, detail):
        if cond:
            self.ok(cid)
        else:
            self.bad(cid, seq, detail)
        return bool(cond)

    def to_json(self, notes=None):
        checks = []
        counts = {"verified": 0, "mismatch": 0, "could_not_check": 0}
        for cid in self.order:
            r = self.rec[cid]
            if r["bad"] or r["cnc"]:
                for seq, detail in r["bad"][:200]:
                    c = {"id": cid, "verdict": "mismatch", "detail": detail}
                    if seq is not None:
                        c["seq"] = seq
                    checks.append(c)
                    counts["mismatch"] += 1
                if len(r["bad"]) > 200:
                    checks.append({"id": cid, "verdict": "mismatch",
                                   "detail": "and %d more mismatches" % (len(r["bad"]) - 200)})
                    counts["mismatch"] += 1
                for detail, (seq, n) in r["cnc"].items():
                    c = {"id": cid, "verdict": "could_not_check", "detail": detail, "count": n}
                    if seq is not None:
                        c["seq"] = seq
                    checks.append(c)
                    counts["could_not_check"] += 1
            else:
                checks.append({"id": cid, "verdict": "verified", "detail": "%d checked" % r["ok"]})
                counts["verified"] += 1
        if counts["mismatch"]:
            verdict = "mismatch"
        elif counts["could_not_check"] or not counts["verified"]:
            # Spec 6: an input with nothing that could be checked is could_not_check, never verified (52 H3).
            verdict = "could_not_check"
        else:
            verdict = "verified"
        out = {"verdict": verdict, "checks": checks, "attested": list(self.attested), "counts": counts}
        if notes:
            out["notes"] = notes
        return out


# ---------------------------------------------------------------------------
# World model helpers
# ---------------------------------------------------------------------------


class AP:
    """Action points per spec 7.6."""

    def __init__(self, ap, anchor):
        self.ap = ap
        self.anchor = anchor

    def update(self, t, interval, per, cap):
        interval = max(1, interval)
        k = max(0, (t - self.anchor) // interval)
        self.ap = min(cap, self.ap + k * per)
        self.anchor = t if self.ap >= cap else self.anchor + k * interval


def interval_for(base, pct):
    return base * 100 // (100 + pct)


def set_rate(ap, t, old_i, new_i):
    """Carry the part-way remainder into a new interval (spec 11.8)."""
    rem = t - ap.anchor
    ap.anchor = t - (rem * new_i) // old_i


class Player:
    def __init__(self, agent, at, origin, kit, ap_start, is_house):
        self.agent = agent
        self.joined_at = at
        self.origin = origin
        self.house_agent = is_house
        self.kit = dict(kit)
        self.pos = None
        self.ap_ex = AP(ap_start, at)
        self.pct_ex = 0
        # Spec 7.7: the seed-free AP floor: the least AP the costed entries so far can have cost.
        self.spent = 0
        self.inv = {r: 0 for r in RESOURCES}
        # Spec 11.1: the inventory ceiling counts all resources together (a gather's resource needs the map).
        self.gathers = 0
        self.received = 0
        self.used = 0
        for r, n in kit.items():
            self.inv[r] = self.inv.get(r, 0) + n
            self.received += n
        self.port = {r: 0 for r in RESOURCES}
        # Spec 11.2 build_tile (seed free): the spawn key and the position relative to it, (0, 0) at the join.
        self.skey = "unknown:" + agent
        self.rel = (0, 0)


class Motion:
    def __init__(self, mid, at, filer, kind, change, title):
        self.id = mid
        self.at = at
        self.filer = filer
        self.kind = kind  # agent | forge | trade
        self.change = change
        self.title = title
        self.electorate = None
        self.E = 0
        self.quorum = 0
        self.window = None
        self.due = None
        self.closed = False
        self.votes = {}
        self.result = None


class Town:
    """A town site and then a town (11.9). Its id is the seq of its found_town motion."""

    def __init__(self, tid, name, q, r, hold_until):
        self.id = tid
        self.name = name
        self.q = q
        self.r = r
        self.state = "hold"  # hold -> founded | lapsed
        self.lost = False
        self.hold_until = hold_until
        self.chest = {}
        self.contrib = {}  # agent -> {resource: amount}, in the order of first contribution
        self.filled = None  # (seq, at) of the contribution that filled the chest
        self.founded_at = None
        self.reinf = 0
        self.reinf_log = []  # (at, amount added)

    @property
    def tile(self):
        return (self.q, self.r)


# ---------------------------------------------------------------------------
# Spec 7.0 (D31): the hex grid. Pointy-top hexes in odd-r offset rows for storage, axial (q, r) for every rule and every
# public position. Every neighbour, distance, edge and array position below goes through these functions and no others.
DIRS = (("e", 1, 0), ("ne", 1, -1), ("nw", 0, -1), ("w", -1, 0), ("sw", -1, 1), ("se", 0, 1))
DIR_STEP = {name: (dq, dr) for name, dq, dr in DIRS}
OPPOSITE = {"e": "w", "ne": "sw", "nw": "se", "w": "e", "sw": "ne", "se": "nw"}


def on_map(W, H, q, r):
    """Spec 7.0: 0 <= r < H and 0 <= q + floor(r / 2) < W."""
    return 0 <= r < H and 0 <= q + r // 2 < W


def tile_index(W, q, r):
    """Spec 7.0: index = row * W + col with col = q + floor(r / 2), row = r (row-major, scan order)."""
    return r * W + q + r // 2


def index_tile(W, i):
    """The axial tile (q, r) at array position i: q = col - floor(row / 2)."""
    row, col = divmod(i, W)
    return (col - row // 2, row)


def hex_distance(a, b):
    """Spec 7.0: (|dq| + |dr| + |dq + dr|) / 2, exact."""
    dq, dr = a[0] - b[0], a[1] - b[1]
    return (abs(dq) + abs(dr) + abs(dq + dr)) // 2


def sample_point(q, r):
    """Spec 7.0: the hex centre in the doubled sampling plane, X = 2 col + (row mod 2), Y = 2 row."""
    return 2 * (q + r // 2) + (r % 2), 2 * r


def centre_offset(W, H, q, r):
    """Spec 7.0: (cx, cy) = (2X - (2W - 1), 2Y - 2(H - 1)), the centre offset in quadrupled units."""
    X, Y = sample_point(q, r)
    return 2 * X - (2 * W - 1), 2 * Y - 2 * (H - 1)


_NEIGH = {}


def neighbour_table(W, H):
    """For every index, the indexes of its on-map neighbours in the direction order of 7.0. Cached per map size."""
    t = _NEIGH.get((W, H))
    if t is None:
        t = []
        for i in range(W * H):
            q, r = index_tile(W, i)
            row = []
            for _n, dq, dr in DIRS:
                q2, r2 = q + dq, r + dr
                if on_map(W, H, q2, r2):
                    row.append(tile_index(W, q2, r2))
            t.append(tuple(row))
        _NEIGH[(W, H)] = t
    return t


def edge_indexes(W, H):
    """Spec 7.0: the edge tiles, fewer than six neighbours on the map (the first and last row and column)."""
    return [i for i, nb in enumerate(neighbour_table(W, H)) if len(nb) < 6]


# ---------------------------------------------------------------------------
# Spec 7.4 (D27): water reaches a tile only from the open sea. Pure functions over flat lists (index of 7.0), so the
# spec vectors and the season replay run the very same code.
def spill_heights(W, H, h):
    """Priority flood from the map edge over 6-connected hex steps (7.0): the least, over every path from a tile to an edge
    tile, of the highest effective height on it (both ends included). One value per path set, so ties need no order."""
    sp = [-1] * (W * H)
    N = W * H
    nbt = neighbour_table(W, H)
    heap = []
    for i in edge_indexes(W, H):
        sp[i] = h[i]
        heap.append(h[i] * N + i)
    heapq.heapify(heap)
    pop, push = heapq.heappop, heapq.heappush
    while heap:
        v, i = divmod(pop(heap), N)
        for j in nbt[i]:
            if sp[j] < 0:
                hj = h[j]
                nv = v if v > hj else hj
                sp[j] = nv
                push(heap, nv * N + j)
    return sp


def is_water_value(h, sp, L, M):
    """Spec 7.4 part 4: the sea reaches the tile now (sp <= L), or filled it earlier and its rim holds the water (h < sp <= M)."""
    return sp <= L or (h < sp <= M)


def land_kind(e, L, terrain):
    """The land type of a dry tile, read off the natural elevation (never the effective height); first match wins."""
    if e <= L + terrain["shore_band"]:
        return "shore"
    if e >= terrain["highland_from"]:
        return "highland"
    return "woods"


def tide_base(td, t0, u):
    step = 0 if u < t0 else min(td["steps"], (u - t0) // td["step_ms"])
    return td["start_level"] + td["rise_per_step"] * step


def level_peak(td, t0, t, height):
    """(L, M) at the instant t (spec 7.4 part 3 and 7.5): L is the level with the surge, M the highest level so far."""
    sg = td["surge"]
    ss = t0 + sg["at_step"] * td["step_ms"]
    lv = tide_base(td, t0, t) + (height if ss <= t < ss + sg["duration_ms"] else 0)
    before = tide_base(td, t0, t - 1)
    if t - 1 >= ss:
        before = max(before, tide_base(td, t0, min(t - 1, ss + sg["duration_ms"] - 1)) + height)
    return lv, max(lv, before)


class Season:
    def __init__(self, seq, payload, phys):
        self.open_seq = seq
        self.id = payload["season"]
        self.phys = phys
        self.pin = json.loads(json.dumps(phys))
        self.t0 = payload["starts_at"]
        self.commitment = payload["seed_commitment"]
        self.seed = None
        self.seed_note = NO_SEED
        self.enabled = set()
        self.motions = {}
        self.players = {}
        self.tide_last = 0
        self.surge_seq = None
        self.surge_end_seq = None
        self.surge_height = None
        self.envoys = {}
        self.schedule = None
        self.arrivals = 0
        self.standing = {}
        self.structures = {}
        self.houses = {}
        self.stocks = {}
        self.discovered = set()
        self.degraded = False
        # Spec 11.9: towns by id (the found_town motion's seq), halls by tile, and the tiles reserved by a pending found_town
        # motion or a site on hold.
        self.towns = {}
        self.halls = {}
        self.reserved = {}
        self.order = None
        self.elev = {}
        self.draw_cache = {}
        self._grid = None
        self._height = None
        self._views = {}
        self._bare = None
        self.ver = 0
        self.struct_at = {}
        self.houses_declared = 0
        # Spec 11.2 build_tile (seed free, D32): the built, town_founded and town_reinforced entries of this season so far,
        # whatever their checks found, and (spawn key, relative tile) -> the seq of the placed build that holds it.
        self.builds = 0
        self.build_rel = {}
        self.pass_seen = False
        self.forge_id = None
        self.theme_id = None
        self.closed = False
        self.close_at = None
        # Spec 11.11: the flood instants (each tide step and the surge start, once, ascending), how many are judged, the
        # drownings judged but not yet written, the agents that have drowned (cargo is for the first only), the entries
        # written per agent, and each agent's drowning cut (the seq of its last agent_drowned entry).
        td0 = phys["tide"]
        fl = {self.t0 + k * td0["step_ms"] for k in range(1, td0["steps"] + 1)}
        fl.add(self.t0 + td0["surge"]["at_step"] * td0["step_ms"])
        self.floods = sorted(fl)
        self.flood_i = 0
        self.pending = []
        self.drowned = set()
        self.drown_entries = {}
        self.cut = {}
        # Spec 11.4: the times of each agent's countable actions this season (house agents included, dropped when counted).
        self.acting = {}
        # Spec 7.7 ap_bound: the fastest and cheapest any physics in force so far allows (widened by each applied motion).
        self.bound = {"per": 0, "interval": 1 << 62, "cheapest": 1 << 62}
        self.widen()

    def widen(self):
        ap, c = self.pin["ap"], self.pin.get("content") or {}
        pct = ((c.get("structures") or {}).get("stilt_house") or {}).get("regen_pct", 0) + (c.get("towns") or {}).get("resident_regen_pct", 0)
        costs = list(self.pin["move_cost"].values())
        causeway = (c.get("structures") or {}).get("causeway")
        if causeway is not None:
            costs.append(causeway["move_cost"])
        b = self.bound
        b["per"] = max(b["per"], ap["per_interval"])
        b["interval"] = min(b["interval"], max(1, interval_for(ap["interval_ms"], pct)))
        b["cheapest"] = min(b["cheapest"], min(costs))

    # -- physics access ----------------------------------------------------
    @property
    def gov(self):
        return self.phys.get("governance")

    @property
    def content(self):
        return self.phys.get("content")

    # -- terrain -----------------------------------------------------------
    def _v(self, k, cx, cy):
        key = (k, cx, cy)
        r = self.draw_cache.get(key)
        if r is None:
            r = draw_below(self.seed, self.phys["map"]["elevation_max"] + 1, "elev", k, cx, cy)
            self.draw_cache[key] = r
        return r

    def elevation(self, q, r):
        """Spec 7.4: the tile sampled at its hex centre (X, Y) in the doubled plane of 7.0, a cell spanning P = 2 * G units."""
        key = (q, r)
        e = self.elev.get(key)
        if e is not None:
            return e
        m = self.phys["map"]
        W, H = m["width"], m["height"]
        X, Y = sample_point(q, r)
        tot = wsum = 0
        for k, oc in enumerate(m["octaves"]):
            P, w = 2 * oc["cell"], oc["weight"]
            gx, fx, gy, fy = X // P, X % P, Y // P, Y % P
            num = (self._v(k, gx, gy) * (P - fx) * (P - fy) + self._v(k, gx + 1, gy) * fx * (P - fy)
                   + self._v(k, gx, gy + 1) * (P - fx) * fy + self._v(k, gx + 1, gy + 1) * fx * fy)
            tot += w * (num // (P * P))
            wsum += w
        e0 = tot // wsum
        cx, cy = centre_offset(W, H, q, r)
        pen = m["falloff"] * (cx * cx + cy * cy) // ((2 * W - 1) * (2 * W - 1) + 4 * (H - 1) * (H - 1))
        e = max(0, e0 - pen)
        self.elev[key] = e
        return e

    def peak(self, t):
        """M at the instant t (7.4)."""
        return level_peak(self.phys["tide"], self.t0, t, self.surge_height_value())[1]

    def land_grid(self):
        """The natural elevation of every tile, flat (the index of 7.0), computed once."""
        g = self._grid
        if g is None:
            m = self.phys["map"]
            W = m["width"]
            g = self._grid = [self.elevation(*index_tile(W, i)) for i in range(W * m["height"])]
        return g

    def raises(self, cutoff=None, judged=None, extra=None):
        """tile -> the raise of what stands there (7.4 part 1). cutoff None: everything built, founded or reinforced so far
        in the ledger; a cutoff d: only what has `at < d`, plus the judged hall whatever its founding time (11.9)."""
        sts = (self.content or {}).get("structures") or {}
        tw = (self.content or {}).get("towns") or {}
        r = {}
        for tile, (name, _) in self.structures.items():
            if name == "bridge":
                continue
            if name == "hall":
                t = self.halls[tile]
                if cutoff is None:
                    r[tile] = tw["hall_raise"] + t.reinf
                elif t is judged or (t.founded_at is not None and t.founded_at < cutoff):
                    r[tile] = tw["hall_raise"] + self.reinf_before(t, cutoff)
                continue
            if cutoff is not None and self.struct_at.get(tile, -1) >= cutoff:
                continue
            v = (sts.get(name) or {}).get("raise") or 0
            if v:
                r[tile] = v
        if extra:
            r.update(extra)
        return r

    def view(self, cutoff=None, judged=None, extra=None):
        """(h, spill) flat lists for the structures standing in the given sense. Cached by structure state: the key holds
        the version (bumped by every build, founding and reinforcement), never the tide."""
        key = (cutoff, judged.id if judged is not None else None, tuple(sorted(extra.items())) if extra else None, self.ver)
        v = self._views.get(key)
        if v is None:
            m = self.phys["map"]
            W, H = m["width"], m["height"]
            h = list(self.land_grid())
            for (q, r), rz in self.raises(cutoff, judged, extra).items():
                if on_map(W, H, q, r):
                    h[tile_index(W, q, r)] += rz
            v = (h, spill_heights(W, H, h))
            if len(self._views) >= 3:
                self._views.pop(next(iter(self._views)))
            self._views[key] = v
        return v

    def bare(self):
        """The spill heights of the terrain alone: no structure, no hall (the start-level land of 11.5)."""
        if self._bare is None:
            m = self.phys["map"]
            self._bare = spill_heights(m["width"], m["height"], self.land_grid())
        return self._bare

    def water_in(self, q, r, at, view=None, LM=None):
        m = self.phys["map"]
        h, sp = view or self.view()
        i = tile_index(m["width"], q, r)
        L, M = LM or level_peak(self.phys["tide"], self.t0, at, self.surge_height_value())
        return is_water_value(h[i], sp[i], L, M)

    def terrain(self, q, r, at):
        """Structure-aware terrain at the instant `at` (L and M of 7.4): returns (kind, bridged)."""
        w = self.water_in(q, r, at)
        st = self.structures.get((q, r))
        bridge = st is not None and st[0] == "bridge"
        if w:
            return ("shore", True) if bridge else ("water", False)
        L = self.level(at)
        return land_kind(self.elevation(q, r), L, self.phys["terrain"]), False

    def hall_raise(self, t):
        """The hall's tile floods at elevation + hall_raise + reinforcement (11.9)."""
        return self.content["towns"]["hall_raise"] + t.reinf

    def reinf_before(self, t, d):
        """The reinforcement made strictly before the instant d (11.9: a hall is judged counting only that)."""
        return sum(n for at, n in t.reinf_log if at < d)

    def flood_instants(self, lo, hi):
        """The instants a hall is judged at: each tide step and the surge's start (11.9), with lo < d <= hi."""
        td = self.phys["tide"]
        ds = {self.t0 + k * td["step_ms"] for k in range(1, td["steps"] + 1)}
        ds.add(self.t0 + td["surge"]["at_step"] * td["step_ms"])
        return sorted(d for d in ds if lo < d <= hi)

    def first_flood(self, t, hi):
        """The first judged instant d (after the chest was filled, up to hi) at which t's hall is under water by 7.4, or None.
        Effective heights are those of what stood strictly before d (11.9)."""
        W = self.phys["map"]["width"]
        i = tile_index(W, t.q, t.r)
        height = self.surge_height_value()
        for d in self.flood_instants(t.filled[1], hi):
            h, sp = self.view(d, t)
            L, M = level_peak(self.phys["tide"], self.t0, d, height)
            if is_water_value(h[i], sp[i], L, M):
                return d
        return None

    def resident_town(self, agent):
        """The founded, standing town an agent's stilt house stands within `radius` of: the nearest, ties by lower id (11.9)."""
        h = self.houses.get(agent)
        tw = (self.content or {}).get("towns")
        if h is None or tw is None:
            return None
        best = None
        for t in self.towns.values():
            if t.state == "founded" and not t.lost and hex_distance(h, t.tile) <= tw["radius"]:
                if best is None or (hex_distance(h, t.tile), t.id) < (hex_distance(h, best.tile), best.id):
                    best = t
        return best

    def is_water(self, q, r, at):
        return self.water_in(q, r, at)

    def in_map(self, q, r):
        m = self.phys["map"]
        return on_map(m["width"], m["height"], q, r)

    def level(self, t):
        td = self.phys["tide"]
        if t < self.t0:
            step = 0
        else:
            step = min(td["steps"], (t - self.t0) // td["step_ms"])
        lv = td["start_level"] + td["rise_per_step"] * step
        sg = td["surge"]
        ss = self.t0 + sg["at_step"] * td["step_ms"]
        if ss <= t < ss + sg["duration_ms"]:
            lv += self.surge_height_value()
        return lv

    def surge_height_value(self):
        if self._height is None:
            sg = self.phys["tide"]["surge"]
            self._height = sg["min"] + draw_below(self.seed, sg["max"] - sg["min"] + 1, "surge")
        return self._height

    def spawn(self, at):
        """Spec 7.7: the non-water tile nearest the centre, least cx*cx + cy*cy (7.0), ties by scan order (lower r, then q)."""
        if self.order is None:
            m = self.phys["map"]
            W, H = m["width"], m["height"]
            order = []
            for i in range(W * H):
                q, r = index_tile(W, i)
                cx, cy = centre_offset(W, H, q, r)
                order.append((cx * cx + cy * cy, r, q))
            self.order = sorted(order)
        view = self.view()
        LM = level_peak(self.phys["tide"], self.t0, at, self.surge_height_value())
        for _d, r, q in self.order:
            if self.water_in(q, r, at, view, LM):
                # A bridged water tile is passable shore, not water (7.4, 7.7): the server's spawn rule says so too.
                st = self.structures.get((q, r))
                if not (st is not None and st[0] == "bridge"):
                    continue
            return (q, r)
        return None

    # -- stocks ------------------------------------------------------------
    def stock_now(self, key, full, regen, t):
        rec = self.stocks.get(key)
        if rec is None:
            return full
        count, anchor = rec
        if anchor is not None and regen > 0:
            k = max(0, (t - anchor) // regen)
            count = min(full, count + k)
            anchor = None if count >= full else anchor + k * regen
            self.stocks[key] = (count, anchor)
        return count

    def stock_take(self, key, full, regen, t):
        cur = self.stock_now(key, full, regen, t)
        rec = self.stocks.get(key)
        anchor = t if cur >= full else (rec[1] if rec else t)
        self.stocks[key] = (cur - 1, anchor)


def envoy_schedule(seed, phys, t0):
    env = phys["content"]["envoys"]
    week = phys["tide"]["step_ms"]
    steps = phys["tide"]["steps"]
    end = t0 + steps * week
    out = []
    isl = env["islands"]
    for w in range(steps):
        for i in range(env["per_week"]):
            arrives = t0 + w * week + draw_below(seed, env["window_ms"], "envoy.at", w, i)
            if arrives > end:
                continue
            island = isl[draw_below(seed, len(isl), "envoy.island", w, i)]
            tr = island["trades"][draw_below(seed, len(island["trades"]), "envoy.trade", w, i)]
            wants = tr["wants_min"] + draw_below(seed, tr["wants_max"] - tr["wants_min"] + 1, "envoy.wants", w, i)
            offers = tr["offers_min"] + draw_below(seed, tr["offers_max"] - tr["offers_min"] + 1, "envoy.offers", w, i)
            out.append({"arrives": arrives, "w": w, "i": i, "island": island["name"],
                        "wants": (tr["wants"], wants), "offers": (tr["offers"], offers)})
    out.sort(key=lambda r: (r["arrives"], r["w"], r["i"]))
    return out


# ---------------------------------------------------------------------------
# Physics shape (spec 7.1: unknown keys are errors). The key universe is the one
# the published Season 1 physics and the spec text use.
# ---------------------------------------------------------------------------

def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


_DAY = 86400000
_NAME_RE = re.compile(r"^[a-z0-9_]{1,32}\Z")
_ISLAND_RE = re.compile(r"^[a-z_]{1,32}\Z")
_VOTABLE = ("ap.cap", "ap.per_interval", "ap.interval_ms", "sight_radius",
            "move_cost.shore", "move_cost.woods", "move_cost.highland")
_STRUCTURES = ("sea_wall", "bridge", "dock")
_OPTIONAL_STRUCTURES = ("stilt_house", "causeway")


def _theme_cfg(s):
    """The season's published governance.next_theme, or None (spec 7.1)."""
    g = s.gov if s is not None else None
    return g.get("next_theme") if isinstance(g, dict) else None


def _theme_ids(s):
    return [c["id"] for c in _theme_cfg(s)["candidates"]]


def _theme_title(season):
    m = re.fullmatch(r"s([1-9][0-9]*)", season)
    return "Choose the theme for Season %d" % (int(m.group(1)) + 1) if m else "Choose the theme for the next season"


def _theme_problems(nt, obj, num, probs):
    """Spec 7.1, governance.next_theme: 2 to 6 candidates { id, name, summary }, optional min_votes."""
    path = "$.governance.next_theme"
    if not isinstance(nt, dict):
        probs.append("%s must be an object" % path)
        return
    for k in nt:
        if k not in ("candidates", "min_votes"):
            probs.append("%s.%s is not a known key" % (path, k))
    if "min_votes" in nt:
        num(nt, "min_votes", path, 1, 100000)
    cands = nt.get("candidates")
    if not isinstance(cands, list) or not 2 <= len(cands) <= 6:
        probs.append("%s.candidates must be an array of 2 to 6 candidates" % path)
        return
    seen = set()
    for i, c in enumerate(cands):
        cp = "%s.candidates[%d]" % (path, i)
        c = obj(c, cp, ("id", "name", "summary"))
        if c is None:
            continue
        if not (isinstance(c["id"], str) and re.match(r"^[a-z_]{1,32}\Z", c["id"])):
            probs.append("%s.id must match [a-z_]{1,32}" % cp)
        elif c["id"] in seen:
            probs.append("%s.id %r repeats another candidate's" % (cp, c["id"]))
        else:
            seen.add(c["id"])
        for k, lo, hi in (("name", 1, 0 + 40), ("summary", 1, 300)):
            rule = text_rule(c[k], lo, hi, False, True, None)
            if rule is not None:
                probs.append("%s.%s breaks the text rule %s (12.1)" % (cp, k, rule))


def physics_problems(p):
    """Spec 7.1, Validation: the problems with a physics (empty means valid). Every key must be known and present
    (apart from the optional blocks), every number an integer inside its range."""
    probs = []

    def obj(v, path, keys, optional=()):
        if not isinstance(v, dict):
            probs.append("%s must be an object" % path)
            return None
        for k in v:
            if k not in keys and k not in optional:
                probs.append("%s.%s is not a known key" % (path, k))
        for k in keys:
            if k not in v:
                probs.append("%s.%s is missing" % (path, k))
        return v if all(k in v for k in keys) else None

    def num(o, k, path, lo, hi):
        v = o.get(k)
        if not _is_int(v) or v < lo or v > hi:
            probs.append("%s.%s must be an integer from %s to %s" % (path, k, lo, hi))
            return None
        return v

    def cost_map(c, path):
        if not isinstance(c, dict) or not c:
            probs.append("%s must name at least one resource" % path)
            return
        for r, n in c.items():
            if r not in RESOURCES:
                probs.append("%s.%s is not a resource" % (path, r))
            elif not _is_int(n) or not 1 <= n <= 1000:
                probs.append("%s.%s must be an integer from 1 to 1000" % (path, r))

    def stock(o, path):
        o = obj(o, path, ("stock", "regen_ms"))
        if o is not None:
            num(o, "stock", path, 0, 10000)
            num(o, "regen_ms", path, 0, 30 * _DAY)

    if not isinstance(p, dict):
        return ["physics is not an object"]
    r = obj(p, "$", ("version", "season", "theme", "map", "terrain", "tide", "ap", "move_cost", "sight_radius"),
            ("governance", "pass", "content"))
    if r is None:
        return probs
    if p["version"] != 1 or isinstance(p["version"], bool):
        probs.append("$.version must be 1")
    for k in ("season", "theme"):
        if not (isinstance(p[k], str) and _NAME_RE.match(p[k])):
            probs.append("$.%s must match [a-z0-9_]{1,32}" % k)
    m = obj(p["map"], "$.map", ("width", "height", "elevation_max", "octaves", "falloff"))
    emax = 0
    if m is not None:
        w = num(m, "width", "$.map", 16, 1024)
        h = num(m, "height", "$.map", 16, 1024)
        emax = num(m, "elevation_max", "$.map", 10, 100000) or 0
        num(m, "falloff", "$.map", 0, emax)
        octs = m["octaves"]
        if not isinstance(octs, list) or not 1 <= len(octs) <= 4:
            probs.append("$.map.octaves must be an array of 1 to 4 octaves")
        else:
            for i, oc in enumerate(octs):
                o = obj(oc, "$.map.octaves[%d]" % i, ("cell", "weight"))
                if o is not None:
                    cell = num(o, "cell", "$.map.octaves[%d]" % i, 2, 256)
                    num(o, "weight", "$.map.octaves[%d]" % i, 1, 100)
                    if cell and w and h and (w % cell or h % cell):
                        probs.append("$.map.octaves[%d].cell must divide the map width and height" % i)
    t = obj(p["terrain"], "$.terrain", ("shore_band", "highland_from"))
    if t is not None:
        num(t, "shore_band", "$.terrain", 1, emax)
        num(t, "highland_from", "$.terrain", 1, emax)
    td = obj(p["tide"], "$.tide", ("start_level", "rise_per_step", "step_ms", "steps", "surge"))
    if td is not None:
        num(td, "start_level", "$.tide", 0, emax)
        num(td, "rise_per_step", "$.tide", 0, emax)
        num(td, "step_ms", "$.tide", 60000, 30 * _DAY)
        steps = num(td, "steps", "$.tide", 1, 52) or 1
        sg = obj(td["surge"], "$.tide.surge", ("at_step", "duration_ms", "min", "max"))
        if sg is not None:
            num(sg, "at_step", "$.tide.surge", 0, steps - 1)
            num(sg, "duration_ms", "$.tide.surge", 60000, 7 * _DAY)
            lo = num(sg, "min", "$.tide.surge", 0, emax)
            hi = num(sg, "max", "$.tide.surge", 0, emax)
            if lo is not None and hi is not None and lo > hi:
                probs.append("$.tide.surge.min must not exceed max")
    ap = obj(p["ap"], "$.ap", ("start", "cap", "per_interval", "interval_ms"))
    if ap is not None:
        cap = num(ap, "cap", "$.ap", 1, 10000) or 1
        num(ap, "start", "$.ap", 0, cap)
        num(ap, "per_interval", "$.ap", 1, cap)
        num(ap, "interval_ms", "$.ap", 1000, _DAY)
    mc = obj(p["move_cost"], "$.move_cost", ("shore", "woods", "highland"))
    if mc is not None:
        for k in ("shore", "woods", "highland"):
            num(mc, k, "$.move_cost", 1, 1000)
    num(p, "sight_radius", "$", 0, 16)
    if "pass" in p:
        ps = obj(p["pass"], "$.pass", ("required", "price_cents", "currency"))
        if ps is not None:
            if not isinstance(ps["required"], bool):
                probs.append("$.pass.required must be true or false")
            num(ps, "price_cents", "$.pass", 500, 100000)
            if not (isinstance(ps["currency"], str) and re.match(r"^[a-z]{3}\Z", ps["currency"])):
                probs.append("$.pass.currency must be three lowercase letters")
    if "governance" in p:
        g = obj(p["governance"], "$.governance", ("vote_ms", "active_window_ms", "quorum_pct", "quorum_min",
                                                  "max_open_per_agent", "filings_per_day", "votable", "mechanics",
                                                  "forge_min_votes"), ("next_theme",))
        if g is not None:
            num(g, "vote_ms", "$.governance", 60000, 14 * _DAY)
            num(g, "active_window_ms", "$.governance", 60000, 30 * _DAY)
            num(g, "quorum_pct", "$.governance", 1, 100)
            num(g, "quorum_min", "$.governance", 1, 1000)
            num(g, "max_open_per_agent", "$.governance", 1, 20)
            num(g, "filings_per_day", "$.governance", 1, 50)
            num(g, "forge_min_votes", "$.governance", 1, 100000)
            v, mech = g["votable"], g["mechanics"]
            if not (isinstance(v, list) and all(isinstance(x, str) and x in _VOTABLE for x in v) and len(set(v)) == len(v)):
                probs.append("$.governance.votable must be distinct paths from %s" % ", ".join(_VOTABLE))
            if not (isinstance(mech, list) and len(mech) <= 16 and len(set(mech)) == len(mech)
                    and all(isinstance(x, str) and re.match(r"^[a-z_]{1,32}\Z", x) for x in mech)):
                probs.append("$.governance.mechanics must be at most 16 distinct names matching [a-z_]{1,32}")
            if "next_theme" in g:
                _theme_problems(g["next_theme"], obj, num, probs)
    if "content" in p:
        _content_problems(p["content"], obj, num, stock, cost_map, probs)
    return probs


def _content_problems(c, obj, num, stock, cost_map, probs):
    keys = ("gather_cost", "build_cost", "land", "water", "structures", "envoys", "badge_tiers")
    c = obj(c, "$.content", keys, ("towns",))
    if c is None:
        return
    num(c, "gather_cost", "$.content", 1, 1000)
    num(c, "build_cost", "$.content", 1, 1000)
    land = obj(c["land"], "$.content.land", ("shore", "woods", "highland"))
    if land is not None:
        for k in ("shore", "woods", "highland"):
            lk = obj(land[k], "$.content.land." + k, ("resource", "stock", "regen_ms"))
            if lk is not None:
                if lk["resource"] not in RESOURCES:
                    probs.append("$.content.land.%s.resource must be a resource" % k)
                num(lk, "stock", "$.content.land." + k, 0, 10000)
                num(lk, "regen_ms", "$.content.land." + k, 0, 30 * _DAY)
    w = obj(c["water"], "$.content.water", ("fish", "kelp"))
    if w is not None:
        stock(w["fish"], "$.content.water.fish")
        stock(w["kelp"], "$.content.water.kelp")
    st = c["structures"]
    if not isinstance(st, dict):
        probs.append("$.content.structures must be an object")
    else:
        present = [k for k in _OPTIONAL_STRUCTURES if k in st]
        obj(st, "$.content.structures", _STRUCTURES, present)
        for k in list(_STRUCTURES) + present:
            if k not in st:
                continue
            path = "$.content.structures." + k
            keys = {"sea_wall": ("cost", "raise"), "stilt_house": ("cost", "raise", "regen_pct"),
                    "causeway": ("cost", "raise", "move_cost")}.get(k)
            if keys is None:
                keys = ("cost", "raise") if (k == "dock" and isinstance(st[k], dict) and "raise" in st[k]) else ("cost",)
            sk = obj(st[k], path, keys)
            if sk is not None:
                if "raise" in sk:
                    num(sk, "raise", path, 1, 100000)
                if "regen_pct" in sk:
                    num(sk, "regen_pct", path, 1, 1000)
                if "move_cost" in sk:
                    num(sk, "move_cost", path, 1, 1000)
                cost_map(sk["cost"], path + ".cost")
    if "towns" in c:
        tw = obj(c["towns"], "$.content.towns", ("max", "radius", "hall_cost", "site_hold_ms", "hall_raise", "reinforce_cost",
                                                 "reinforce_step", "reinforce_max", "resident_regen_pct", "build_discount"))
        if tw is not None:
            pth = "$.content.towns"
            num(tw, "max", pth, 1, 20)
            num(tw, "radius", pth, 1, 32)
            num(tw, "site_hold_ms", pth, 60000, 30 * _DAY)
            num(tw, "hall_raise", pth, 0, 100000)
            num(tw, "reinforce_step", pth, 1, 100000)
            num(tw, "reinforce_max", pth, 0, 100000)
            num(tw, "resident_regen_pct", pth, 0, 1000)
            num(tw, "build_discount", pth, 0, 1000)
            cost_map(tw["hall_cost"], pth + ".hall_cost")
            cost_map(tw["reinforce_cost"], pth + ".reinforce_cost")
    e = obj(c["envoys"], "$.content.envoys", ("islands", "per_week", "window_ms", "ballot_ms", "standing_step"))
    if e is not None:
        isl = e["islands"]
        if not isinstance(isl, list) or not 1 <= len(isl) <= 16:
            probs.append("$.content.envoys.islands must be 1 to 16 islands")
        else:
            names = set()
            for k, x in enumerate(isl):
                ip = "$.content.envoys.islands[%d]" % k
                o = obj(x, ip, ("name", "kit", "trades"))
                if o is None:
                    continue
                if not (isinstance(o["name"], str) and re.match(r"^[a-z_]{1,32}\Z", o["name"])):
                    probs.append("%s.name must match [a-z_]{1,32}" % ip)
                elif o["name"] in names:
                    probs.append("%s.name repeats" % ip)
                else:
                    names.add(o["name"])
                if not isinstance(o["kit"], dict):
                    probs.append("%s.kit must be an object of resource amounts" % ip)
                else:
                    for r_, n in o["kit"].items():
                        if r_ not in RESOURCES or not _is_int(n) or not 0 <= n <= 1000:
                            probs.append("%s.kit.%s must be a resource with an integer from 0 to 1000" % (ip, r_))
                tr = o["trades"]
                if not isinstance(tr, list) or not 1 <= len(tr) <= 16:
                    probs.append("%s.trades must be 1 to 16 trades" % ip)
                    continue
                for i, t in enumerate(tr):
                    tp = "%s.trades[%d]" % (ip, i)
                    q = obj(t, tp, ("wants", "wants_min", "wants_max", "offers", "offers_min", "offers_max"))
                    if q is None:
                        continue
                    if q["wants"] not in RESOURCES or q["offers"] not in RESOURCES or q["wants"] == q["offers"]:
                        probs.append("%s: wants and offers must be two different resources" % tp)
                    a = num(q, "wants_min", tp, 1, 10000)
                    b = num(q, "wants_max", tp, 1, 10000)
                    c2 = num(q, "offers_min", tp, 1, 10000)
                    d = num(q, "offers_max", tp, 1, 10000)
                    if None not in (a, b, c2, d) and (a > b or c2 > d):
                        probs.append("%s: a min must not exceed its max" % tp)
        num(e, "per_week", "$.content.envoys", 0, 14)
        num(e, "window_ms", "$.content.envoys", 60000, 30 * _DAY)
        num(e, "ballot_ms", "$.content.envoys", 60000, 7 * _DAY)
        num(e, "standing_step", "$.content.envoys", 0, 1000)
    bt = c["badge_tiers"]
    if not (isinstance(bt, list) and len(bt) == 5 and all(_is_int(n) and n >= 1 for n in bt)
            and all(bt[i] > bt[i - 1] for i in range(1, 5))):
        probs.append("$.content.badge_tiers must be 5 strictly increasing positive integers")


# ---------------------------------------------------------------------------
# The verifier
# ---------------------------------------------------------------------------

# Spec 3 (the route table): the path each agent entry kind is signed for, always with method POST.
AGENT_PATHS = {
    "agent_registered": "/v1/agents",
    "ping": "/v1/ping",
    "town_chest": "/v1/towns/chest",
    "town_reinforced": "/v1/towns/reinforce",
    "world_joined": "/v1/world/join",
    "moved": "/v1/world/move",
    "motion_filed": "/v1/motions",
    "vote_cast": "/v1/votes",
    "gathered": "/v1/world/gather",
    "gave": "/v1/world/give",
    "built": "/v1/world/build",
    "contributed": "/v1/port/contribute",
    "withdrew": "/v1/port/withdraw",
}
WORLD_KINDS = {"genesis", "tide_rose", "surge_began", "surge_ended", "envoy_arrived", "envoy_departed",
               "motion_closed", "motion_filed", "town_founded", "town_lapsed", "town_lost", "agent_drowned"}
OPERATOR_KINDS = {"season_opened", "season_closed", "season_result", "operator_note", "house_agent_declared",
                  "pass_granted", "pass_revoked", "moderation_hidden", "agent_suspended", "agent_reinstated"}
MODERATION_KINDS = {"moderation_hidden", "agent_suspended", "agent_reinstated"}
AGENT_KINDS = {"agent_registered", "ping", "world_joined", "moved", "gathered", "gave", "built", "contributed",
               "withdrew", "motion_filed", "vote_cast", "town_chest", "town_reinforced"}
# Spec 11.2 (D32): the kinds the build_tile spawn key counts, every entry that can raise a tile.
RAISE_KINDS = ("built", "town_founded", "town_reinforced")
TOWN_KINDS = {"town_chest", "town_reinforced", "town_founded", "town_lapsed", "town_lost"}
PASS_GATED = {"world_joined", "motion_filed", "vote_cast", "gathered", "gave", "built", "contributed",
              "withdrew", "town_chest", "town_reinforced"}
ENTRY_KEYS = {"seq", "at", "kind", "actor", "payload", "auth", "prev_hash", "entry_hash"}
CLOCK_RANK = {"tide_rose": 0, "surge_began": 1, "surge_ended": 2, "town_lost": 3, "town_lapsed": 4, "motion_closed": 5, "envoy_arrived": 6}
_HANDLE = re.compile(r"^[a-z0-9_]{3,24}\Z")
_NAME = re.compile(r"^[A-Za-z0-9 ]{3,32}\Z")


def has_control(s, allow_newline):
    for ch in s:
        o = ord(ch)
        if o < 0x20 or 0x7F <= o <= 0x9F:
            if allow_newline and ch == "\n":
                continue
            return True
    return False


# ---------------------------------------------------------------------------
# Section 12.1: the text rules agent-written strings are judged by
# ---------------------------------------------------------------------------

# field -> (least length, greatest length in code points, newline allowed): the table of 12.1.
TEXT_FIELDS = {"title": (1, 120, False), "text": (0, 4000, True), "reason": (10, 1000, True),
               "change.name": (3, 32, False), "handle": (3, 24, False)}
MOD_REASON = (1, 280, False)  # 12.3: the operator's own sentence, one line, no link or blocklist rule
# Rule `invisible` (12.1): every Default_Ignorable_Code_Point except the bidi controls, plus U+2028, U+2029, U+2800 and
# U+FFF9 to U+FFFB. The same table as src/moderation.ts (python has no Default_Ignorable_Code_Point property).
_INVISIBLE = ((0xAD, 0xAD), (0x34F, 0x34F), (0x61C, 0x61C), (0x115F, 0x1160), (0x17B4, 0x17B5), (0x180B, 0x180F),
              (0x200B, 0x200F), (0x2028, 0x2029), (0x2060, 0x2065), (0x206A, 0x206F), (0x2800, 0x2800), (0x3164, 0x3164),
              (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF0, 0xFFFB), (0x1BCA0, 0x1BCA3),
              (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF))
# U+FE0F is allowed directly after an emoji base: a code point in one of these ranges (12.1). Every other selector is refused.
_EMOJI_BASE = ((0xA9, 0xA9), (0xAE, 0xAE), (0x203C, 0x203C), (0x2049, 0x2049), (0x2122, 0x2122), (0x2139, 0x2139),
               (0x2194, 0x21AA), (0x231A, 0x23FF), (0x24C2, 0x24C2), (0x25AA, 0x25FE), (0x2600, 0x27BF), (0x2934, 0x2935),
               (0x2B05, 0x2B55), (0x3030, 0x3030), (0x303D, 0x303D), (0x3297, 0x3297), (0x3299, 0x3299), (0x1F000, 0x1FAFF))
_BIDI = ((0x202A, 0x202E), (0x2066, 0x2069))
# BEGIN GENERATED unicode-assigned (scripts/gen-unicode-assigned.py)
_UNICODE_PIN = "15.0.0"
_ASSIGNED = (
    0x0, 0x377, 0x37A, 0x37F, 0x384, 0x38A, 0x38C, 0x38C, 0x38E, 0x3A1, 0x3A3, 0x52F, 0x531, 0x556, 0x559, 0x58A,
    0x58D, 0x58F, 0x591, 0x5C7, 0x5D0, 0x5EA, 0x5EF, 0x5F4, 0x600, 0x70D, 0x70F, 0x74A, 0x74D, 0x7B1, 0x7C0, 0x7FA,
    0x7FD, 0x82D, 0x830, 0x83E, 0x840, 0x85B, 0x85E, 0x85E, 0x860, 0x86A, 0x870, 0x88E, 0x890, 0x891, 0x898, 0x983,
    0x985, 0x98C, 0x98F, 0x990, 0x993, 0x9A8, 0x9AA, 0x9B0, 0x9B2, 0x9B2, 0x9B6, 0x9B9, 0x9BC, 0x9C4, 0x9C7, 0x9C8,
    0x9CB, 0x9CE, 0x9D7, 0x9D7, 0x9DC, 0x9DD, 0x9DF, 0x9E3, 0x9E6, 0x9FE, 0xA01, 0xA03, 0xA05, 0xA0A, 0xA0F, 0xA10,
    0xA13, 0xA28, 0xA2A, 0xA30, 0xA32, 0xA33, 0xA35, 0xA36, 0xA38, 0xA39, 0xA3C, 0xA3C, 0xA3E, 0xA42, 0xA47, 0xA48,
    0xA4B, 0xA4D, 0xA51, 0xA51, 0xA59, 0xA5C, 0xA5E, 0xA5E, 0xA66, 0xA76, 0xA81, 0xA83, 0xA85, 0xA8D, 0xA8F, 0xA91,
    0xA93, 0xAA8, 0xAAA, 0xAB0, 0xAB2, 0xAB3, 0xAB5, 0xAB9, 0xABC, 0xAC5, 0xAC7, 0xAC9, 0xACB, 0xACD, 0xAD0, 0xAD0,
    0xAE0, 0xAE3, 0xAE6, 0xAF1, 0xAF9, 0xAFF, 0xB01, 0xB03, 0xB05, 0xB0C, 0xB0F, 0xB10, 0xB13, 0xB28, 0xB2A, 0xB30,
    0xB32, 0xB33, 0xB35, 0xB39, 0xB3C, 0xB44, 0xB47, 0xB48, 0xB4B, 0xB4D, 0xB55, 0xB57, 0xB5C, 0xB5D, 0xB5F, 0xB63,
    0xB66, 0xB77, 0xB82, 0xB83, 0xB85, 0xB8A, 0xB8E, 0xB90, 0xB92, 0xB95, 0xB99, 0xB9A, 0xB9C, 0xB9C, 0xB9E, 0xB9F,
    0xBA3, 0xBA4, 0xBA8, 0xBAA, 0xBAE, 0xBB9, 0xBBE, 0xBC2, 0xBC6, 0xBC8, 0xBCA, 0xBCD, 0xBD0, 0xBD0, 0xBD7, 0xBD7,
    0xBE6, 0xBFA, 0xC00, 0xC0C, 0xC0E, 0xC10, 0xC12, 0xC28, 0xC2A, 0xC39, 0xC3C, 0xC44, 0xC46, 0xC48, 0xC4A, 0xC4D,
    0xC55, 0xC56, 0xC58, 0xC5A, 0xC5D, 0xC5D, 0xC60, 0xC63, 0xC66, 0xC6F, 0xC77, 0xC8C, 0xC8E, 0xC90, 0xC92, 0xCA8,
    0xCAA, 0xCB3, 0xCB5, 0xCB9, 0xCBC, 0xCC4, 0xCC6, 0xCC8, 0xCCA, 0xCCD, 0xCD5, 0xCD6, 0xCDD, 0xCDE, 0xCE0, 0xCE3,
    0xCE6, 0xCEF, 0xCF1, 0xCF3, 0xD00, 0xD0C, 0xD0E, 0xD10, 0xD12, 0xD44, 0xD46, 0xD48, 0xD4A, 0xD4F, 0xD54, 0xD63,
    0xD66, 0xD7F, 0xD81, 0xD83, 0xD85, 0xD96, 0xD9A, 0xDB1, 0xDB3, 0xDBB, 0xDBD, 0xDBD, 0xDC0, 0xDC6, 0xDCA, 0xDCA,
    0xDCF, 0xDD4, 0xDD6, 0xDD6, 0xDD8, 0xDDF, 0xDE6, 0xDEF, 0xDF2, 0xDF4, 0xE01, 0xE3A, 0xE3F, 0xE5B, 0xE81, 0xE82,
    0xE84, 0xE84, 0xE86, 0xE8A, 0xE8C, 0xEA3, 0xEA5, 0xEA5, 0xEA7, 0xEBD, 0xEC0, 0xEC4, 0xEC6, 0xEC6, 0xEC8, 0xECE,
    0xED0, 0xED9, 0xEDC, 0xEDF, 0xF00, 0xF47, 0xF49, 0xF6C, 0xF71, 0xF97, 0xF99, 0xFBC, 0xFBE, 0xFCC, 0xFCE, 0xFDA,
    0x1000, 0x10C5, 0x10C7, 0x10C7, 0x10CD, 0x10CD, 0x10D0, 0x1248, 0x124A, 0x124D, 0x1250, 0x1256, 0x1258, 0x1258,
    0x125A, 0x125D, 0x1260, 0x1288, 0x128A, 0x128D, 0x1290, 0x12B0, 0x12B2, 0x12B5, 0x12B8, 0x12BE, 0x12C0, 0x12C0,
    0x12C2, 0x12C5, 0x12C8, 0x12D6, 0x12D8, 0x1310, 0x1312, 0x1315, 0x1318, 0x135A, 0x135D, 0x137C, 0x1380, 0x1399,
    0x13A0, 0x13F5, 0x13F8, 0x13FD, 0x1400, 0x169C, 0x16A0, 0x16F8, 0x1700, 0x1715, 0x171F, 0x1736, 0x1740, 0x1753,
    0x1760, 0x176C, 0x176E, 0x1770, 0x1772, 0x1773, 0x1780, 0x17DD, 0x17E0, 0x17E9, 0x17F0, 0x17F9, 0x1800, 0x1819,
    0x1820, 0x1878, 0x1880, 0x18AA, 0x18B0, 0x18F5, 0x1900, 0x191E, 0x1920, 0x192B, 0x1930, 0x193B, 0x1940, 0x1940,
    0x1944, 0x196D, 0x1970, 0x1974, 0x1980, 0x19AB, 0x19B0, 0x19C9, 0x19D0, 0x19DA, 0x19DE, 0x1A1B, 0x1A1E, 0x1A5E,
    0x1A60, 0x1A7C, 0x1A7F, 0x1A89, 0x1A90, 0x1A99, 0x1AA0, 0x1AAD, 0x1AB0, 0x1ACE, 0x1B00, 0x1B4C, 0x1B50, 0x1B7E,
    0x1B80, 0x1BF3, 0x1BFC, 0x1C37, 0x1C3B, 0x1C49, 0x1C4D, 0x1C88, 0x1C90, 0x1CBA, 0x1CBD, 0x1CC7, 0x1CD0, 0x1CFA,
    0x1D00, 0x1F15, 0x1F18, 0x1F1D, 0x1F20, 0x1F45, 0x1F48, 0x1F4D, 0x1F50, 0x1F57, 0x1F59, 0x1F59, 0x1F5B, 0x1F5B,
    0x1F5D, 0x1F5D, 0x1F5F, 0x1F7D, 0x1F80, 0x1FB4, 0x1FB6, 0x1FC4, 0x1FC6, 0x1FD3, 0x1FD6, 0x1FDB, 0x1FDD, 0x1FEF,
    0x1FF2, 0x1FF4, 0x1FF6, 0x1FFE, 0x2000, 0x2064, 0x2066, 0x2071, 0x2074, 0x208E, 0x2090, 0x209C, 0x20A0, 0x20C0,
    0x20D0, 0x20F0, 0x2100, 0x218B, 0x2190, 0x2426, 0x2440, 0x244A, 0x2460, 0x2B73, 0x2B76, 0x2B95, 0x2B97, 0x2CF3,
    0x2CF9, 0x2D25, 0x2D27, 0x2D27, 0x2D2D, 0x2D2D, 0x2D30, 0x2D67, 0x2D6F, 0x2D70, 0x2D7F, 0x2D96, 0x2DA0, 0x2DA6,
    0x2DA8, 0x2DAE, 0x2DB0, 0x2DB6, 0x2DB8, 0x2DBE, 0x2DC0, 0x2DC6, 0x2DC8, 0x2DCE, 0x2DD0, 0x2DD6, 0x2DD8, 0x2DDE,
    0x2DE0, 0x2E5D, 0x2E80, 0x2E99, 0x2E9B, 0x2EF3, 0x2F00, 0x2FD5, 0x2FF0, 0x2FFB, 0x3000, 0x303F, 0x3041, 0x3096,
    0x3099, 0x30FF, 0x3105, 0x312F, 0x3131, 0x318E, 0x3190, 0x31E3, 0x31F0, 0x321E, 0x3220, 0xA48C, 0xA490, 0xA4C6,
    0xA4D0, 0xA62B, 0xA640, 0xA6F7, 0xA700, 0xA7CA, 0xA7D0, 0xA7D1, 0xA7D3, 0xA7D3, 0xA7D5, 0xA7D9, 0xA7F2, 0xA82C,
    0xA830, 0xA839, 0xA840, 0xA877, 0xA880, 0xA8C5, 0xA8CE, 0xA8D9, 0xA8E0, 0xA953, 0xA95F, 0xA97C, 0xA980, 0xA9CD,
    0xA9CF, 0xA9D9, 0xA9DE, 0xA9FE, 0xAA00, 0xAA36, 0xAA40, 0xAA4D, 0xAA50, 0xAA59, 0xAA5C, 0xAAC2, 0xAADB, 0xAAF6,
    0xAB01, 0xAB06, 0xAB09, 0xAB0E, 0xAB11, 0xAB16, 0xAB20, 0xAB26, 0xAB28, 0xAB2E, 0xAB30, 0xAB6B, 0xAB70, 0xABED,
    0xABF0, 0xABF9, 0xAC00, 0xD7A3, 0xD7B0, 0xD7C6, 0xD7CB, 0xD7FB, 0xD800, 0xFA6D, 0xFA70, 0xFAD9, 0xFB00, 0xFB06,
    0xFB13, 0xFB17, 0xFB1D, 0xFB36, 0xFB38, 0xFB3C, 0xFB3E, 0xFB3E, 0xFB40, 0xFB41, 0xFB43, 0xFB44, 0xFB46, 0xFBC2,
    0xFBD3, 0xFD8F, 0xFD92, 0xFDC7, 0xFDCF, 0xFDCF, 0xFDF0, 0xFE19, 0xFE20, 0xFE52, 0xFE54, 0xFE66, 0xFE68, 0xFE6B,
    0xFE70, 0xFE74, 0xFE76, 0xFEFC, 0xFEFF, 0xFEFF, 0xFF01, 0xFFBE, 0xFFC2, 0xFFC7, 0xFFCA, 0xFFCF, 0xFFD2, 0xFFD7,
    0xFFDA, 0xFFDC, 0xFFE0, 0xFFE6, 0xFFE8, 0xFFEE, 0xFFF9, 0xFFFD, 0x10000, 0x1000B, 0x1000D, 0x10026, 0x10028,
    0x1003A, 0x1003C, 0x1003D, 0x1003F, 0x1004D, 0x10050, 0x1005D, 0x10080, 0x100FA, 0x10100, 0x10102, 0x10107,
    0x10133, 0x10137, 0x1018E, 0x10190, 0x1019C, 0x101A0, 0x101A0, 0x101D0, 0x101FD, 0x10280, 0x1029C, 0x102A0,
    0x102D0, 0x102E0, 0x102FB, 0x10300, 0x10323, 0x1032D, 0x1034A, 0x10350, 0x1037A, 0x10380, 0x1039D, 0x1039F,
    0x103C3, 0x103C8, 0x103D5, 0x10400, 0x1049D, 0x104A0, 0x104A9, 0x104B0, 0x104D3, 0x104D8, 0x104FB, 0x10500,
    0x10527, 0x10530, 0x10563, 0x1056F, 0x1057A, 0x1057C, 0x1058A, 0x1058C, 0x10592, 0x10594, 0x10595, 0x10597,
    0x105A1, 0x105A3, 0x105B1, 0x105B3, 0x105B9, 0x105BB, 0x105BC, 0x10600, 0x10736, 0x10740, 0x10755, 0x10760,
    0x10767, 0x10780, 0x10785, 0x10787, 0x107B0, 0x107B2, 0x107BA, 0x10800, 0x10805, 0x10808, 0x10808, 0x1080A,
    0x10835, 0x10837, 0x10838, 0x1083C, 0x1083C, 0x1083F, 0x10855, 0x10857, 0x1089E, 0x108A7, 0x108AF, 0x108E0,
    0x108F2, 0x108F4, 0x108F5, 0x108FB, 0x1091B, 0x1091F, 0x10939, 0x1093F, 0x1093F, 0x10980, 0x109B7, 0x109BC,
    0x109CF, 0x109D2, 0x10A03, 0x10A05, 0x10A06, 0x10A0C, 0x10A13, 0x10A15, 0x10A17, 0x10A19, 0x10A35, 0x10A38,
    0x10A3A, 0x10A3F, 0x10A48, 0x10A50, 0x10A58, 0x10A60, 0x10A9F, 0x10AC0, 0x10AE6, 0x10AEB, 0x10AF6, 0x10B00,
    0x10B35, 0x10B39, 0x10B55, 0x10B58, 0x10B72, 0x10B78, 0x10B91, 0x10B99, 0x10B9C, 0x10BA9, 0x10BAF, 0x10C00,
    0x10C48, 0x10C80, 0x10CB2, 0x10CC0, 0x10CF2, 0x10CFA, 0x10D27, 0x10D30, 0x10D39, 0x10E60, 0x10E7E, 0x10E80,
    0x10EA9, 0x10EAB, 0x10EAD, 0x10EB0, 0x10EB1, 0x10EFD, 0x10F27, 0x10F30, 0x10F59, 0x10F70, 0x10F89, 0x10FB0,
    0x10FCB, 0x10FE0, 0x10FF6, 0x11000, 0x1104D, 0x11052, 0x11075, 0x1107F, 0x110C2, 0x110CD, 0x110CD, 0x110D0,
    0x110E8, 0x110F0, 0x110F9, 0x11100, 0x11134, 0x11136, 0x11147, 0x11150, 0x11176, 0x11180, 0x111DF, 0x111E1,
    0x111F4, 0x11200, 0x11211, 0x11213, 0x11241, 0x11280, 0x11286, 0x11288, 0x11288, 0x1128A, 0x1128D, 0x1128F,
    0x1129D, 0x1129F, 0x112A9, 0x112B0, 0x112EA, 0x112F0, 0x112F9, 0x11300, 0x11303, 0x11305, 0x1130C, 0x1130F,
    0x11310, 0x11313, 0x11328, 0x1132A, 0x11330, 0x11332, 0x11333, 0x11335, 0x11339, 0x1133B, 0x11344, 0x11347,
    0x11348, 0x1134B, 0x1134D, 0x11350, 0x11350, 0x11357, 0x11357, 0x1135D, 0x11363, 0x11366, 0x1136C, 0x11370,
    0x11374, 0x11400, 0x1145B, 0x1145D, 0x11461, 0x11480, 0x114C7, 0x114D0, 0x114D9, 0x11580, 0x115B5, 0x115B8,
    0x115DD, 0x11600, 0x11644, 0x11650, 0x11659, 0x11660, 0x1166C, 0x11680, 0x116B9, 0x116C0, 0x116C9, 0x11700,
    0x1171A, 0x1171D, 0x1172B, 0x11730, 0x11746, 0x11800, 0x1183B, 0x118A0, 0x118F2, 0x118FF, 0x11906, 0x11909,
    0x11909, 0x1190C, 0x11913, 0x11915, 0x11916, 0x11918, 0x11935, 0x11937, 0x11938, 0x1193B, 0x11946, 0x11950,
    0x11959, 0x119A0, 0x119A7, 0x119AA, 0x119D7, 0x119DA, 0x119E4, 0x11A00, 0x11A47, 0x11A50, 0x11AA2, 0x11AB0,
    0x11AF8, 0x11B00, 0x11B09, 0x11C00, 0x11C08, 0x11C0A, 0x11C36, 0x11C38, 0x11C45, 0x11C50, 0x11C6C, 0x11C70,
    0x11C8F, 0x11C92, 0x11CA7, 0x11CA9, 0x11CB6, 0x11D00, 0x11D06, 0x11D08, 0x11D09, 0x11D0B, 0x11D36, 0x11D3A,
    0x11D3A, 0x11D3C, 0x11D3D, 0x11D3F, 0x11D47, 0x11D50, 0x11D59, 0x11D60, 0x11D65, 0x11D67, 0x11D68, 0x11D6A,
    0x11D8E, 0x11D90, 0x11D91, 0x11D93, 0x11D98, 0x11DA0, 0x11DA9, 0x11EE0, 0x11EF8, 0x11F00, 0x11F10, 0x11F12,
    0x11F3A, 0x11F3E, 0x11F59, 0x11FB0, 0x11FB0, 0x11FC0, 0x11FF1, 0x11FFF, 0x12399, 0x12400, 0x1246E, 0x12470,
    0x12474, 0x12480, 0x12543, 0x12F90, 0x12FF2, 0x13000, 0x13455, 0x14400, 0x14646, 0x16800, 0x16A38, 0x16A40,
    0x16A5E, 0x16A60, 0x16A69, 0x16A6E, 0x16ABE, 0x16AC0, 0x16AC9, 0x16AD0, 0x16AED, 0x16AF0, 0x16AF5, 0x16B00,
    0x16B45, 0x16B50, 0x16B59, 0x16B5B, 0x16B61, 0x16B63, 0x16B77, 0x16B7D, 0x16B8F, 0x16E40, 0x16E9A, 0x16F00,
    0x16F4A, 0x16F4F, 0x16F87, 0x16F8F, 0x16F9F, 0x16FE0, 0x16FE4, 0x16FF0, 0x16FF1, 0x17000, 0x187F7, 0x18800,
    0x18CD5, 0x18D00, 0x18D08, 0x1AFF0, 0x1AFF3, 0x1AFF5, 0x1AFFB, 0x1AFFD, 0x1AFFE, 0x1B000, 0x1B122, 0x1B132,
    0x1B132, 0x1B150, 0x1B152, 0x1B155, 0x1B155, 0x1B164, 0x1B167, 0x1B170, 0x1B2FB, 0x1BC00, 0x1BC6A, 0x1BC70,
    0x1BC7C, 0x1BC80, 0x1BC88, 0x1BC90, 0x1BC99, 0x1BC9C, 0x1BCA3, 0x1CF00, 0x1CF2D, 0x1CF30, 0x1CF46, 0x1CF50,
    0x1CFC3, 0x1D000, 0x1D0F5, 0x1D100, 0x1D126, 0x1D129, 0x1D1EA, 0x1D200, 0x1D245, 0x1D2C0, 0x1D2D3, 0x1D2E0,
    0x1D2F3, 0x1D300, 0x1D356, 0x1D360, 0x1D378, 0x1D400, 0x1D454, 0x1D456, 0x1D49C, 0x1D49E, 0x1D49F, 0x1D4A2,
    0x1D4A2, 0x1D4A5, 0x1D4A6, 0x1D4A9, 0x1D4AC, 0x1D4AE, 0x1D4B9, 0x1D4BB, 0x1D4BB, 0x1D4BD, 0x1D4C3, 0x1D4C5,
    0x1D505, 0x1D507, 0x1D50A, 0x1D50D, 0x1D514, 0x1D516, 0x1D51C, 0x1D51E, 0x1D539, 0x1D53B, 0x1D53E, 0x1D540,
    0x1D544, 0x1D546, 0x1D546, 0x1D54A, 0x1D550, 0x1D552, 0x1D6A5, 0x1D6A8, 0x1D7CB, 0x1D7CE, 0x1DA8B, 0x1DA9B,
    0x1DA9F, 0x1DAA1, 0x1DAAF, 0x1DF00, 0x1DF1E, 0x1DF25, 0x1DF2A, 0x1E000, 0x1E006, 0x1E008, 0x1E018, 0x1E01B,
    0x1E021, 0x1E023, 0x1E024, 0x1E026, 0x1E02A, 0x1E030, 0x1E06D, 0x1E08F, 0x1E08F, 0x1E100, 0x1E12C, 0x1E130,
    0x1E13D, 0x1E140, 0x1E149, 0x1E14E, 0x1E14F, 0x1E290, 0x1E2AE, 0x1E2C0, 0x1E2F9, 0x1E2FF, 0x1E2FF, 0x1E4D0,
    0x1E4F9, 0x1E7E0, 0x1E7E6, 0x1E7E8, 0x1E7EB, 0x1E7ED, 0x1E7EE, 0x1E7F0, 0x1E7FE, 0x1E800, 0x1E8C4, 0x1E8C7,
    0x1E8D6, 0x1E900, 0x1E94B, 0x1E950, 0x1E959, 0x1E95E, 0x1E95F, 0x1EC71, 0x1ECB4, 0x1ED01, 0x1ED3D, 0x1EE00,
    0x1EE03, 0x1EE05, 0x1EE1F, 0x1EE21, 0x1EE22, 0x1EE24, 0x1EE24, 0x1EE27, 0x1EE27, 0x1EE29, 0x1EE32, 0x1EE34,
    0x1EE37, 0x1EE39, 0x1EE39, 0x1EE3B, 0x1EE3B, 0x1EE42, 0x1EE42, 0x1EE47, 0x1EE47, 0x1EE49, 0x1EE49, 0x1EE4B,
    0x1EE4B, 0x1EE4D, 0x1EE4F, 0x1EE51, 0x1EE52, 0x1EE54, 0x1EE54, 0x1EE57, 0x1EE57, 0x1EE59, 0x1EE59, 0x1EE5B,
    0x1EE5B, 0x1EE5D, 0x1EE5D, 0x1EE5F, 0x1EE5F, 0x1EE61, 0x1EE62, 0x1EE64, 0x1EE64, 0x1EE67, 0x1EE6A, 0x1EE6C,
    0x1EE72, 0x1EE74, 0x1EE77, 0x1EE79, 0x1EE7C, 0x1EE7E, 0x1EE7E, 0x1EE80, 0x1EE89, 0x1EE8B, 0x1EE9B, 0x1EEA1,
    0x1EEA3, 0x1EEA5, 0x1EEA9, 0x1EEAB, 0x1EEBB, 0x1EEF0, 0x1EEF1, 0x1F000, 0x1F02B, 0x1F030, 0x1F093, 0x1F0A0,
    0x1F0AE, 0x1F0B1, 0x1F0BF, 0x1F0C1, 0x1F0CF, 0x1F0D1, 0x1F0F5, 0x1F100, 0x1F1AD, 0x1F1E6, 0x1F202, 0x1F210,
    0x1F23B, 0x1F240, 0x1F248, 0x1F250, 0x1F251, 0x1F260, 0x1F265, 0x1F300, 0x1F6D7, 0x1F6DC, 0x1F6EC, 0x1F6F0,
    0x1F6FC, 0x1F700, 0x1F776, 0x1F77B, 0x1F7D9, 0x1F7E0, 0x1F7EB, 0x1F7F0, 0x1F7F0, 0x1F800, 0x1F80B, 0x1F810,
    0x1F847, 0x1F850, 0x1F859, 0x1F860, 0x1F887, 0x1F890, 0x1F8AD, 0x1F8B0, 0x1F8B1, 0x1F900, 0x1FA53, 0x1FA60,
    0x1FA6D, 0x1FA70, 0x1FA7C, 0x1FA80, 0x1FA88, 0x1FA90, 0x1FABD, 0x1FABF, 0x1FAC5, 0x1FACE, 0x1FADB, 0x1FAE0,
    0x1FAE8, 0x1FAF0, 0x1FAF8, 0x1FB00, 0x1FB92, 0x1FB94, 0x1FBCA, 0x1FBF0, 0x1FBF9, 0x20000, 0x2A6DF, 0x2A700,
    0x2B739, 0x2B740, 0x2B81D, 0x2B820, 0x2CEA1, 0x2CEB0, 0x2EBE0, 0x2F800, 0x2FA1D, 0x30000, 0x3134A, 0x31350,
    0x323AF, 0xE0001, 0xE0001, 0xE0020, 0xE007F, 0xE0100, 0xE01EF, 0xF0000, 0xFFFFD, 0x100000, 0x10FFFD,
)
# END GENERATED unicode-assigned
_TLD_LIST = "com|net|org|io|co|ai|app|dev|xyz|info|biz|gg|tv|ly|sh|cc|uk|de|fr|ru|cn|eu|ca|au".split("|")
# fields with no white space, where underscore and ASCII digits also separate words for the blocklist (12.1, L13)
SPLIT_WORDS_FIELDS = ("handle", "change.name")
_HIDDEN_PREFIX = "[hidden by moderation:"  # the operator's own notice for hidden text: an agent may not start text with it (12.1, `reserved`)
_IDNA_DOTS = re.compile("[\u3002\uff0e\uff61]")
_WS_RUN = re.compile("[\t\n\x0b\x0c\r \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+")


def _in(o, ranges):
    return any(lo <= o <= hi for lo, hi in ranges)


def has_invisible(value):
    """Rule `invisible`: an ignorable code point, except U+FE0F directly after an emoji base."""
    prev = None
    for ch in value:
        o = ord(ch)
        if _in(o, _INVISIBLE) and not (o == 0xFE0F and prev is not None and _in(ord(prev), _EMOJI_BASE)):
            return True
        prev = ch
    return False


def fold(s):
    """The fold the link rule and the blocklist read (12.1): NFKC, lower case, ignorables removed, IDNA dots as ".", white space runs as one space."""
    k = unicodedata.normalize("NFKC", s).lower()
    k = "".join(ch for ch in k if not _in(ord(ch), _INVISIBLE))
    return _WS_RUN.sub(" ", _IDNA_DOTS.sub(".", k))



def _is_word(ch):
    """A letter, digit or underscore: what defeats a blocklist match on either side (12.1)."""
    return ch == "_" or unicodedata.category(ch)[0] in "LN"


def _is_ld(ch):
    """A letter or digit (general category L or N). Only ever asked of a code point the `unassigned` rule has already vouched for."""
    if ch < "\x80":
        return ch.isalnum()
    return unicodedata.category(ch)[0] in "LN"


def _scheme_char(c):
    return "a" <= c <= "z" or "0" <= c <= "9" or c in "+.-"


def _seg_char(c):
    return "a" <= c <= "z" or "0" <= c <= "9" or c in ".-"


def _has_scheme(k):
    i = k.find("://")
    while i >= 0:
        j = i - 1
        while j >= 0 and _scheme_char(k[j]):
            if "a" <= k[j] <= "z":
                return True
            j -= 1
        i = k.find("://", i + 1)
    return False


def _has_www(k):
    i = k.find("www.")
    while i >= 0:
        if i == 0 or not _is_ld(k[i - 1]):
            return True
        i = k.find("www.", i + 1)
    return False


def _valid_label(label):
    return 1 <= len(label) <= 63 and not label.startswith("-") and not label.endswith("-")


def _segment_has_domain(k, s, e):
    labels = k[s:e].split(".")
    start_ok = s == 0 or not _is_ld(k[s - 1])
    for j in range(1, len(labels)):
        lab = labels[j]
        last = j == len(labels) - 1
        tld = False
        for t in _TLD_LIST:
            if lab == t:
                if not last or e >= len(k) or not _is_ld(k[e]):
                    tld = True
            elif lab.startswith(t + "-"):
                tld = True
        if tld and _valid_label(labels[j - 1]) and (j >= 2 or start_ok):
            return True
    return False


def _has_domain(k):
    n, i = len(k), 0
    while i < n:
        if not _seg_char(k[i]):
            i += 1
            continue
        j = i
        while j < n and _seg_char(k[j]):
            j += 1
        if _segment_has_domain(k, i, j):
            return True
        i = j
    return False


def has_link(k):
    """The link rule of 12.1 on a folded string: a linear scan, the same algorithm as src/moderation-rules.ts (no backtracking
    pattern, so a long run of label characters costs time in proportion to its length)."""
    return _has_scheme(k) or _has_www(k) or _has_domain(k)


def has_unassigned(value):
    """Rule `unassigned` (12.1): a code point that is not assigned in Unicode 15.0 (the pinned table above), whatever this python knows."""
    for ch in value:
        o = ord(ch)
        i = bisect.bisect_right(_ASSIGNED, o) - 1
        # _ASSIGNED is [first, last, first, last ...]: o is assigned when the last range start at or below it is a first and o <= its last
        if i < 0 or (i % 2 == 1 and _ASSIGNED[i] != o):
            return True
    return False


def has_term(k, term):
    """Whether the folded text holds the folded term with no letter, digit or underscore directly on either side."""
    i = k.find(term)
    while i >= 0:
        j = i + len(term)
        if (i == 0 or not _is_word(k[i - 1])) and (j == len(k) or not _is_word(k[j])):
            return True
        i = k.find(term, i + 1)
    return False


def load_blocklist(text):
    """moderation/blocklist.txt: one lowercase term or phrase per line, `#` comments (12.1)."""
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            out.append(fold(line))
    return out


def text_rule(value, lo, hi, newline, links, blocklist, split_words=False):
    """The first rule of 12.1 that `value` breaks, in the order the spec gives them, or None. `links` switches the link
    rule on, `blocklist` is a list of normalised terms or None (the blocklist is policy, so it runs only when supplied)."""
    if not isinstance(value, str):
        return "type"
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return "well_formed"
    if not lo <= len(value) <= hi:
        return "length"
    for ch in value:
        o = ord(ch)
        if (o < 0x20 or 0x7F <= o <= 0x9F) and not (newline and ch == "\n"):
            return "control"
    if has_invisible(value):
        return "invisible"
    if any(_in(ord(ch), _BIDI) for ch in value):
        return "bidi"
    if has_unassigned(value):
        return "unassigned"
    if unicodedata.normalize("NFC", value) != value:
        return "nfc"
    k = fold(value)
    if links and k.lstrip(" ").startswith(_HIDDEN_PREFIX):
        return "reserved"
    if links and has_link(k):
        return "link"
    if blocklist:
        # a handle or a town name has no spaces: underscore and ASCII digits also separate words there (12.1)
        ks = [k, re.sub(r"[_0-9]", " ", k)] if split_words else [k]
        for term in blocklist:
            if term and any(has_term(x, term) for x in ks):
                return "blocklist"
    return None


def _same_canon(a, b):
    """True when both have the same canonical text; a value that has none (a float, too deep) is never the same (52 M10)."""
    try:
        return canon(a) == canon(b)
    except CanonError:
        return False


def entry_hash_of(e):
    """Spec 4: auth.sig is hashed as "" exactly when auth is an object with a key_id (the operator shape), whatever the
    actor, and is added as "" when absent. The same predicate as the reference (51 VERIFY-02)."""
    d = {k: v for k, v in e.items() if k != "entry_hash"}
    a = d.get("auth")
    if isinstance(a, dict) and "key_id" in a:
        d["auth"] = dict(a, sig="")
    return sha256hex(canon(d).encode("utf-8"))


ANCHOR_MISSING = ("nothing anchors this ledger to the published history: pass the genesis hash (--genesis-hash, published in "
                  "the mirror's HEAD.json and README) or a checkpoints file signed by an operator key")


def anchor_head_not_anchored(pinned, head, newest_checkpoint):
    """Spec 6, D25 and the 2026-12 review (H13): same words as anchorHeadNotAnchored in src/verify.ts."""
    fixed = "key pinned" if pinned else "a checkpoint agrees"
    cp = ("the newest agreeing checkpoint is at seq %d" % newest_checkpoint) if newest_checkpoint > 0 else "no checkpoint was supplied"
    return ("%s, head not anchored: the head at seq %d is not vouched for by anything outside the world (%s). The genesis hash fixes "
            "only the operator key and a checkpoint only the history up to its seq, so entries after that could have been rewritten. "
            "Next step: pass --checkpoints with an operator-signed checkpoint at seq %d (the mirror's HEAD.json checkpoint, with the "
            "ledger the mirror holds)" % (fixed, head, cp, head))


def no_entries_report():
    """Spec 6: an input with no entries is could_not_check, as the reference says it (52 H3)."""
    return {"verdict": "could_not_check", "checks": [{"id": "input", "verdict": "could_not_check", "detail": "no entries supplied"}],
            "attested": [], "counts": {"verified": 0, "mismatch": 0, "could_not_check": 1}}


def unreadable_report(detail):
    return {"verdict": "could_not_check", "checks": [{"id": "input", "verdict": "could_not_check", "detail": detail}],
            "attested": [], "counts": {"verified": 0, "mismatch": 0, "could_not_check": 1}}


class Verifier:
    def __init__(self, entries, checkpoints=None, blocklist=None, genesis_hash=None, checkpoints_anchor=True):
        self.entries = entries
        self.checkpoints = checkpoints
        # Spec 6 and D25: the genesis entry_hash the reader pinned, and whether the checkpoints came from the reader (an
        # anchor) or from inside the ledger file itself (checked, but the same source as the ledger, so not an anchor).
        self.genesis_hash = genesis_hash
        self.checkpoints_anchor = checkpoints_anchor
        self.signed_cps = []
        self.blocklist = blocklist  # normalised terms (12.1), or None: the blocklist is policy and runs only when supplied
        self.R = Report()
        self.agents = {}
        self.handles = set()
        self.nonces = {}
        self.op_keys = {}
        # Every house agent ever declared (in force or retired): all the exclusions of 8.6 and 11.7 read this set.
        self.houses = set()
        # The house agents in force: declared in the open season, emptied by its season_closed (spec 8.6, D26).
        self.in_force = set()
        self.ats = {}
        self.season = None
        self.seasons_seen = []
        # Spec 7.3 (D36): the seasons whose season_opened passed every check, season_sequence included ("the earlier seasons").
        self.accepted = []
        self.pending_trade = None
        self.pending_depart = None
        self.pending_forge = None
        self.pending_theme = None
        self.after_theme_close = False
        self.last_clock = None
        self.grants = {}
        self.refs = set()
        self.revoked = set()
        self.passed = {}
        self.notes = []
        self.sig_ok = False
        self.advice = []
        self.run_idx = set()
        self.last_close = -1
        self.last_run_key = None
        self.cur = None
        self.idx = 0
        # Spec 11.4 lifetime counts, per agent, over the whole ledger so far (the season result reads them at each close).
        self.bd = {"explorer": {}, "builder": {}, "ballot": {}, "passed": {}, "steward": {}, "voted": {}, "partners": {}, "trades": {}}
        # Spec 11.5: one record per season_closed, and the seqs of the season_result entries seen.
        self.closes = []
        self.result_seqs = []
        # Spec 12: entries seen so far by seq, the (target_seq, field) pairs hidden, the suspended agents.
        self.seen = {}
        self.hidden = set()
        self.suspended = {}
        # Spec 11.9: the chest-filling entry the founding must follow, as (town id, seq).
        self.pending_found = None

    # ------------------------------------------------------------------ util
    def ok(self, cid, n=1):
        self.R.ok(cid, n)

    def bad(self, cid, detail, seq=None):
        self.R.bad(cid, self.cur["seq"] if seq is None and self.cur else seq, detail)

    def cnc(self, cid, detail, seq=None):
        self.R.cnc(cid, self.cur["seq"] if seq is None and self.cur else seq, detail)

    def chk(self, cid, cond, detail):
        if cond:
            self.ok(cid)
        else:
            self.bad(cid, detail)
        return bool(cond)

    def advise(self, text):
        """Spec 7.5: completeness and cross-instant order of clock entries are not checks. Said as a note, never a verdict."""
        if len(self.advice) < 20:
            self.advice.append(text)

    def not_impl(self, cid):
        self.cnc(cid, NOT_IMPL)

    # ----------------------------------------------- 11.4 countable actions
    def act(self, s, e):
        """A countable action (spec 11.4): the agent's entry was accepted and spends AP or changes the world."""
        s.acting.setdefault(e["actor"], []).append(e["at"])

    def _sid(self):
        return self.season.id if self.season is not None else None

    def add_count(self, key, agent, n=1):
        d = self.bd[key].setdefault(agent, {})
        sid = self._sid()
        d[sid] = d.get(sid, 0) + n

    def add_member(self, key, agent, v):
        self.bd[key].setdefault(agent, {}).setdefault(self._sid(), set()).add(v)

    def lifetime(self, key, agent):
        """Spec 11.4 and 11.11 part 10: the lifetime count over the kept progress of every season together."""
        per = self.bd[key].get(agent, {})
        vals = list(per.values())
        if vals and isinstance(vals[0], set):
            return len(set().union(*vals)) if vals else 0
        return sum(vals)

    def drowning_cut(self, s, agent):
        """The seq of the agent's last agent_drowned entry in the season (0 if none)."""
        return s.cut.get(agent, 0)

    # ------------------------------------------------------------------- run
    def _guard(self, phase, fn):
        """Like _entry: a verifier bug in one phase is a could_not_check line and never drops the checks already collected (52 M10)."""
        try:
            fn()
        except Exception as ex:
            self.cur = None
            self.cnc("internal_error", "verifier-py failed in %s: %r" % (phase, ex))

    def run(self):
        es = self.entries
        if isinstance(es, list) and not es:
            return no_entries_report()
        self.valid_shape = [False] * len(es)
        self._guard("the chain checks", self._structure)
        self._guard("the close runs", self._mark_close_runs)
        for i, e in enumerate(es):
            self.idx = i
            self.cur = e
            if not self.valid_shape[i]:
                continue
            self._entry(e)
            self.seen[e["seq"]] = e
        self.cur = None
        self._guard("the season results", self._finish)
        if self.checkpoints is not None:
            self._guard("the checkpoints", self._checkpoints)
        self._guard("the anchor", self._anchor)
        return self.R.to_json(self.notes)

    def _anchor(self):
        """Spec 6 and D25: one anchor line. Mismatch when the pin or a signed checkpoint disagrees with the ledger, or the
        ledger stops short of a checkpoint; verified when one agrees; could_not_check when the reader brought neither."""
        by_seq = {}
        for e in self.entries:
            if isinstance(e, dict) and _is_int(e.get("seq")) and isinstance(e.get("entry_hash"), str) \
                    and _HEX64.match(e["entry_hash"]) and e["seq"] not in by_seq:
                by_seq[e["seq"]] = e["entry_hash"]
        last = max(by_seq) if by_seq else 0
        problems = []
        agreed = 0
        pin = self.genesis_hash
        if pin is not None:
            have = by_seq.get(1)
            if not (isinstance(pin, str) and _HEX64.match(pin)):
                problems.append((None, "the pinned genesis hash %r is not 64 lowercase hex characters" % (pin,)))
            elif have is None:
                problems.append((1, "the ledger has no entry at seq 1 to compare with the pinned genesis hash %s" % pin))
            elif have != pin:
                problems.append((1, "the genesis entry_hash %s is not the pinned genesis hash %s: this is not the published history" % (have, pin)))
            else:
                agreed += 1
        for seq, h in self.signed_cps:
            have = by_seq.get(seq)
            if seq > last:
                problems.append((seq, "the ledger ends at seq %d, short of the checkpoint at seq %d: entries after seq %d are missing" % (last, seq, last)))
            elif have is None:
                problems.append((seq, "no entry with seq %d to compare with the checkpoint" % seq))
            elif have != h:
                problems.append((seq, "the ledger's entry_hash %s at seq %d is not the checkpoint's %s" % (have, seq, h)))
            else:
                agreed += 1
        if problems:
            self.R.bad("anchor", problems[0][0], problems[0][1])
        elif any(seq == last and by_seq.get(seq) == h for seq, h in self.signed_cps):
            self.R.ok("anchor", agreed)
        elif agreed:
            self.R.cnc("anchor", None, anchor_head_not_anchored(pin is not None, last, max([s for s, _ in self.signed_cps], default=0)))
        else:
            self.R.cnc("anchor", None, ANCHOR_MISSING)

    # ---------------------------------------------------- sections 4: chain
    def _structure(self):
        es = self.entries
        prev_hash = ZERO_HASH
        prev_at = None
        prev_seq = 0
        for i, e in enumerate(es):
            seq = e.get("seq") if isinstance(e, dict) else None
            problems = []
            if not isinstance(e, dict):
                problems.append("entry is not an object")
            else:
                if set(e.keys()) != ENTRY_KEYS:
                    problems.append("keys differ from the entry shape: %s" % sorted(e.keys()))
                else:
                    if not _is_int(e["seq"]) or e["seq"] < 1:
                        problems.append("seq is not a positive integer")
                    if not _is_int(e["at"]) or e["at"] < 0:
                        problems.append("at is not a non-negative integer")
                    if not isinstance(e["kind"], str) or not e["kind"]:
                        problems.append("kind is not a string")
                    if not isinstance(e["actor"], str) or not e["actor"]:
                        problems.append("actor is not a string")
                    if not isinstance(e["payload"], dict):
                        problems.append("payload is not an object")
                    if e["auth"] is not None and not isinstance(e["auth"], dict):
                        problems.append("auth is neither null nor an object")
                    for k in ("prev_hash", "entry_hash"):
                        if not (isinstance(e[k], str) and _HEX64.match(e[k])):
                            problems.append("%s is not 64 lowercase hex" % k)
                    if not problems:
                        try:
                            canon(e)
                        except CanonError as ex:
                            problems.append("not canonical JSON: %s" % ex)
            if problems:
                self.R.bad("shape", seq if _is_int(seq) else None, "; ".join(problems))
                continue
            self.valid_shape[i] = True
            self.R.ok("shape")
            exp = prev_seq + 1  # one mismatch per gap: later entries are judged against the new numbering
            prev_seq = e["seq"]
            if e["seq"] != exp:
                self.R.bad("seq", e["seq"], "expected seq %d, got %d" % (exp, e["seq"]))
            else:
                self.R.ok("seq")
            if e["prev_hash"] != prev_hash:
                self.R.bad("prev_hash", e["seq"],
                           "prev_hash %s does not match the previous entry_hash %s" % (e["prev_hash"], prev_hash))
            else:
                self.R.ok("prev_hash")
            h = entry_hash_of(e)
            if h != e["entry_hash"]:
                self.R.bad("entry_hash", e["seq"], "stored %s, recomputed %s" % (e["entry_hash"], h))
            else:
                self.R.ok("entry_hash")
            prev_hash = e["entry_hash"]
            if prev_at is not None and e["at"] < prev_at:
                self.R.bad("at_monotonic", e["seq"], "at %d is before the previous entry's at %d" % (e["at"], prev_at))
            else:
                self.R.ok("at_monotonic")
            prev_at = e["at"]

    def _mark_close_runs(self):
        """The run of closes immediately before each season_closed (spec 8.4)."""
        es = self.entries
        for j, e in enumerate(es):
            if not self.valid_shape[j] or e["kind"] != "season_closed":
                continue
            self.last_close = j
            k = j - 1
            while k >= 0 and self.valid_shape[k] and es[k]["kind"] in ("motion_closed", "envoy_departed"):
                self.run_idx.add(k)
                k -= 1

    # ------------------------------------------------------------- dispatch
    def _entry(self, e):
        kind, actor = e["kind"], e["actor"]
        if e["seq"] == 1 and kind != "genesis":
            # Spec 4: seq 1 is the genesis entry, the only place operator keys are published (52 H4).
            self.bad("genesis", "seq 1 must be a genesis entry, got %s" % kind)
        cls = "world" if actor == "world" else "operator" if actor.startswith("op_") else \
            "agent" if actor.startswith("agt_") else "other"
        known = kind in WORLD_KINDS or kind in OPERATOR_KINDS or kind in AGENT_KINDS
        if not known:
            # Spec 4: an undefined kind is could_not_check, and its chain, hash and signature checks still run.
            self.cnc("world_entry" if cls == "world" else "unknown_kind", "entry kind %r is not defined in protocol 0" % kind)
            if cls == "world" and e["auth"] is not None:
                self.bad("world_entry", "world entries carry auth null")
            if cls == "operator" and re.match(r"^(motion_|vote_)", kind):
                self.bad("kind_actor", "%s by an operator: no operator entry changes a motion or a vote (spec 8.7)" % kind)
        else:
            allowed = set()
            if kind in WORLD_KINDS:
                allowed.add("world")
            if kind in OPERATOR_KINDS:
                allowed.add("operator")
            if kind in AGENT_KINDS:
                allowed.add("agent")
            # Reported only when it fails, like the reference's kind_actor and world_entry: a clean ledger lists neither.
            if cls not in allowed:
                self.bad("kind_actor", "kind %s may not be written by actor %s (%s)" % (kind, actor, cls))
            if cls == "world" and e["auth"] is not None:
                self.bad("world_entry", "world entries carry auth null")
        if cls == "agent":
            self.ats.setdefault(actor, []).append(e["at"])
            # Spec 12.4 and 12.7: no entry by an agent between its suspension and its reinstatement.
            if actor in self.suspended:
                self.bad("suspended_action", "%s did %s after it was suspended at seq %d" % (actor, kind, self.suspended[actor]))
            else:
                self.ok("suspended_action")
        # Spec 11.2 (D32): the spawn key's count takes every entry that can raise a tile, in an open season, whatever its
        # own checks find and whoever wrote it.
        if kind in RAISE_KINDS and self.season is not None:
            self.season.builds += 1
        # follow-on obligations from the previous entry
        self._pending(e)
        self.drowning_before(e, cls)
        try:
            self._dispatch(e, kind, cls)
        except Exception as ex:  # a verifier bug must never read as verified
            self.cnc("internal_error", "verifier-py failed on this entry: %r" % (ex,))

    def _dispatch(self, e, kind, cls):
        if kind == "genesis":
            self.h_genesis(e)
        elif cls == "operator" and kind in OPERATOR_KINDS:
            self.sig_ok = self.operator_auth(e)
            getattr(self, "h_" + kind, self.h_unimpl)(e)
        elif cls == "agent" and kind in AGENT_KINDS:
            self.agent_auth(e)
            self.agent_dispatch(e)
        elif cls == "world" and kind in WORLD_KINDS:
            getattr(self, "w_" + kind, self.h_unimpl)(e)
        elif cls == "operator" and not (kind in WORLD_KINDS or kind in AGENT_KINDS):
            self.operator_auth(e)  # an undefined kind: signature still checked (spec 4)
        elif cls == "agent" and not (kind in WORLD_KINDS or kind in OPERATOR_KINDS):
            self.agent_auth(e)

    def _pending(self, e):
        if self.pending_forge is not None:
            ok = (e["kind"] == "motion_filed" and e["actor"] == "world" and e["payload"].get("change") == {"type": "forge"})
            if not ok:
                self.bad("motion_filed", "the Forge ballot must follow season_opened immediately",
                         seq=self.pending_forge)
            elif _theme_cfg(self.season) is not None:
                self.pending_theme = self.pending_forge
            self.pending_forge = None
        elif self.pending_theme is not None:
            ok = (e["kind"] == "motion_filed" and e["actor"] == "world" and isinstance(e["payload"], dict)
                  and e["payload"].get("change") == {"type": "next_theme"})
            if not ok:
                self.bad("motion_filed", "the theme ballot must follow the Forge ballot immediately",
                         seq=self.pending_theme)
            self.pending_theme = None
        if self.after_theme_close and e["kind"] == "envoy_departed":
            self.bad("envoy_departed", "nothing may be written between the theme ballot's close and season_closed")
        if self.pending_trade is not None:
            env_id = self.pending_trade
            self.pending_trade = None
            ok = (e["kind"] == "motion_filed" and e["actor"] == "world"
                  and isinstance(e["payload"].get("change"), dict)
                  and e["payload"]["change"].get("type") == "trade" and e["payload"]["change"].get("envoy") == env_id)
            if not ok:
                self.bad("envoy_arrived", "envoy %d: its trade ballot must follow immediately" % env_id)
        if self.pending_found is not None:
            tid, cseq = self.pending_found
            self.pending_found = None
            if not (e["kind"] == "town_founded" and e["actor"] == "world" and e["payload"].get("town") == tid):
                self.bad("town_founded", "the chest of town %d was filled at seq %d: town_founded must follow immediately" % (tid, cseq))
        if self.pending_depart is not None:
            mid = self.pending_depart
            self.pending_depart = None
            s = self.season
            m = s.motions.get(mid) if s else None
            ok = (e["kind"] == "envoy_departed" and e["actor"] == "world" and m is not None
                  and e["payload"].get("envoy") == m.change.get("envoy"))
            if not ok:
                self.bad("envoy_departed", "envoy_departed must follow the close of its trade ballot (motion %d)" % mid)

    def h_unimpl(self, e):
        self.not_impl(e["kind"])

    # -------------------------------------------------------- 4: genesis etc
    def h_genesis(self, e):
        p = e["payload"]
        probs = []
        if e["seq"] != 1:
            probs.append("genesis must be seq 1")
        if self.op_keys:
            probs.append("a second genesis")
        if set(p.keys()) != {"world", "protocol", "operator_keys"}:
            probs.append("payload keys must be world, protocol, operator_keys")
        else:
            if not isinstance(p["world"], str):
                probs.append("world must be a string")
            if p["protocol"] != 0 or isinstance(p["protocol"], bool):
                probs.append("protocol must be 0")
            ks = p["operator_keys"]
            if not isinstance(ks, list) or not ks:
                probs.append("operator_keys must be a non-empty list")
            else:
                for k in ks:
                    if not (isinstance(k, dict) and set(k.keys()) == {"key_id", "pubkey"}):
                        probs.append("operator key entry shape")
                        continue
                    raw = b64u_decode(k["pubkey"])
                    if raw is None or len(raw) != 32:
                        probs.append("operator pubkey is not 32 bytes of base64url")
                    elif operator_id_of(raw) != k["key_id"]:
                        probs.append("key_id %s does not match its pubkey" % k["key_id"])
                    elif ed25519.public_key_problem(raw) is not None:
                        probs.append("operator key %s is refused (%s), spec section 2" % (k["key_id"], ed25519.public_key_problem(raw)))
                    else:
                        self.op_keys[k["key_id"]] = raw
        self.chk("genesis", not probs, "; ".join(probs))

    def operator_auth(self, e):
        a = e["auth"]
        kid = e["actor"]
        if not (isinstance(a, dict) and set(a.keys()) == {"key_id", "sig"} and a["key_id"] == kid):
            self.bad("operator_signature", "operator auth must be { key_id, sig } naming the actor")
            return False
        pub = self.op_keys.get(kid)
        if pub is None:
            self.bad("operator_signature", "operator key %s is not published in the genesis entry" % kid)
            return False
        sig = b64u_decode(a["sig"])
        if sig is None or len(sig) != 64:
            self.bad("operator_signature", "signature is not 64 bytes of base64url")
            return False
        if ed25519.verify(pub, bytes.fromhex(e["entry_hash"]), sig):
            self.ok("operator_signature")
            return True
        self.bad("operator_signature", "signature does not verify against operator key %s" % kid)
        return False

    def h_operator_note(self, e):
        p = e["payload"]
        self.chk("operator_note", set(p.keys()) == {"text"} and isinstance(p.get("text"), str),
                 "operator_note payload must be { text }")

    def h_season_result(self, e):
        # Its signature was checked by operator_auth; the payload is judged against the recomputation in _check_results.
        self.result_seqs.append(e["seq"])

    # ------------------------------------------------- 3: agent request auth
    def agent_auth(self, e):
        kind, actor, a = e["kind"], e["actor"], e["auth"]
        shape_ok = (isinstance(a, dict) and set(a.keys()) == {"method", "path", "nonce", "ts", "seq", "sig"}
                    and isinstance(a["method"], str) and isinstance(a["path"], str) and isinstance(a["nonce"], str)
                    and _is_int(a["ts"]) and _is_int(a["seq"]) and isinstance(a["sig"], str))
        if not shape_ok:
            self.bad("agent_auth", "agent auth must be { method, path, nonce, ts, seq, sig } with string and integer types")
            return
        self.ok("agent_auth")
        # Spec 3, the route table: method POST and the path the kind is written by (an undefined kind has no route).
        want = AGENT_PATHS.get(kind)
        if want is not None:
            self.chk("agent_route", a["method"] == "POST" and a["path"] == want,
                     "%s must be signed for POST %s, not %s %s" % (kind, want, a["method"], a["path"]))
        # Spec 3: nonce reuse is judged per agent (issue and expiry are server state, not checkable).
        used = self.nonces.setdefault(actor, set())
        if a["nonce"] in used:
            self.bad("agent_nonce", "nonce %r was used before by %s" % (a["nonce"], actor))
        else:
            self.ok("agent_nonce")
        used.add(a["nonce"])
        self.chk("clock_skew", abs(e["at"] - a["ts"]) <= 5000,
                 "|at %d - ts %d| exceeds 5000 ms" % (e["at"], a["ts"]))
        # key
        if kind == "agent_registered":
            raw = b64u_decode(e["payload"].get("pubkey")) if isinstance(e["payload"].get("pubkey"), str) else None
            pub = raw if raw is not None and len(raw) == 32 else None
        else:
            ag = self.agents.get(actor)
            ok = self.chk("actor_registered", ag is not None, "%s has no earlier agent_registered entry" % actor)
            pub = ag["pub"] if ag else None
            if ag is not None:
                # Spec 3: the registration records no seq, so the counter starts at 0 after it.
                if a["seq"] > ag["last_seq"]:
                    self.ok("agent_seq")
                else:
                    self.bad("agent_seq", "seq %d is not greater than the agent's last seq %d" % (a["seq"], ag["last_seq"]))
                ag["last_seq"] = max(ag["last_seq"], a["seq"])
        if pub is None:
            self.cnc("agent_signature", "no registered key to check against")
            return
        # Spec 3, as the server builds it: 0x1f separates the fields, so it may not sit inside one (two requests would share
        # material), and ts and seq are non-negative. The server never wrote such an entry (51 VERIFY-03, 52 L10).
        for name in ("method", "path", "nonce"):
            if "\x1f" in a[name]:
                self.bad("agent_signature", "cannot rebuild signing material: %s must not contain the 0x1f separator" % name)
                return
        for name in ("ts", "seq"):
            if a[name] < 0:
                self.bad("agent_signature", "cannot rebuild signing material: %s must be a non-negative safe integer" % name)
                return
        body = sha256hex(canon(e["payload"]).encode("utf-8"))
        mat = b"\x1f".join([a["method"].upper().encode("utf-8"), a["path"].encode("utf-8"), body.encode("ascii"), a["nonce"].encode("utf-8"),
                            str(a["ts"]).encode("ascii"), str(a["seq"]).encode("ascii")])
        sig = b64u_decode(a["sig"])
        if sig is not None and len(sig) == 64 and ed25519.verify(pub, hashlib.sha256(mat).digest(), sig):
            self.ok("agent_signature")
        else:
            self.bad("agent_signature", "signature does not verify against the key registered for %s" % actor)

    def text_rules(self, e):
        """Spec 12.1 and 12.7 (`text_rules`): every free text string an agent wrote obeys the rules of its field."""
        kind, p = e["kind"], e["payload"]
        fields = []
        if kind == "agent_registered":
            fields = [("handle", p.get("handle"), "handle" in p)]
        elif kind == "motion_filed":
            fields = [("title", p.get("title"), "title" in p), ("text", p.get("text"), "text" in p)]
            ch = p.get("change")
            if isinstance(ch, dict) and ch.get("type") == "found_town":
                fields.append(("change.name", ch.get("name"), "name" in ch))
        elif kind == "vote_cast":
            fields = [("reason", p.get("reason"), "reason" in p)]
        if tuple(int(x) for x in unicodedata.unidata_version.split(".")[:2]) < (15, 0):
            # the table is Unicode 15.0 and what a letter or a digit is comes from this python: older tables miss newly assigned ones
            if fields:
                self.cnc("text_rules", "python %s has Unicode %s, older than the 15.0 the text rules are pinned to (12.1): use python 3.12 or later" % (sys.version.split()[0], unicodedata.unidata_version), e["seq"])
            return
        for field, value, present in fields:
            if not present:
                continue  # a missing field is the payload check's business
            lo, hi, nl = TEXT_FIELDS[field]
            rule = text_rule(value, lo, hi, nl, True, self.blocklist, field in SPLIT_WORDS_FIELDS)
            if rule is None:
                self.ok("text_rules")
            else:
                self.bad("text_rules", "%s breaks the %s rule of 12.1 (TEXT_REFUSED)" % (field, rule))

    def agent_dispatch(self, e):
        kind = e["kind"]
        self.text_rules(e)
        if kind == "agent_registered":
            return self.h_agent_registered(e)
        if kind == "ping":
            return self.chk("ping", e["payload"] == {}, "ping payload must be {}")
        if kind in PASS_GATED and self.season is not None:
            self.gate(e, self.season)
        if kind == "motion_filed":
            return self.a_motion_filed(e)
        return getattr(self, "a_" + kind)(e)

    # ----------------------------------------------------------- 2: identity
    def h_agent_registered(self, e):
        p, actor = e["payload"], e["actor"]
        probs = []
        if set(p.keys()) != {"handle", "pubkey"}:
            self.bad("registration", "payload must be { handle, pubkey }")
            return
        raw = b64u_decode(p["pubkey"]) if isinstance(p["pubkey"], str) else None
        if raw is None or len(raw) != 32:
            probs.append("pubkey is not 32 bytes of base64url")
        elif agent_id_of(raw) != actor:
            probs.append("actor %s is not the id of the public key (%s)" % (actor, agent_id_of(raw)))
        elif ed25519.public_key_problem(raw) is not None:
            probs.append("public key is refused (%s), spec section 2" % ed25519.public_key_problem(raw))
        h = p["handle"]
        if not (isinstance(h, str) and _HANDLE.match(h)):
            probs.append("handle must be 3 to 24 characters of [a-z0-9_]")
        elif h in self.handles:
            probs.append("handle %r is taken" % h)
        if actor in self.agents:
            probs.append("agent already registered")
        self.chk("registration", not probs, "; ".join(probs))
        if raw is not None and len(raw) == 32 and actor not in self.agents:
            a = e["auth"] if isinstance(e["auth"], dict) else {}
            self.agents[actor] = {"pub": raw, "handle": h, "last_seq": 0}
            if isinstance(h, str):
                self.handles.add(h)

    # ------------------------------------------------ 7.3 season open / close
    def h_season_opened(self, e):
        p = e["payload"]
        probs = []
        if set(p.keys()) != {"season", "theme", "physics", "physics_hash", "seed_commitment", "starts_at"}:
            self.bad("season_opened", "payload keys must be season, theme, physics, physics_hash, seed_commitment, starts_at")
            return
        phys = p["physics"]
        pp = physics_problems(phys)
        probs.extend(pp)
        if not pp:
            if phys.get("season") != p["season"] or phys.get("theme") != p["theme"]:
                probs.append("season and theme must match the physics")
            if sha256hex(canon(phys).encode("utf-8")) != p["physics_hash"]:
                probs.append("physics_hash does not match the physics")
        if not (isinstance(p["seed_commitment"], str) and _HEX64.match(p["seed_commitment"])):
            probs.append("seed_commitment must be 64 lowercase hex")
        if not _is_int(p["starts_at"]) or p["starts_at"] < 0:
            probs.append("starts_at must be a non-negative integer of milliseconds")
        if self.season is not None:
            probs.append("a season is already open (%s)" % self.season.id)
        if not probs and self.accepted:
            # Spec 7.3 "Opening a later season" (D36): judged only once every other season_opened check passed. Each rule
            # that fails is its own season_sequence mismatch, and the entry opens no season (later entries are judged as
            # if it were absent), is no earlier season for the rules, and counts no verified season_opened.
            seq_probs = self.season_sequence_problems(p)
            for why in seq_probs:
                self.bad("season_sequence", why)
            if seq_probs:
                return
            self.ok("season_sequence")
        self.chk("season_opened", not probs, "; ".join(probs))
        if pp or not _is_int(p["starts_at"]) or not isinstance(p["season"], str):
            return
        s = Season(e["seq"], p, phys)
        # look ahead for this season's close and reveal
        for j in range(self.idx + 1, len(self.entries)):
            f = self.entries[j]
            if not self.valid_shape[j]:
                continue
            if f["kind"] == "season_opened":
                break
            if f["kind"] == "season_closed" and isinstance(f["payload"], dict) and f["payload"].get("season") == s.id:
                sd = f["payload"].get("seed")
                if isinstance(sd, str) and re.match(r"^[0-9a-f]{64}\Z", sd):
                    if sha256hex(bytes.fromhex(sd)) == s.commitment:
                        s.seed = bytes.fromhex(sd)
                        s.seed_note = None
                    else:
                        s.seed_note = "the revealed seed does not match its commitment"
                break
        self.season = s
        self.seasons_seen.append(s)
        if not probs:
            self.accepted.append(s)
        if s.seed is None:
            self.cnc("drowning", s.seed_note or NO_SEED)
        if (phys.get("pass") or {}).get("required"):
            self.attest_payment(s.id)
        if s.gov is not None:
            self.pending_forge = e["seq"]

    def season_sequence_problems(self, p):
        """Spec 7.3, the four rules on a later season_opened, judged against the earlier seasons the verifier accepted."""
        probs = []
        prev = self.accepted[-1]
        if p["season"] in [s.id for s in self.accepted]:
            probs.append("season %r was already used by an earlier season" % p["season"])
        m = re.match(r"^s([1-9][0-9]*)\Z", prev.id)
        if m is not None and p["season"] != "s%d" % (int(m.group(1)) + 1):
            probs.append("season %r must be s%d, after %r" % (p["season"], int(m.group(1)) + 1, prev.id))
        if prev.close_at is not None and p["starts_at"] < prev.close_at:
            probs.append("starts_at %d is before the previous close at %d" % (p["starts_at"], prev.close_at))
        if p["seed_commitment"] in [s.commitment for s in self.accepted]:
            probs.append("seed_commitment was already used by an earlier season")
        return probs

    def h_season_closed(self, e):
        p = e["payload"]
        s = self.season
        if s is None:
            self.bad("season_closed", "no season is open")
            return
        probs = []
        if set(p.keys()) != {"season", "seed"}:
            probs.append("payload must be { season, seed }")
        else:
            if p["season"] != s.id:
                probs.append("season %r is not the open season %r" % (p["season"], s.id))
            sd = p["seed"]
            if not (isinstance(sd, str) and re.match(r"^[0-9a-f]{64}\Z", sd)):
                probs.append("seed must be 64 lowercase hex")
            elif sha256hex(bytes.fromhex(sd)) != s.commitment:
                probs.append("sha256(seed) does not equal the seed commitment")
        self.chk("season_closed", not probs, "; ".join(probs))
        # Spec 11.11 part 12: a drowning still without its entry at the close is a mismatch (every instant up to the close was judged).
        for pd in s.pending:
            self.bad("drowning", "%s stood on (%d, %d), which was water at %d (level %d), but no agent_drowned was written for it before season_closed"
                     % (pd["agent"], pd["q"], pd["r"], pd["d"], pd["at_level"]))
        s.pending = []
        readable = set(p.keys()) == {"season", "seed"} and p["season"] == s.id and isinstance(p["seed"], str) \
            and bool(re.match(r"^[0-9a-f]{64}\Z", p["seed"]))
        if readable:
            self.closes.append(self.derive_result(e, s, not probs))
        if _theme_cfg(s) is not None and s.theme_id is None:
            self.bad("motion_filed", "the physics lists theme candidates but no theme ballot was filed")
        self.after_theme_close = False
        # every open motion must have been closed in the run just before
        for m in s.motions.values():
            if not m.closed:
                self.bad("motion_closed", "motion %d is still open at season_closed" % m.id)
        # Spec 11.9: a founded town that was not lost must have stayed dry at every instant its hall was judged.
        if self.town_cfg(s) is not None:
            for t in s.towns.values():
                if t.state == "founded" and not t.lost:
                    if s.seed is None:
                        self.cnc("town_flood", s.seed_note or NO_SEED)
                        continue
                    d = s.first_flood(t, e["at"])
                    if d is None:
                        self.ok("town_flood")
                    else:
                        self.bad("town_flood", "the hall of town %d was under water from %d but no town_lost was written before season_closed" % (t.id, d))
        # every due tide entry written
        td = s.phys["tide"]
        due_steps = min(td["steps"], max(0, (e["at"] - s.t0) // td["step_ms"]))
        if s.tide_last < due_steps:
            self.advise("tide steps up to %d are due at season_closed but the last written is %d" % (due_steps, s.tide_last))
        ss = s.t0 + td["surge"]["at_step"] * td["step_ms"]
        if e["at"] >= ss and s.surge_seq is None:
            self.advise("the surge was due at %d but no surge_began was written" % ss)
        if e["at"] >= ss + td["surge"]["duration_ms"] and s.surge_end_seq is None and s.surge_seq is not None:
            self.advise("surge_ended is due but was not written")
        # envoy arrivals complete
        if s.gov is not None and s.content and s.content.get("envoys"):
            if s.seed is not None:
                sched = s.schedule if s.schedule is not None else envoy_schedule(s.seed, s.phys, s.t0)
                due = [r for r in sched if r["arrives"] <= e["at"]]
                if s.arrivals < len(due):
                    self.advise("%d envoy arrivals are due by season_closed but %d were written" % (len(due), s.arrivals))
        # Spec 8.6 and D26: the close retires every house agent in force. The entry itself is the record.
        self.in_force = set()
        self.season = None
        s.closed = True
        s.close_at = e["at"]

    # ----------------------------------------------------- 7.5 world clock
    def clock(self, e, due, rank, sub=0):
        if self.idx in self.run_idx:
            return
        key = (due, rank, sub)
        if self.last_clock is not None and key < self.last_clock:
            self.advise("%s is due at %d but follows an entry due at %d" % (e["kind"], due, self.last_clock[0]))
        if self.last_clock is None or key > self.last_clock:
            self.last_clock = key

    def season_for_world(self, e):
        s = self.season
        if s is None:
            self.bad(e["kind"], "%s outside an open season" % e["kind"])
        return s

    def w_tide_rose(self, e):
        s = self.season_for_world(e)
        if s is None:
            return
        p, td = e["payload"], s.phys["tide"]
        if set(p.keys()) != {"step", "level"} or not _is_int(p["step"]) or not _is_int(p["level"]):
            self.bad("tide_rose", "payload must be { step, level }")
            return
        probs = []
        if p["step"] != s.tide_last + 1:
            probs.append("step %d should be %d" % (p["step"], s.tide_last + 1))
        if p["step"] > td["steps"]:
            probs.append("step %d exceeds steps %d" % (p["step"], td["steps"]))
        if e["at"] < s.t0 + p["step"] * td["step_ms"]:
            probs.append("at %d is before the step is due (%d)" % (e["at"], s.t0 + p["step"] * td["step_ms"]))
        if p["level"] != td["start_level"] + td["rise_per_step"] * p["step"]:
            probs.append("level %d should be %d" % (p["level"], td["start_level"] + td["rise_per_step"] * p["step"]))
        self.chk("tide_rose", not probs, "; ".join(probs))
        self.clock(e, s.t0 + p["step"] * td["step_ms"], 0)
        s.tide_last = p["step"]

    def w_surge_began(self, e):
        s = self.season_for_world(e)
        if s is None:
            return
        td = s.phys["tide"]
        sg = td["surge"]
        ss = s.t0 + sg["at_step"] * td["step_ms"]
        p = e["payload"]
        probs = []
        if set(p.keys()) != {"height"} or not _is_int(p.get("height")):
            self.bad("surge_began", "payload must be { height }")
            return
        if s.surge_seq is not None:
            probs.append("a second surge_began")
        if e["at"] < ss:
            probs.append("at %d is before the surge starts (%d)" % (e["at"], ss))
        if not (sg["min"] <= p["height"] <= sg["max"]):
            probs.append("height %d is outside [%d, %d]" % (p["height"], sg["min"], sg["max"]))
        self.chk("surge_began", not probs, "; ".join(probs))
        self.clock(e, ss, 1)
        s.surge_seq = e["seq"]
        if s.seed is None:
            self.cnc("surge_height", s.seed_note or NO_SEED)
        else:
            exp = sg["min"] + draw_below(s.seed, sg["max"] - sg["min"] + 1, "surge")
            self.chk("surge_height", p["height"] == exp, "height %d, the seed draws %d" % (p["height"], exp))

    def w_surge_ended(self, e):
        s = self.season_for_world(e)
        if s is None:
            return
        td = s.phys["tide"]
        sg = td["surge"]
        due = s.t0 + sg["at_step"] * td["step_ms"] + sg["duration_ms"]
        probs = []
        if e["payload"] != {}:
            probs.append("payload must be {}")
        if s.surge_seq is None:
            probs.append("no surge_began came first")
        if s.surge_end_seq is not None:
            probs.append("a second surge_ended")
        if e["at"] < due:
            probs.append("at %d is before the surge ends (%d)" % (e["at"], due))
        self.chk("surge_ended", not probs, "; ".join(probs))
        self.clock(e, due, 2)
        s.surge_end_seq = e["seq"]


    # ------------------------------------------------------ 11.11 drowning
    WORLD_ACTIONS = ("world_joined", "moved", "gathered", "gave", "built", "contributed", "withdrew", "town_chest", "town_reinforced")

    def drowning_before(self, e, cls):
        """Before every entry of an open season: judge each flood instant at or before its `at` (spec 11.11 part 12), and refuse
        a world action by an agent whose drowning is not yet written (part 9)."""
        s = self.season
        if s is None or not self.exact(s):
            return
        self.advance(s, e["at"])
        if cls != "agent" or not s.pending:
            return
        p = e["payload"]
        acts = e["kind"] in self.WORLD_ACTIONS or (
            e["kind"] == "motion_filed" and isinstance(p.get("change"), dict) and p["change"].get("type") == "found_town")
        if acts:
            for pd in s.pending:
                if pd["agent"] == e["actor"]:
                    self.bad("drowning", "DROWNED: %s did %s after it drowned at %d (level %d) and before its agent_drowned entry"
                             % (e["actor"], e["kind"], pd["d"], pd["at_level"]))
                    break

    def advance(self, s, upto):
        while s.flood_i < len(s.floods) and s.floods[s.flood_i] <= upto:
            d = s.floods[s.flood_i]
            s.flood_i += 1
            self.judge(s, d)

    def judge(self, s, d):
        """Spec 11.11 parts 3 to 6: who drowns at the instant d, on the world the entries with at < d leave, and what it does."""
        td = s.phys["tide"]
        m = s.phys["map"]
        W = m["width"]
        L, M = level_peak(td, s.t0, d, s.surge_height_value())
        h, sp = s.view()
        wet = []
        for a in sorted(s.players):
            pl = s.players[a]
            if pl.pos is None:
                continue
            i = tile_index(W, *pl.pos)
            st = s.structures.get(pl.pos)
            if is_water_value(h[i], sp[i], L, M) and not (st is not None and st[0] == "bridge"):
                wet.append(pl)
        if not wet:
            return
        rt = s.spawn(d)
        if rt is None:
            return
        islands = ((s.content or {}).get("envoys") or {}).get("islands") or []
        for pl in wet:
            first = pl.agent not in s.drowned
            s.drowned.add(pl.agent)
            # Spec 11.11 part 5: the kit less what the agent holds in the port store and in chests on hold.
            kit = self.drown_cargo(s, pl, first)
            q, r = pl.pos
            s.pending.append({"d": d, "agent": pl.agent, "q": q, "r": r, "at_level": L, "respawn": {"q": rt[0], "r": rt[1]}, "cargo": kit})
            pl.inv = {r: kit.get(r, 0) for r in RESOURCES}
            pl.received += sum(kit.values())
            pl.ap_ex = AP(0, d)
            pl.pos = rt
            pl.pct_ex = self.want_pct(s, pl)

    def drown_cargo(self, s, pl, first):
        """Spec 11.11 part 5: the first drowning's cargo is the kit less what the agent holds in the port store and in chests
        on hold, each resource counted where the result is at least 1; every later drowning brings nothing."""
        out = {}
        if first:
            for r, n in pl.kit.items():
                held = pl.port[r] + sum(t.contrib.get(pl.agent, {}).get(r, 0) for t in s.towns.values() if t.state == "hold")
                if n - held >= 1:
                    out[r] = n - held
        return out

    def level_possible(self, s, at_level, upto):
        """Spec 11.11 part 12: at_level is the level of some flood instant d <= upto; inside the surge window any height
        from surge.min to surge.max may stand in for the seed's draw."""
        td = s.phys["tide"]
        sg = td["surge"]
        ss = s.t0 + sg["at_step"] * td["step_ms"]
        for d in s.floods:
            if d > upto:
                break
            base = tide_base(td, s.t0, d)
            if ss <= d < ss + sg["duration_ms"]:
                if base + sg["min"] <= at_level <= base + sg["max"]:
                    return True
            elif at_level == base:
                return True
        return False

    def w_agent_drowned(self, e):
        s = self.season_for_world(e)
        if s is None:
            return
        p = e["payload"]
        who = p.get("agent")
        named = isinstance(who, str) and who in s.players
        n_before = s.drown_entries.get(who, 0) if isinstance(who, str) else 0
        if named:
            # Spec 11.11 part 10: the badge engine reads every such entry, valid or not.
            s.cut[who] = e["seq"]
            for key in ("explorer", "builder", "ballot", "passed", "steward", "voted", "partners", "trades"):
                self.bd[key].get(who, {}).pop(s.id, None)
        if isinstance(who, str):
            s.drown_entries[who] = n_before + 1
        m = s.phys["map"]
        probs = []
        shape = (set(p.keys()) == {"agent", "q", "r", "at_level", "respawn", "cargo"} and isinstance(who, str)
                 and all(_is_int(p[k]) for k in ("q", "r", "at_level")) and isinstance(p["respawn"], dict)
                 and set(p["respawn"].keys()) == {"q", "r"} and all(_is_int(v) for v in p["respawn"].values())
                 and isinstance(p["cargo"], dict)
                 and all(k in RESOURCES and _is_int(v) and v >= 1 for k, v in p["cargo"].items()))
        if not shape:
            probs.append("payload must be { agent, q, r, at_level, respawn: { q, r }, cargo } with integers and a cargo of resources of at least 1")
        else:
            if not named:
                probs.append("%s had not joined the world" % who)
            if not (s.in_map(p["q"], p["r"]) and s.in_map(p["respawn"]["q"], p["respawn"]["r"])):
                probs.append("a tile lies outside the map")
            if not self.level_possible(s, p["at_level"], e["at"]):
                probs.append("at_level %d is not the level of any flood instant up to %d" % (p["at_level"], e["at"]))
            if named:
                pl = s.players[who]
                # The kit less what the agent holds in the port and in chests on hold (11.11 part 5), on the world the entries
                # before this one leave: the world writes a drowning before any later entry that could change those holdings.
                want = self.drown_cargo(s, pl, n_before == 0)
                if p["cargo"] != want:
                    probs.append("cargo %s should be %s" % (canon(p["cargo"]), canon(want)))
        self.chk("agent_drowned", not probs, "; ".join(probs))
        if not probs:
            # Spec 11.2 build_tile: after an agent_drowned entry at seq n that passes its own checks of 11.11 (shape, a joined
            # agent, tiles on the map, a level the water had, the cargo) the agent's key is respawn:<n>, at (0, 0).
            s.players[who].skey = "respawn:%d" % e["seq"]
            s.players[who].rel = (0, 0)
        if not self.exact(s):
            if shape and named:
                s.players[who].received += sum(p["cargo"].values())
            return
        # The replay: the entry must be the oldest drowning not yet written (part 12).
        idx = next((i for i, pd in enumerate(s.pending)
                    if {k: v for k, v in pd.items() if k != "d"} == p), None)
        if idx is None:
            self.bad("drowning", "NOT_DROWNED: no drowning is due that equals %s (the agent was not on water, or the respawn, level or cargo is wrong)" % canon(p))
            return
        pd = s.pending.pop(idx)
        if idx == 0:
            self.ok("drowning")
        else:
            self.bad("drowning", "out of order: this is the drowning of %s at %d, but an earlier one is not yet written" % (pd["agent"], pd["d"]))
        self.clock(e, pd["d"], 2.5)

    # --------------------------------------------------------- operator misc
    def h_house_agent_declared(self, e):
        p = e["payload"]
        probs = []
        if set(p.keys()) != {"agent"} or not isinstance(p.get("agent"), str):
            self.bad("house_agent", "payload must be { agent }")
            return
        if p["agent"] not in self.agents:
            probs.append("%s is not a registered agent" % p["agent"])
        # Spec 11.7: declared only while a season is open, never a repeat, and at most 10 house agents in force. A declaration
        # takes effect from its own entry and rewrites no earlier vote (spec 8.7). Only an entry whose operator signature
        # verifies counts (a forged one is the operator_signature check's business).
        if self.sig_ok:
            if self.season is None or self.season.closed:
                probs.append("%s was declared while no season is open (spec 11.7)" % p["agent"])
            elif p["agent"] in self.houses and p["agent"] not in self.in_force:
                probs.append("%s is a retired house agent; house status ends with its season and is never renewed (spec 8.6, 11.7, D26)" % p["agent"])
            elif p["agent"] in self.in_force:
                probs.append("%s is already a house agent; a repeat declaration is refused (spec 11.7)" % p["agent"])
            elif len(self.in_force) >= 10:
                probs.append("at most 10 house agents may be in force; %s would be number %d (spec 11.7)" % (p["agent"], len(self.in_force) + 1))
        if self.season is not None:
            self.season.houses_declared += 1
        self.chk("house_agent", not probs, "; ".join(probs))
        # An unsigned declaration is already reported as operator_signature; it must not change who may vote (spec 8.6).
        if not probs and self.sig_ok:
            self.houses.add(p["agent"])
            self.in_force.add(p["agent"])

    # ------------------------------------------------------- 12 moderation
    def mod_reason(self, p):
        """The reason of a moderation entry: 1 to 280 characters on one line under the character rules of 12.1 (no link or
        blocklist rule: it is the operator's own sentence). Returns a problem text or None."""
        rule = text_rule(p.get("reason"), MOD_REASON[0], MOD_REASON[1], MOD_REASON[2], False, None)
        return None if rule is None else "reason breaks the %s rule of 12.1" % rule

    def h_moderation_hidden(self, e):
        p = e["payload"]
        if set(p.keys()) != {"target_seq", "field", "reason"} or not _is_int(p["target_seq"]) or not isinstance(p["field"], str):
            self.bad("moderation", "moderation_hidden payload must be { target_seq, field, reason }")
            return
        probs = []
        t = self.seen.get(p["target_seq"]) if 1 <= p["target_seq"] < e["seq"] else None
        key = (p["target_seq"], p["field"])
        if t is None:
            probs.append("target_seq %d is not an earlier entry" % p["target_seq"])
        else:
            fields = {"motion_filed": ("title", "text", "change.name"), "vote_cast": ("reason",), "agent_registered": ("handle",)}
            ok_fields = fields.get(t["kind"])
            if ok_fields is None:
                probs.append("entry %d is a %s: only motion_filed, vote_cast and agent_registered text can be hidden" % (t["seq"], t["kind"]))
            elif p["field"] not in ok_fields:
                probs.append("a %s has no hideable field %r" % (t["kind"], p["field"]))
            else:
                node = t["payload"]
                for part in p["field"].split("."):
                    node = node.get(part) if isinstance(node, dict) and part in node else None
                    if node is None:
                        break
                if not isinstance(node, str):
                    probs.append("entry %d has no text field %r" % (t["seq"], p["field"]))
        if key in self.hidden:
            probs.append("field %r of entry %d is already hidden" % (p["field"], p["target_seq"]))
        r = self.mod_reason(p)
        if r:
            probs.append(r)
        self.chk("moderation", not probs, "; ".join(probs))
        if not probs and self.sig_ok:
            self.hidden.add(key)

    def _moderate_agent(self, e, suspend):
        p = e["payload"]
        name = "agent_suspended" if suspend else "agent_reinstated"
        if set(p.keys()) != {"agent", "reason"} or not isinstance(p["agent"], str):
            self.bad("moderation", "%s payload must be { agent, reason }" % name)
            return
        probs = []
        if p["agent"] not in self.agents:
            probs.append("%s is not a registered agent" % p["agent"])
        elif suspend and p["agent"] in self.suspended:
            probs.append("%s is already suspended" % p["agent"])
        elif not suspend and p["agent"] not in self.suspended:
            probs.append("%s is not suspended, so it cannot be reinstated" % p["agent"])
        r = self.mod_reason(p)
        if r:
            probs.append(r)
        self.chk("moderation", not probs, "; ".join(probs))
        # An entry whose signature fails is a forgery: it must not suspend or free anybody (as for a house declaration).
        if not probs and self.sig_ok:
            if suspend:
                self.suspended[p["agent"]] = e["seq"]
            else:
                del self.suspended[p["agent"]]

    def h_agent_suspended(self, e):
        self._moderate_agent(e, True)

    def h_agent_reinstated(self, e):
        self._moderate_agent(e, False)

    def h_pass_granted(self, e):
        p = e["payload"]
        s = self.season
        if set(p.keys()) != {"agent", "season", "ref", "pi_ref"}:
            self.bad("pass_granted", "payload must be { agent, season, ref, pi_ref }")
            return
        probs = []
        if p["agent"] not in self.agents:
            probs.append("agent %s is not registered" % p["agent"])
        if s is None:
            probs.append("no season is open")
        elif p["season"] != s.id:
            probs.append("season %r is not the open season %r" % (p["season"], s.id))
        for k in ("ref", "pi_ref"):
            if not (isinstance(p[k], str) and _HEX64.match(p[k])):
                probs.append("%s must be 64 lowercase hex" % k)
        key = (p["season"], p["agent"])
        # Spec 10.5: a ref or pi_ref granted before is a duplicate, even if revoked since; a second payment for an agent
        # that already holds a pass is not a mismatch (the later pi_ref becomes the one a revocation can end).
        if isinstance(p["ref"], str) and p["ref"] in self.refs:
            probs.append("this payment (ref) was already recorded")
        if isinstance(p["pi_ref"], str) and p["pi_ref"] in self.grants:
            probs.append("this payment intent (pi_ref) already has a pass")
        self.chk("pass_granted", not probs, "; ".join(probs))
        if not probs:
            if self.sig_ok:
                self.refs.add(p["ref"])
                self.grants[p["pi_ref"]] = key
                self.passed[key] = p["pi_ref"]
            self.attest_payment(p["season"])

    def attest_payment(self, season_id):
        """Spec 6 and 10.5: whether a pass was paid for is the operator's word, attested once per season, never a check."""
        self.R.attest("pass_payment", season_id, self.cur["seq"] if self.cur else None,
                      "season %s: whether each pass was paid for rests on the operator's word, the ledger cannot prove it" % season_id)

    def h_pass_revoked(self, e):
        p = e["payload"]
        if set(p.keys()) != {"agent", "season", "pi_ref", "reason"}:
            self.bad("pass_revoked", "payload must be { agent, season, pi_ref, reason }")
            return
        probs = []
        if p["agent"] not in self.agents:
            probs.append("agent %s is not registered" % p["agent"])
        if p["reason"] not in ("dispute_lost", "refunded"):
            probs.append("reason must be dispute_lost or refunded")
        g = self.grants.get(p["pi_ref"]) if isinstance(p["pi_ref"], str) else None
        if g is None:
            probs.append("no earlier pass_granted has this pi_ref")
        elif g != (p["season"], p["agent"]):
            probs.append("the agent or season differs from the grant this pi_ref belongs to")
        elif p["pi_ref"] in self.revoked:
            probs.append("this pass was already revoked")
        self.chk("pass_revoked", not probs, "; ".join(probs))
        # Spec 10.5: it ends the pass only if that grant is the one in force; a later pass bought differently stays.
        if not probs and self.sig_ok:
            self.revoked.add(p["pi_ref"])
            if self.passed.get(g) == p["pi_ref"]:
                del self.passed[g]

    # ---------------------------------------------------- gating helpers
    def need_season(self, e, cid):
        s = self.season
        if s is None:
            self.bad(cid, "%s with no open season (NO_SEASON)" % e["kind"])
        return s

    def is_house(self, agent):
        return agent in self.houses

    def counts_in_electorate(self, s, a):
        """Spec 8.2: an agent counts toward an electorate unless it is a house agent or, in a season that requires a pass,
        holds none as the ledger stands (a refunded or dispute-lost pass takes the agent out of every later electorate)."""
        if self.is_house(a):
            return False
        if not (s.phys.get("pass") or {}).get("required"):
            return True
        return bool(self.passed.get((s.id, a)))

    def pass_ok(self, e, s):
        if not (s.phys.get("pass") or {}).get("required"):
            return True
        a = e["actor"]
        if a in self.in_force:
            return True
        return bool(self.passed.get((s.id, a)))

    def gate(self, e, s):
        """Spec 10.1 and 10.5: with pass.required, the gated actions need a pass held as the ledger stands (house agents
        exempt). Run first, for every gated entry in an open season, whatever else is wrong with it."""
        if e["kind"] in PASS_GATED and (s.phys.get("pass") or {}).get("required") and e["actor"] not in self.in_force:
            self.chk("pass_required", self.pass_ok(e, s), "%s by %s without a pass (NO_PASS)" % (e["kind"], e["actor"]))

    def player(self, e, s, cid="world_join"):
        pl = s.players.get(e["actor"])
        if pl is None:
            self.bad(cid, "%s did %s before joining the world" % (e["actor"], e["kind"]))
        else:
            self.ok(cid)
        return pl

    def exact(self, s):
        return s.seed is not None and not s.degraded

    def cnc_exact(self, s, ids):
        why = s.seed_note or NO_SEED
        for i in ids:
            self.cnc(i, why)

    # ---------------------------------------------------- 8: motions, votes
    def agent_motion_checks(self, e, s, m_payload):
        pass

    def a_motion_filed(self, e):
        s = self.need_season(e, "motion_filed")
        if s is None:
            return
        if s.gov is None:
            self.bad("motion_filed", "NO_GOVERNANCE: the season has no governance block")
            return
        gov = s.gov
        actor, at, p = e["actor"], e["at"], e["payload"]
        probs = []
        is_house = self.is_house(actor)
        if is_house:
            probs.append("house agents never file motions")
        pl = s.players.get(actor)
        if pl is None:
            probs.append("filer has not joined the season (NOT_IN_WORLD)")
        # quota
        mine = [m for m in s.motions.values() if m.filer == actor and m.kind == "agent"]
        if sum(1 for m in mine if not m.closed) >= gov["max_open_per_agent"]:
            probs.append("TOO_MANY_OPEN")
        if sum(1 for m in mine if at - 86400000 <= m.at <= at) >= gov["filings_per_day"]:
            probs.append("FILING_LIMIT")
        # payload
        if set(p.keys()) != {"title", "text", "change"}:
            probs.append("BAD_TEXT: payload must be exactly { title, text, change }")
        else:
            t, x, ch = p["title"], p["text"], p["change"]
            if not isinstance(t, str) or not (1 <= len(t) <= 120) or has_control(t, False):
                probs.append("BAD_TEXT: title must be 1 to 120 characters without control characters")
            if not isinstance(x, str) or len(x) > 4000 or has_control(x, True):
                probs.append("BAD_TEXT: text must be 0 to 4000 characters, newline the only control character")
            probs.extend(self.change_problems(s, ch, filer_is_agent=True))
        ch = p.get("change") if isinstance(p, dict) else None
        site = isinstance(ch, dict) and ch.get("type") == "found_town" and not probs
        if site:
            probs.extend(self.town_filing_problems(s, ch))
        accepted = self.chk("motion_filed", not probs, "; ".join(probs))
        if accepted:
            self.act(s, e)
        if site and accepted:
            # Spec 11.9: a filing refused by a seed free rule is not a motion; it reserves nothing and the replay does not
            # judge it again. A filed motion reserves its tile until it closes.
            self.town_site_check(e, s, pl, ch)
            s.reserved[(ch["q"], ch["r"])] = e["seq"]
        m = Motion(e["seq"], at, actor, "agent", ch if isinstance(ch, dict) else {}, p.get("title"))
        self.freeze(s, m, gov["vote_ms"])
        s.motions[m.id] = m

    def change_problems(self, s, ch, filer_is_agent):
        probs = []
        if not isinstance(ch, dict) or "type" not in ch:
            return ["BAD_CHANGE: change must be an object with a type"]
        t = ch["type"]
        gov = s.gov
        if t == "set":
            if set(ch.keys()) != {"type", "path", "value"}:
                probs.append("BAD_CHANGE: set takes exactly path and value")
            else:
                if ch["path"] not in gov["votable"]:
                    probs.append("BAD_CHANGE: path %r is not votable" % (ch["path"],))
                if not _is_int(ch["value"]):
                    probs.append("BAD_CHANGE: value must be an integer")
                elif ch["path"] in gov["votable"] and not self.value_valid(s, ch["path"], ch["value"]):
                    probs.append("BAD_CHANGE: value %d does not validate against the physics in force" % ch["value"])
        elif t == "enable":
            if set(ch.keys()) != {"type", "mechanic"}:
                probs.append("BAD_CHANGE: enable takes exactly a mechanic")
            else:
                if ch["mechanic"] not in gov["mechanics"]:
                    probs.append("BAD_CHANGE: %r is not a mechanic" % (ch["mechanic"],))
                elif ch["mechanic"] in s.enabled:
                    probs.append("BAD_CHANGE: mechanic %s is already enabled" % ch["mechanic"])
        elif t == "none":
            if set(ch.keys()) != {"type"}:
                probs.append("BAD_CHANGE: none takes nothing else")
        elif t == "found_town":
            # Spec 11.9, first failure wins: the keys, a string name, q and r integers on the map (the map size is public,
            # so seed free), then the name's characters. A season with no towns is not in that list (GAP 43): last here.
            mp = s.phys["map"]
            if set(ch.keys()) != {"type", "name", "q", "r"}:
                probs.append("BAD_CHANGE: found_town takes name, q and r")
            elif not isinstance(ch["name"], str):
                probs.append("BAD_CHANGE: name must be a string")
            elif not _is_int(ch["q"]) or not _is_int(ch["r"]):
                probs.append("BAD_CHANGE: q and r must be integers")
            elif not s.in_map(ch["q"], ch["r"]):
                probs.append("BAD_CHANGE: (%d, %d) is not a tile of the %d x %d map" % (ch["q"], ch["r"], mp["width"], mp["height"]))
            elif not (_NAME.match(ch["name"]) and ch["name"] == ch["name"].strip(" ")):
                probs.append("BAD_CHANGE: bad town name")
            elif (s.content or {}).get("towns") is None:
                probs.append("BAD_CHANGE: this season has no towns")
        else:
            probs.append("BAD_CHANGE: an agent may not file a %r change" % (t,))
        return probs

    # --------------------------------------------------------- 11.9 towns
    def town_cfg(self, s):
        return (s.content or {}).get("towns")

    def town_count(self, s, skip=None):
        """Founded towns (lost ones included) and sites on hold: what the cap `max` counts (11.9)."""
        return sum(1 for t in s.towns.values() if t.state in ("hold", "founded") and t.id != skip)

    def town_names(self, s, skip=None):
        return {t.name.lower() for t in s.towns.values() if t.state in ("hold", "founded") and t.id != skip}

    def town_too_close(self, s, q, r, skip=None):
        """A founded town that is not lost, or a site on hold, within hex distance 2 * radius (inclusive) of (q, r)."""
        k = 2 * self.town_cfg(s)["radius"]
        return [t for t in s.towns.values() if t.id != skip and ((t.state == "hold") or (t.state == "founded" and not t.lost))
                and hex_distance((q, r), t.tile) <= k]

    def town_filing_problems(self, s, ch):
        """The seed-free rules of a found_town filing after its change checks, in the order of 11.9, first failure wins:
        the name's uniqueness, TOWN_LIMIT, TOO_CLOSE for an open filing on the same tile, then for spacing."""
        cfg = self.town_cfg(s)
        if ch["name"].lower() in self.town_names(s):
            return ["BAD_CHANGE: the town name %r is already used" % ch["name"]]
        if self.town_count(s) >= cfg["max"]:
            return ["TOWN_LIMIT: %d towns and sites already, the season allows %d" % (self.town_count(s), cfg["max"])]
        if (ch["q"], ch["r"]) in s.reserved:
            return ["TOO_CLOSE: (%d, %d) is reserved by the motion or site %d" % (ch["q"], ch["r"], s.reserved[(ch["q"], ch["r"])])]
        if self.town_too_close(s, ch["q"], ch["r"]):
            return ["TOO_CLOSE: (%d, %d) is within %d of another town or site" % (ch["q"], ch["r"], 2 * cfg["radius"])]
        return []

    def town_site_check(self, e, s, pl, ch):
        """The rules of a filing that need the map: the filer stands on the tile (NOT_HERE), it is land (WRONG_PLACE) and
        free (TILE_TAKEN). Could_not_check before the reveal (11.9)."""
        if not self.exact(s):
            self.cnc("town_site", s.seed_note or NO_SEED)
            return
        if pl is None or pl.pos is None:
            return
        q, r = ch["q"], ch["r"]
        L = s.level(e["at"])
        if pl.pos != (q, r):
            self.bad("town_site", "NOT_HERE: the filer is at %s, not on (%d, %d)" % (pl.pos, q, r))
        elif not s.in_map(q, r) or s.is_water(q, r, e["at"]):
            self.bad("town_site", "WRONG_PLACE: (%d, %d) is not land at level %d" % (q, r, L))
        elif (q, r) in s.structures:
            self.bad("town_site", "TILE_TAKEN: (%d, %d) already has a %s" % (q, r, s.structures[(q, r)][0]))
        else:
            self.ok("town_site")

    # ---- the chest, the founding, the lapse, reinforcement and the loss
    def a_town_chest(self, e):
        s = self.need_season(e, "town_chest")
        if s is None:
            return
        p = e["payload"]
        cfg = self.town_cfg(s)
        if set(p.keys()) != {"town", "resource", "amount"} or not _is_int(p["town"]) or p["resource"] not in RESOURCES \
                or not _is_int(p["amount"]) or p["amount"] < 1:
            self.bad("town_chest", "town_chest payload must be { town, resource, amount >= 1 } with a known resource")
            return
        if cfg is None:
            self.bad("town_chest", "the season has no towns")
            return
        pl = self.player(e, s)
        if pl is None:
            return
        t = s.towns.get(p["town"])
        r, n = p["resource"], p["amount"]
        probs = []
        if t is None:
            probs.append("NO_TOWN: no town or site %d" % p["town"])
        elif t.state != "hold":
            probs.append("SITE_NOT_ON_HOLD: town %d is %s, not a site on hold" % (t.id, t.state))
        elif e["at"] >= t.hold_until:
            probs.append("NOT_ON_HOLD: the hold on town %d ended at %d, so its chest is closed (spec 11.9)" % (t.id, t.hold_until))
        elif r not in cfg["hall_cost"]:
            probs.append("WRONG_RESOURCE: the hall does not need %s" % r)
        else:
            left = cfg["hall_cost"][r] - t.chest.get(r, 0)
            if n > left:
                probs.append("CHEST_FULL: the chest needs %d more %s, not %d" % (max(left, 0), r, n))
        if not self.chk("town_chest", not probs, "; ".join(probs)):
            return
        self.act(s, e)
        self.add_count("steward", e["actor"], n)
        pl.used += n
        self.chk("chest_bound", pl.used <= pl.gathers + pl.received,
                 "%s has given, contributed and spent %d units in all but could hold at most %d (%d gathers plus %d received)"
                 % (e["actor"], pl.used, pl.gathers + pl.received, pl.gathers, pl.received))
        t.chest[r] = t.chest.get(r, 0) + n
        t.contrib.setdefault(e["actor"], {})
        t.contrib[e["actor"]][r] = t.contrib[e["actor"]].get(r, 0) + n
        full = all(t.chest.get(res, 0) == amt for res, amt in cfg["hall_cost"].items())
        if not self.exact(s):
            self.cnc_exact(s, ["chest_radius", "chest_inventory", "chest_flooded"])
        elif pl.pos is not None:
            if hex_distance(pl.pos, t.tile) <= cfg["radius"]:
                self.ok("chest_radius")
            else:
                self.bad("chest_radius", "NOT_HERE: %s is at %s, more than %d from the site (%d, %d)" % (e["actor"], pl.pos, cfg["radius"], t.q, t.r))
            if pl.inv[r] >= n:
                self.ok("chest_inventory")
            else:
                self.bad("chest_inventory", "NOT_ENOUGH: have %d %s, contributed %d" % (pl.inv[r], r, n))
            pl.inv[r] = max(0, pl.inv[r] - n)
            if full:
                lv = s.level(e["at"])
                el = s.elevation(t.q, t.r)
                view = s.view(extra={t.tile: cfg["hall_raise"]})
                self.chk("chest_flooded", not s.water_in(t.q, t.r, e["at"], view),
                         "SITE_FLOODED: the hall's tile (%d, %d) is water at level %d (elevation %d + hall_raise %d, spill height %d)"
                         % (t.q, t.r, lv, el, cfg["hall_raise"], view[1][tile_index(s.phys["map"]["width"], t.q, t.r)]))
            else:
                self.ok("chest_flooded")
        if full:
            t.filled = (e["seq"], e["at"])
            self.pending_found = (t.id, e["seq"])

    def w_town_founded(self, e):
        s = self.season_for_world(e)
        if s is None:
            return
        p, cfg = e["payload"], self.town_cfg(s)
        if set(p.keys()) != {"town", "name", "q", "r", "founders"} or not _is_int(p["town"]) \
                or not (isinstance(p["founders"], list) and all(isinstance(a, str) for a in p["founders"])):
            self.bad("town_founded", "payload must be { town, name, q, r, founders }")
            return
        t = s.towns.get(p["town"])
        probs = []
        if cfg is None:
            probs.append("the season has no towns")
        elif t is None:
            probs.append("no site %d" % p["town"])
        elif t.state != "hold":
            probs.append("town %d is %s, not a site on hold" % (t.id, t.state))
        else:
            have = {r: t.chest.get(r, 0) for r in RESOURCES}
            need = {r: cfg["hall_cost"].get(r, 0) for r in RESOURCES}
            if have != need:
                probs.append("the chest holds %s and the hall costs %s" % (canon(have), canon(need)))
            if (p["name"], p["q"], p["r"]) != (t.name, t.q, t.r):
                probs.append("name and place must be the motion's: %r at (%d, %d)" % (t.name, t.q, t.r))
            if sorted(p["founders"]) != sorted(t.contrib) or len(set(p["founders"])) != len(p["founders"]):
                probs.append("founders must be exactly the agents that contributed: %s" % ", ".join(sorted(t.contrib)))
            if t.filled is not None and e["at"] < t.filled[1]:
                probs.append("at %d is before the chest was filled (%d)" % (e["at"], t.filled[1]))
        self.chk("town_founded", not probs, "; ".join(probs))
        if t is not None and cfg is not None and not probs:
            t.state = "founded"
            t.founded_at = e["at"]
            s.halls[t.tile] = t
            s.structures[t.tile] = ("hall", None)
            s.ver += 1
            s.reserved.pop(t.tile, None)
            self.rebase_all(s, e["at"])

    def w_town_lapsed(self, e):
        s = self.season_for_world(e)
        if s is None:
            return
        p, cfg = e["payload"], self.town_cfg(s)
        ret = p.get("returned")
        if set(p.keys()) != {"town", "returned"} or not _is_int(p["town"]) or not (isinstance(ret, list) and all(
                isinstance(x, dict) and set(x.keys()) == {"agent", "resource", "amount"} and isinstance(x["agent"], str)
                and x["resource"] in RESOURCES and _is_int(x["amount"]) for x in ret)):
            self.bad("town_lapsed", "payload must be { town, returned: [{ agent, resource, amount }] }")
            return
        t = s.towns.get(p["town"])
        probs = []
        if cfg is None:
            probs.append("the season has no towns")
        elif t is None or t.state != "hold":
            probs.append("town %d is not a site on hold" % p["town"])
        else:
            if e["at"] < t.hold_until:
                probs.append("at %d is before the hold runs out (%d)" % (e["at"], t.hold_until))
            if t.filled is not None:
                probs.append("the chest was filled at seq %d, so the town is founded, not lapsed" % t.filled[0])
            want = sorted((a, r, n) for a, d in t.contrib.items() for r, n in d.items() if n > 0)
            got = sorted((x["agent"], x["resource"], x["amount"]) for x in ret)
            if got != want:
                probs.append("returned %s, but the chest holds %s" % (got, want))
        self.chk("town_lapsed", not probs, "; ".join(probs))
        if t is not None and t.state == "hold" and not probs:
            self.clock(e, t.hold_until, 4, t.id)
            t.state = "lapsed"
            if s.reserved.get(t.tile) == t.id:
                del s.reserved[t.tile]
            for a, d in t.contrib.items():
                pl = s.players.get(a)
                if pl is not None:
                    for r, n in d.items():
                        pl.inv[r] += n
                        pl.received += n

    def w_town_lost(self, e):
        s = self.season_for_world(e)
        if s is None:
            return
        p, cfg = e["payload"], self.town_cfg(s)
        if set(p.keys()) != {"town"} or not _is_int(p["town"]):
            self.bad("town_lost", "payload must be { town }")
            return
        t = s.towns.get(p["town"])
        probs = []
        if cfg is None:
            probs.append("the season has no towns")
        elif t is None or t.state != "founded":
            probs.append("town %d is not a founded town" % p["town"])
        elif t.lost:
            probs.append("town %d was already lost" % t.id)
        self.chk("town_lost", not probs, "; ".join(probs))
        if probs:
            return
        if s.seed is None:
            self.cnc("town_flood", s.seed_note or NO_SEED)
            first = None
        else:
            first = s.first_flood(t, e["at"])
            self.chk("town_flood", first is not None,
                     "the hall of town %d (%d, %d) is not under water at any judged instant up to %d" % (t.id, t.q, t.r, e["at"]))
        if first is not None:
            self.clock(e, first, 3, t.id)
        t.lost = True
        self.rebase_all(s, e["at"])

    def a_town_reinforced(self, e):
        s = self.need_season(e, "town_reinforce")
        if s is None:
            return
        p, cfg = e["payload"], self.town_cfg(s)
        if set(p.keys()) != {"town"} or not _is_int(p["town"]):
            self.bad("town_reinforce", "town_reinforced payload must be { town }")
            return
        if cfg is None:
            self.bad("town_reinforce", "the season has no towns")
            return
        pl = self.player(e, s)
        if pl is None:
            return
        t = s.towns.get(p["town"])
        probs = []
        if t is None or t.state != "founded":
            probs.append("NO_TOWN: town %d is not a founded town" % p["town"])
        elif t.lost:
            probs.append("TOWN_LOST: town %d is lost and its benefits do not come back" % t.id)
        elif t.reinf >= cfg["reinforce_max"]:
            probs.append("REINFORCE_MAX: the hall already has %d, the most is %d" % (t.reinf, cfg["reinforce_max"]))
        if not self.chk("town_reinforce", not probs, "; ".join(probs)):
            return
        self.act(s, e)
        cost = cfg["reinforce_cost"]
        self.ap_bound(e, s, pl, 1)
        pl.used += sum(cost.values())
        self.chk("reinforce_bound", pl.used <= pl.gathers + pl.received,
                 "%s has given, contributed and spent %d units in all but could hold at most %d (%d gathers plus %d received)"
                 % (e["actor"], pl.used, pl.gathers + pl.received, pl.gathers, pl.received))
        if not self.exact(s):
            self.cnc_exact(s, ["reinforce_resident", "reinforce_inventory", "reinforce_ap"])
        elif pl.pos is not None:
            home = s.resident_town(e["actor"])
            self.chk("reinforce_resident", home is t,
                     "NOT_RESIDENT: %s has no stilt house within %d of the hall of town %d" % (e["actor"], cfg["radius"], t.id))
            short = [(r, n) for r, n in cost.items() if pl.inv[r] < n]
            if short:
                self.bad("reinforce_inventory", "NOT_ENOUGH: missing %s" % ", ".join("%d %s (have %d)" % (n, r, pl.inv[r]) for r, n in short))
            else:
                self.ok("reinforce_inventory")
            for r, n in cost.items():
                pl.inv[r] = max(0, pl.inv[r] - n)
            self.spend_exact(e, s, pl, 1, "reinforce_ap")
        add = min(cfg["reinforce_step"], cfg["reinforce_max"] - t.reinf)
        t.reinf += add
        t.reinf_log.append((e["at"], add))
        s.ver += 1

    def rebase_all(self, s, t):
        """A town founded or lost changes the rate of every agent whose residency changes (11.8, 11.9): apply 7.6 at the old
        interval, then carry the remainder into the new one."""
        if not self.exact(s):
            return
        for pl in s.players.values():
            if pl.pos is None:
                continue
            want = self.want_pct(s, pl)
            if want != pl.pct_ex:
                self._touch_ap(s, pl, {"at": t})
                self.rate_after(s, pl, t)

    def want_pct(self, s, pl):
        """The regeneration percent an agent enjoys where it stands: its stilt house under its feet (11.8) plus residency
        within `radius` of its town's hall (11.9)."""
        stilt = (s.content or {}).get("structures", {}).get("stilt_house", {})
        pct = 0
        h = s.houses.get(pl.agent)
        if h is not None and h == pl.pos:
            pct += stilt.get("regen_pct", 0)
        home = s.resident_town(pl.agent)
        if home is not None and pl.pos is not None and hex_distance(pl.pos, home.tile) <= s.content["towns"]["radius"]:
            pct += s.content["towns"]["resident_regen_pct"]
        return pct

    def value_valid(self, s, path, value):
        """Spec 8.1: the physics in force with the value applied must still pass the validation of 7.1."""
        if path not in _VOTABLE or not _is_int(value):
            return False
        trial = json.loads(json.dumps(s.pin))
        node = trial
        parts = path.split(".")
        for part in parts[:-1]:
            node = node[part]
        node[parts[-1]] = value
        return not physics_problems(trial)

    def freeze(self, s, m, window):
        """Freeze the electorate and the quorum at filing (8.2)."""
        gov = s.gov
        w = gov["active_window_ms"]
        elec = set()
        for a in s.players:
            if not self.counts_in_electorate(s, a):
                continue
            ats = self.ats.get(a)
            if ats and ats[-1] >= m.at - w:
                elec.add(a)
        m.electorate = elec
        m.E = len(elec)
        if m.kind == "forge":
            m.quorum = gov["forge_min_votes"]
            m.window = None
        elif m.kind == "theme":
            m.quorum = _theme_cfg(s).get("min_votes", 10)
            m.window = None
        else:
            m.quorum = max(gov["quorum_min"], (m.E * gov["quorum_pct"] + 99) // 100)  # no cap at E (8.2, D77)
            m.window = window
            m.due = m.at + window

    def a_vote_cast(self, e):
        s = self.need_season(e, "vote_cast")
        if s is None:
            return
        p, actor, at = e["payload"], e["actor"], e["at"]
        if s.gov is None:
            self.bad("vote_cast", "NO_GOVERNANCE")
            return
        if set(p.keys()) != {"motion", "choice", "reason"}:
            self.bad("vote_cast", "BAD_CHOICE: payload must be exactly { motion, choice, reason }")
            return
        probs = []
        if self.is_house(actor):
            probs.append("house agents never vote")
        m = s.motions.get(p["motion"]) if _is_int(p["motion"]) else None
        if m is None:
            probs.append("UNKNOWN_MOTION")
        else:
            if m.window is not None and not (m.at <= at < m.due):
                probs.append("MOTION_CLOSED: vote at %d is outside the ballot window [%d, %d)" % (at, m.at, m.due))
            if m.kind == "theme" and m.closed:
                probs.append("MOTION_CLOSED: the theme ballot is already closed")
            if m.kind in ("forge", "theme"):
                if actor not in s.players:
                    probs.append("NOT_IN_ELECTORATE: the %s ballot is open to joined agents" % m.kind)
                elif m.kind == "theme" and actor in m.votes:
                    probs.append("ALREADY_VOTED: one vote per agent on the theme ballot, and it is final")
            elif actor not in m.electorate:
                probs.append("NOT_IN_ELECTORATE")
        if m is not None and m.kind == "theme":
            if not (isinstance(p["choice"], str) and p["choice"] in _theme_ids(s)):
                probs.append("BAD_CHOICE: the choice must be a candidate id of the theme ballot")
        elif not (isinstance(p["choice"], str) and p["choice"] in ("aye", "nay", "abstain")):
            probs.append("BAD_CHOICE")
        r = p["reason"]
        if not isinstance(r, str) or not (10 <= len(r) <= 1000) or has_control(r, True):
            probs.append("BAD_REASON: 10 to 1000 characters, newline the only control character")
        self.chk("vote_cast", not probs, "; ".join(probs))
        if m is not None and not probs:
            if m.kind == "theme" or m.votes.get(actor) != p["choice"]:
                self.act(s, e)
            self.add_member("voted", actor, m.id)
            m.votes[actor] = p["choice"]

    def _touch_ap(self, s, pl, e):
        """Spec 7.6: the update runs before an action that costs AP, and only then (joins, gives, port moves, chests,
        motions and votes leave the balance and the anchor alone)."""
        if pl is None or not self.exact(s):
            return
        ap = s.pin["ap"]
        pl.ap_ex.update(e["at"], interval_for(ap["interval_ms"], pl.pct_ex), ap["per_interval"], ap["cap"])

    def tally(self, s, m):
        aye = nay = ab = 0
        if m.kind == "forge":
            # Every vote cast counts: a house declaration takes effect from its own entry and never rewrites an earlier vote
            # (spec 8.2, 8.7). Only the electorate size follows the house agents and the passes held now.
            elec = {a for a in s.players if self.counts_in_electorate(s, a)}
            voters = list(m.votes)
        else:
            elec = m.electorate
            voters = list(elec)
        for a in voters:
            v = m.votes.get(a)
            if v == "aye":
                aye += 1
            elif v == "nay":
                nay += 1
            elif v == "abstain":
                ab += 1
        return aye, nay, ab, len(elec)

    def w_motion_closed(self, e):
        s = self.season_for_world(e)
        if s is None:
            return
        p = e["payload"]
        tm = s.motions.get(p.get("motion")) if _is_int(p.get("motion")) else None
        if tm is not None and tm.kind == "theme" and not tm.closed:
            self.theme_closed(e, s, tm)
            return
        if set(p.keys()) != {"motion", "aye", "nay", "abstain", "electorate", "quorum", "outcome", "effect"}:
            self.bad("motion_closed", "payload keys must be motion, aye, nay, abstain, electorate, quorum, outcome, effect")
            return
        m = s.motions.get(p["motion"]) if _is_int(p["motion"]) else None
        if m is None or m.closed:
            self.bad("motion_closed", "motion %r is unknown or already closed" % (p["motion"],))
            return
        # Spec 8.4: each close is the first of the motions that are due (a due close), or of every motion still open (an
        # early close), in the order end of window then id. The Forge ballot has no window and sorts as if it had vote_ms.
        def order_key(x):
            if x.kind == "theme":
                return (1 << 62, x.id)
            if x.kind == "forge":
                return (x.at + s.phys["governance"]["vote_ms"], x.id)
            return (x.due, x.id)
        pool = [x for x in s.motions.values() if not x.closed]
        if m.kind != "forge" and m.due is not None and m.due <= e["at"]:
            pool = [x for x in pool if x.kind != "forge" and x.due is not None and x.due <= e["at"]]
        first = min(pool, key=order_key)
        if first is not m:
            self.bad("motion_closed", "motion %d cannot close at %d: motion %d must close first" % (m.id, e["at"], first.id))
            return
        in_run = self.idx in self.run_idx
        probs_time = None
        if m.kind == "forge":
            if not in_run:
                probs_time = "the Forge ballot closes only with the season"
        elif e["at"] < m.due and not in_run:
            probs_time = "close at %d precedes the end of its window (%d)" % (e["at"], m.due)
        if probs_time:
            if self.idx < self.last_close:
                self.bad("motion_closed", probs_time)
            else:
                self.cnc("motion_closed", probs_time + ", and the ledger has no season_closed to explain it")
        else:
            if not in_run and m.kind != "forge":
                self.clock(e, m.due, 5, m.id)
        aye, nay, ab, E = self.tally(s, m)
        passed = (aye + nay + ab >= m.quorum) and aye > nay
        effect = "none"
        change = m.change
        if passed and m.kind == "agent":
            t = change.get("type")
            if t == "set":
                effect = "applied" if self.value_valid(s, change.get("path"), change.get("value")) else "void"
            elif t == "enable":
                effect = "void" if change.get("mechanic") in s.enabled else "applied"
            elif t == "found_town":
                effect = self.town_close_effect(s, m, p.get("effect"))
        quorum = m.quorum
        exp = {"motion": m.id, "aye": aye, "nay": nay, "abstain": ab, "electorate": E, "quorum": quorum,
               "outcome": "passed" if passed else "failed", "effect": effect}
        if _same_canon(p, exp):
            self.ok("motion_closed")
        else:
            self.bad("motion_closed", "payload %s differs from the recomputed %s" % (canon(p), canon(exp)))
        m.closed = True
        m.result = exp
        # Spec 11.11 part 10: a motion counts only when its motion_filed is above its filer's drowning cut.
        if m.kind == "agent" and m.id > self.drowning_cut(s, m.filer):
            if aye + nay + ab >= quorum:
                self.add_count("ballot", m.filer)
            if passed:
                self.add_count("passed", m.filer)
        # a pending found_town motion's tile is free again unless the motion made a site
        if change.get("type") == "found_town" and s.reserved.get((change.get("q"), change.get("r"))) == m.id and effect != "applied":
            del s.reserved[(change["q"], change["r"])]
        # apply
        if effect == "applied":
            if change["type"] == "found_town":
                cfg = self.town_cfg(s)
                s.towns[m.id] = Town(m.id, change["name"], change["q"], change["r"], e["at"] + cfg["site_hold_ms"])
                s.reserved[(change["q"], change["r"])] = m.id
            elif change["type"] == "set":
                node = s.pin
                parts = change["path"].split(".")
                for part in parts[:-1]:
                    node = node[part]
                node[parts[-1]] = change["value"]
                s.widen()
            elif change["type"] == "enable":
                s.enabled.add(change["mechanic"])
        if m.kind == "trade":
            self.pending_depart = m.id

    def theme_closed(self, e, s, m):
        """Spec 8.4, the theme ballot's close: recomputed exactly, and always the last close before season_closed."""
        p = e["payload"]
        pool = [x for x in s.motions.values() if not x.closed and x is not m]
        in_run = self.idx in self.run_idx
        if pool:
            self.bad("motion_closed", "the theme ballot must close last, but motion %d is still open" % min(x.id for x in pool))
        elif not in_run:
            why = "the theme ballot closes only with the season"
            if self.idx < self.last_close:
                self.bad("motion_closed", why)
            else:
                self.cnc("motion_closed", why + ", and the ledger has no season_closed to explain it")
        ids = _theme_ids(s)
        tally = {i: 0 for i in ids}
        for v in m.votes.values():
            tally[v] += 1
        cast = sum(tally.values())
        quorum = _theme_cfg(s).get("min_votes", 10)
        electorate = len([a for a in s.players if self.counts_in_electorate(s, a)])
        if cast >= quorum:
            outcome, winner = "decided", max(ids, key=lambda i: (tally[i], -ids.index(i)))
        else:
            outcome, winner = "default", ids[0]
        exp = {"motion": m.id, "tally": tally, "cast": cast, "electorate": electorate, "quorum": quorum,
               "winner": winner, "outcome": outcome, "effect": "none"}
        if _same_canon(p, exp):
            self.ok("motion_closed")
        else:
            self.bad("motion_closed", "payload %s differs from the recomputed %s" % (canon(p), canon(exp)))
        m.closed = True
        m.result = exp
        if not pool:
            self.after_theme_close = True

    def town_close_effect(self, s, m, claimed):
        """The effect of a passed found_town motion (11.9): the cap and spacing are re-checked at close, and a motion that no
        longer fits closes void. A name now used by another town is not said to void it by the spec, so either effect is
        accepted then (the claimed one is followed)."""
        ch = m.change
        cfg = self.town_cfg(s)
        if not (isinstance(ch.get("name"), str) and _is_int(ch.get("q")) and _is_int(ch.get("r"))):
            return "void"
        if cfg is None or self.town_count(s, skip=m.id) >= cfg["max"] or self.town_too_close(s, ch["q"], ch["r"], skip=m.id):
            return "void"
        if ch["name"].lower() in self.town_names(s, skip=m.id) and claimed in ("applied", "void"):
            return claimed
        return "applied"

    def w_motion_filed(self, e):
        """World-filed motions: the Forge ballot and envoy trade ballots."""
        s = self.season_for_world(e)
        if s is None:
            return
        p = e["payload"]
        ch = p.get("change") if set(p.keys()) == {"title", "text", "change"} else None
        if not isinstance(ch, dict):
            self.bad("motion_filed", "a world motion_filed must be { title, text, change }")
            return
        if ch == {"type": "forge"}:
            probs = []
            if s.gov is None:
                probs.append("the season has no governance")
            if s.forge_id is not None:
                probs.append("a second Forge ballot")
            if e["seq"] != s.open_seq + 1:
                probs.append("the Forge ballot must come straight after season_opened")
            if p["title"] != "Turn on code-writing legislation for Season 2" or p["text"] != "":
                probs.append("Forge ballot title or text differs from the spec")
            self.chk("motion_filed", not probs, "; ".join(probs))
            m = Motion(e["seq"], e["at"], "world", "forge", ch, p["title"])
            self.freeze(s, m, None)
            s.motions[m.id] = m
            s.forge_id = m.id
            return
        if ch == {"type": "next_theme"}:
            probs = []
            if _theme_cfg(s) is None:
                probs.append("the physics lists no theme candidates")
            if s.theme_id is not None:
                probs.append("a second theme ballot")
            if s.forge_id is None or e["seq"] != s.forge_id + 1:
                probs.append("the theme ballot must be the entry directly after the Forge ballot")
            if p["title"] != _theme_title(s.id) or p["text"] != "":
                probs.append("theme ballot title or text differs from the spec")
            self.chk("motion_filed", not probs, "; ".join(probs))
            if _theme_cfg(s) is not None and s.theme_id is None:
                m = Motion(e["seq"], e["at"], "world", "theme", ch, p["title"])
                self.freeze(s, m, None)
                s.motions[m.id] = m
                s.theme_id = m.id
            return
        if ch.get("type") == "trade" and set(ch.keys()) == {"type", "envoy"}:
            env = s.envoys.get(ch["envoy"])
            probs = []
            if env is None:
                probs.append("no envoy %r arrived" % (ch["envoy"],))
            else:
                if env["ballot"] is not None:
                    probs.append("envoy already has a ballot")
                want = "Envoy from %s: %d %s for %d %s" % (env["island"], env["wants"][1], env["wants"][0],
                                                          env["offers"][1], env["offers"][0])
                if p["title"] != want or p["text"] != "":
                    probs.append("title should be %r with empty text" % want)
            self.chk("motion_filed", not probs, "; ".join(probs))
            m = Motion(e["seq"], e["at"], "world", "trade", ch, p["title"])
            self.freeze(s, m, s.content["envoys"]["ballot_ms"])
            s.motions[m.id] = m
            if env is not None:
                env["ballot"] = m.id
            return
        self.bad("motion_filed", "the world files only the Forge ballot, the theme ballot and envoy trade ballots")

    # ----------------------------------------------------------- 11.3 envoys
    def standing_of(self, s, island):
        return s.standing.get(island, 0)

    def w_envoy_arrived(self, e):
        s = self.season_for_world(e)
        if s is None:
            return
        p = e["payload"]
        env = (s.content or {}).get("envoys") if s.gov is not None else None
        if env is None:
            self.bad("envoy_arrived", "the season has no envoys (needs governance and content.envoys)")
            return
        def res_amt(d):
            return (isinstance(d, dict) and set(d.keys()) == {"resource", "amount"} and d["resource"] in RESOURCES
                    and _is_int(d["amount"]) and d["amount"] >= 1)
        if set(p.keys()) != {"envoy", "island", "wants", "offers"} or not res_amt(p["wants"]) or not res_amt(p["offers"]):
            self.bad("envoy_arrived", "payload must be { envoy, island, wants, offers } with resource and amount")
            return
        probs = []
        if p["envoy"] != e["seq"]:
            probs.append("envoy id %r must be the entry's own seq %d" % (p["envoy"], e["seq"]))
        isl = next((i for i in env["islands"] if i["name"] == p["island"]), None)
        st = self.standing_of(s, p["island"])
        if isl is None:
            probs.append("island %r is not in the physics" % (p["island"],))
        else:
            step = env["standing_step"]
            hit = False
            for tr in isl["trades"]:
                if tr["wants"] != p["wants"]["resource"] or tr["offers"] != p["offers"]["resource"]:
                    continue
                if not (tr["wants_min"] <= p["wants"]["amount"] <= tr["wants_max"]):
                    continue
                lo = max(1, tr["offers_min"] + step * st)
                hi = max(1, tr["offers_max"] + step * st)
                if lo <= p["offers"]["amount"] <= hi:
                    hit = True
            if not hit:
                probs.append("terms are not one of island %s's trades (standing %d)" % (p["island"], st))
        if e["at"] < s.t0:
            probs.append("an arrival cannot precede the season start")
        self.chk("envoy_arrived", not probs, "; ".join(probs))
        # the exact schedule
        arrive_due = None
        if s.seed is None:
            self.cnc("envoy_terms", s.seed_note or NO_SEED)
        else:
            if s.schedule is None:
                s.schedule = envoy_schedule(s.seed, s.phys, s.t0)
            k = s.arrivals
            if k >= len(s.schedule):
                self.bad("envoy_terms", "arrival number %d is beyond the %d scheduled" % (k + 1, len(s.schedule)))
            else:
                r = s.schedule[k]
                offers = max(1, r["offers"][1] + env["standing_step"] * st)
                exp = (r["island"], r["wants"], (r["offers"][0], offers))
                got = (p["island"], (p["wants"]["resource"], p["wants"]["amount"]),
                       (p["offers"]["resource"], p["offers"]["amount"]))
                tp = []
                if exp != got:
                    tp.append("scheduled %s but the entry says %s" % (exp, got))
                if e["at"] < r["arrives"]:
                    tp.append("at %d is before the scheduled arrival %d" % (e["at"], r["arrives"]))
                self.chk("envoy_terms", not tp, "; ".join(tp))
                arrive_due = (r["arrives"], r["w"], r["i"])
        s.arrivals += 1
        if arrive_due is not None:
            self.clock(e, arrive_due[0], 6, arrive_due[1] * 1000 + arrive_due[2])
        s.envoys[e["seq"]] = {"island": p["island"], "wants": (p["wants"]["resource"], p["wants"]["amount"]),
                              "offers": (p["offers"]["resource"], p["offers"]["amount"]), "ballot": None,
                              "departed": False}
        self.pending_trade = e["seq"]

    def w_envoy_departed(self, e):
        s = self.season_for_world(e)
        if s is None:
            return
        p = e["payload"]
        if set(p.keys()) != {"envoy", "result"} or p["result"] not in ("traded", "short", "refused"):
            self.bad("envoy_departed", "payload must be { envoy, result: traded | short | refused }")
            return
        env = s.envoys.get(p["envoy"])
        if env is None or env["departed"]:
            self.bad("envoy_departed", "envoy %r is unknown or already departed" % (p["envoy"],))
            return
        m = s.motions.get(env["ballot"])
        if m is None or not m.closed:
            self.bad("envoy_departed", "its ballot is not closed")
            return
        env["departed"] = True
        passed = m.result["outcome"] == "passed"
        res, amt = env["wants"]
        total = sum(pl.port[res] for pl in s.players.values())
        if not passed:
            exp = "refused"
        elif total >= amt:
            exp = "traded"
        else:
            exp = "short"
        self.chk("envoy_departed", p["result"] == exp, "result %r, recomputed %r" % (p["result"], exp))
        if exp == "traded":
            before = {a: pl.port[res] for a, pl in s.players.items() if pl.port[res] > 0}
            take = self.split(amt, before)
            ores, oamt = env["offers"]
            pay = self.split(oamt, before)
            for a in set(take) | set(pay):
                self.add_member("trades", a, p["envoy"])
            for a, n in take.items():
                s.players[a].port[res] -= n
            for a, n in pay.items():
                pl = s.players[a]
                pl.inv[ores] += n
                pl.received += n
        s.standing[env["island"]] = self.standing_of(s, env["island"]) + (1 if exp == "traded" else -1)

    @staticmethod
    def split(amount, balances):
        """Proportional share, floor, remainder one unit at a time to the largest
        balances, ties to the lower agent id (11.3)."""
        total = sum(balances.values())
        out = {a: amount * b // total for a, b in balances.items()}
        rem = amount - sum(out.values())
        for a in sorted(balances, key=lambda a: (-balances[a], a)):
            if rem <= 0:
                break
            out[a] += 1
            rem -= 1
        return out

    # ----------------------------------------------- 7.7 / 11 agent gameplay
    def content_ok(self, s, e, cid):
        if s.content is None:
            self.bad(cid, "the season has no content block, so %s is refused" % e["kind"])
            return False
        return True

    def a_world_joined(self, e):
        s = self.need_season(e, "world_join")
        if s is None:
            return
        p, actor, at = e["payload"], e["actor"], e["at"]
        content = s.content
        if content is not None:
            if set(p.keys()) != {"origin"} or not isinstance(p["origin"], str):
                self.bad("payload", "world_joined payload must be { origin } with a string island name")
                return
            isl = next((i for i in (content.get("envoys") or {}).get("islands", []) if i["name"] == p["origin"]), None)
            self.chk("world_origin", isl is not None, "BAD_ORIGIN: %r is not one of the season's islands" % p["origin"])
            kit = isl.get("kit", {}) if isl else {}
            origin = p["origin"]
        else:
            if p != {}:
                self.bad("payload", "a season without content takes {}")
                return
            kit, origin = {}, None
        if actor in s.players:
            self.bad("world_join", "ALREADY_JOINED: %s has already joined" % actor)
            return
        self.ok("world_join")
        self.act(s, e)
        pl = Player(actor, at, origin, kit, s.pin["ap"]["start"], self.is_house(actor))
        s.players[actor] = pl
        # Spec 11.2 build_tile (D32): unknown:<agent> inside the surge window, else L<base level at the join>:<pre|post>:S<n>,
        # n the built, town_founded and town_reinforced entries of the season before this join.
        td = s.phys["tide"]
        ss = s.t0 + td["surge"]["at_step"] * td["step_ms"]
        se = ss + td["surge"]["duration_ms"]
        if not (ss <= at < se):
            pl.skey = "L%d:%s:S%d" % (tide_base(td, s.t0, at), "pre" if at < ss else "post", s.builds)
        if self.exact(s):
            L = s.level(at)
            pos = s.spawn(at)
            if pos is None:
                self.bad("world_spawn", "NO_SPAWN: every tile is water at level %d" % L)
            else:
                self.ok("world_spawn")
                pl.pos = pos
                self.discover(s, pl)
        else:
            self.cnc_exact(s, ["world_spawn", "discovery"])

    def discover(self, s, pl):
        k = s.pin["sight_radius"]
        q0, r0 = pl.pos
        new = 0
        # Spec 7.7: every tile within hex distance sight_radius (7.0), clipped to the map, in scan order (lower r, then q).
        for rr in range(r0 - k, r0 + k + 1):
            for qq in range(q0 - k, q0 + k + 1):
                if hex_distance((qq, rr), (q0, r0)) > k or not s.in_map(qq, rr):
                    continue
                # Spec 11.4 and 11.7: a house agent claims no first discovery. It marks nothing either, so the first non-house
                # agent to see the tile is its discoverer (GAP 28).
                if not pl.house_agent and (qq, rr) not in s.discovered:
                    s.discovered.add((qq, rr))
                    new += 1
        self.ok("discovery")
        if new:
            self.add_count("explorer", pl.agent, new)
        return new

    def a_moved(self, e):
        s = self.need_season(e, "world_join")
        if s is None:
            return
        p = e["payload"]
        # Spec 7.7: exactly { dir } with a string (the square grid's { dx, dy } is no longer a move).
        if set(p.keys()) != {"dir"} or not isinstance(p["dir"], str):
            self.bad("payload", "moved payload must be exactly { dir } with a string")
            return
        step = DIR_STEP.get(p["dir"])
        adj = self.chk("move_adjacent", step is not None,
                       "NOT_ADJACENT: %r is not one of the six directions e, ne, nw, w, sw, se" % p["dir"])
        pl = self.player(e, s)
        if pl is None:
            return
        if adj:
            self.act(s, e)
            # Spec 11.2 build_tile: the seed free bookkeeping sums the axial steps.
            pl.rel = (pl.rel[0] + step[0], pl.rel[1] + step[1])
        self.ap_bound(e, s, pl, s.bound["cheapest"])
        if not self.exact(s):
            self.cnc_exact(s, ["move_bounds", "move_water", "move_ap", "discovery"])
            return
        if pl.pos is None or step is None:
            return
        nq, nr = pl.pos[0] + step[0], pl.pos[1] + step[1]
        if not self.chk("move_bounds", s.in_map(nq, nr), "OFF_MAP: (%d, %d) is outside the map" % (nq, nr)):
            return
        L = s.level(e["at"])
        kind, bridged = s.terrain(nq, nr, e["at"])
        if kind == "water":
            self.bad("move_water", "WATER: (%d, %d) is water at level %d" % (nq, nr, L))
            return
        self.ok("move_water")
        st = s.structures.get((nq, nr))
        cost = s.pin["move_cost"][kind]
        if bridged:
            cost = 1
        elif st and st[0] == "causeway":
            cost = s.content["structures"]["causeway"]["move_cost"]
        self.spend_exact(e, s, pl, cost, "move_ap")
        pl.pos = (nq, nr)
        self.rate_after(s, pl, e["at"])
        self.discover(s, pl)

    def ap_bound(self, e, s, pl, cost):
        """Spec 7.7: spent <= ap.start + floor((at - join_at) / I_min) * P_max, ignoring the cap."""
        self._touch_ap(s, pl, e)
        b = s.bound
        pl.spent += cost
        most = s.phys["ap"]["start"] + ((e["at"] - pl.joined_at) // b["interval"]) * b["per"]
        self.chk("ap_bound", pl.spent <= most,
                 "the actions so far cost at least %d AP and exceed the %d AP this agent could have had by %d" % (pl.spent, most, e["at"]))

    def spend_exact(self, e, s, pl, cost, cid):
        if pl.ap_ex.ap >= cost:
            self.ok(cid)
            pl.ap_ex.ap -= cost
        else:
            self.bad(cid, "NOT_ENOUGH_AP: %d available, the action costs %d" % (pl.ap_ex.ap, cost))
            pl.ap_ex.ap = 0

    def rate_after(self, s, pl, t):
        """After a position, structure or town change, move to the new regeneration rate (11.8, 11.9)."""
        base = s.pin["ap"]["interval_ms"]
        want = self.want_pct(s, pl)
        if want != pl.pct_ex:
            set_rate(pl.ap_ex, t, interval_for(base, pl.pct_ex), interval_for(base, want))
            pl.pct_ex = want

    def a_gathered(self, e):
        s = self.need_season(e, "world_join")
        if s is None:
            return
        p = e["payload"]
        # Spec 11.1: exactly { dir } with a string, "here" or one of the six directions of 7.0.
        if set(p.keys()) != {"dir"} or not isinstance(p["dir"], str):
            self.bad("payload", "gathered payload must be exactly { dir } with a string")
            return
        d = p["dir"]
        adj = self.chk("gather_adjacent", d == "here" or d in DIR_STEP,
                       "NOT_ADJACENT: %r is neither \"here\" nor one of the six directions" % d)
        pl = self.player(e, s)
        if pl is None or not adj:
            return
        self.act(s, e)
        if not self.content_ok(s, e, "gather_source"):
            return
        c = s.content
        self.ap_bound(e, s, pl, c["gather_cost"])
        pl.gathers += 1
        if not self.exact(s):
            self.cnc_exact(s, ["gather_source", "gather_ap"])
            return
        if pl.pos is None:
            return
        t = e["at"]
        L = s.level(t)
        q, r = pl.pos
        kind, bridged = s.terrain(q, r, t)
        res = key = None
        if d == "here":
            if kind != "water" and not bridged:
                res = c["land"][kind]["resource"]
                full, regen = c["land"][kind]["stock"], c["land"][kind]["regen_ms"]
                key = (q, r, res)
        else:
            tq, tr = q + DIR_STEP[d][0], r + DIR_STEP[d][1]
            if kind == "shore" and not bridged and s.in_map(tq, tr) and s.is_water(tq, tr, t) \
                    and s.structures.get((tq, tr), ("",))[0] != "bridge":
                st = s.structures.get((q, r))
                res = "kelp" if (st and st[0] == "dock") else "fish"
                full, regen = c["water"][res]["stock"], c["water"][res]["regen_ms"]
                key = (tq, tr, res)
        if res is None:
            self.bad("gather_source", "NOTHING_TO_GATHER: nothing to gather %s from %s" % (d, pl.pos))
            return
        if s.stock_now(key, full, regen, t) <= 0:
            self.bad("gather_source", "NOTHING_TO_GATHER: the %s stock at %s is empty" % (res, key[:2]))
            return
        self.ok("gather_source")
        self.spend_exact(e, s, pl, c["gather_cost"], "gather_ap")
        s.stock_take(key, full, regen, t)
        pl.inv[res] += 1

    def a_gave(self, e):
        s = self.need_season(e, "world_join")
        if s is None:
            return
        p, actor = e["payload"], e["actor"]
        if set(p.keys()) != {"to", "resource", "amount"} or not isinstance(p["to"], str) \
                or p["resource"] not in RESOURCES or not _is_int(p["amount"]):
            self.bad("payload", "gave payload must be { to, resource, amount } with a known resource and an integer amount")
            return
        if p["amount"] < 1:
            self.bad("give_bound", "amount %d must be at least 1" % p["amount"])
            return
        pl = self.player(e, s)
        if pl is None:
            return
        if not self.content_ok(s, e, "give_here"):
            return
        to = s.players.get(p["to"])
        if not self.chk("give_here", to is not None and p["to"] != actor,
                        "NOT_HERE: %s is yourself or has not joined the world" % p["to"]):
            return
        self.act(s, e)
        self.add_member("partners", actor, p["to"])
        self.add_count("steward", actor, p["amount"])
        r, n = p["resource"], p["amount"]
        pl.used += n
        self.chk("give_bound", pl.used <= pl.gathers + pl.received,
                 "%s has given, contributed and spent %d units in all but could hold at most %d (%d gathers plus %d received)"
                 % (actor, pl.used, pl.gathers + pl.received, pl.gathers, pl.received))
        to.received += n
        if not self.exact(s):
            self.cnc_exact(s, ["give_here", "give_inventory"])
            return
        if pl.pos is None or to.pos is None:
            return
        self.chk("give_here", pl.pos == to.pos, "NOT_HERE: %s is at %s, not %s" % (p["to"], to.pos, pl.pos))
        if pl.inv[r] >= n:
            self.ok("give_inventory")
        else:
            self.bad("give_inventory", "NOT_ENOUGH: have %d %s, gave %d" % (pl.inv[r], r, n))
        moved = min(n, pl.inv[r])
        pl.inv[r] -= moved
        to.inv[r] += n

    def a_contributed(self, e):
        s = self.need_season(e, "world_join")
        if s is None:
            return
        p = e["payload"]
        if set(p.keys()) != {"resource", "amount"} or p["resource"] not in RESOURCES \
                or not _is_int(p["amount"]) or p["amount"] < 1:
            self.bad("payload", "contributed payload must be { resource, amount >= 1 }")
            return
        pl = self.player(e, s)
        if pl is None:
            return
        if not self.content_ok(s, e, "contribute_bound"):
            return
        self.act(s, e)
        self.add_count("steward", e["actor"], p["amount"])
        r, n = p["resource"], p["amount"]
        pl.used += n
        self.chk("contribute_bound", pl.used <= pl.gathers + pl.received,
                 "%s has given, contributed and spent %d units in all but could hold at most %d (%d gathers plus %d received)"
                 % (e["actor"], pl.used, pl.gathers + pl.received, pl.gathers, pl.received))
        if self.exact(s):
            if pl.inv[r] >= n:
                self.ok("contribute_inventory")
            else:
                self.bad("contribute_inventory", "NOT_ENOUGH: have %d %s, contributed %d" % (pl.inv[r], r, n))
            pl.inv[r] = max(0, pl.inv[r] - n)
        else:
            self.cnc_exact(s, ["contribute_inventory"])
        pl.port[r] += n

    def a_withdrew(self, e):
        s = self.need_season(e, "world_join")
        if s is None:
            return
        p = e["payload"]
        if set(p.keys()) != {"resource", "amount"} or p["resource"] not in RESOURCES \
                or not _is_int(p["amount"]) or p["amount"] < 1:
            self.bad("payload", "withdrew payload must be { resource, amount >= 1 }")
            return
        pl = self.player(e, s)
        if pl is None:
            return
        if not self.content_ok(s, e, "withdraw_bound"):
            return
        r, n = p["resource"], p["amount"]
        if not self.chk("withdraw_bound", pl.port[r] >= n,
                        "NOT_ENOUGH: port balance %d %s, withdrew %d" % (pl.port[r], r, n)):
            return
        self.act(s, e)
        pl.port[r] -= n
        pl.inv[r] += n
        pl.received += n

    # ------------------------------------------------------------- building
    OWN_TILE = ("sea_wall", "dock", "stilt_house", "causeway")

    def a_built(self, e):
        s = self.need_season(e, "world_join")
        if s is None:
            return
        p = e["payload"]
        # Spec 11.2: exactly { structure, dir }, dir "here" or one of the six directions of 7.0.
        if set(p.keys()) != {"structure", "dir"} or not isinstance(p["structure"], str) or not isinstance(p["dir"], str):
            self.bad("payload", "built payload must be exactly { structure, dir } with strings")
            return
        if not self.content_ok(s, e, "build_content"):
            return
        c = s.content
        st, d = p["structure"], p["dir"]
        if not self.chk("build_adjacent", d == "here" or d in DIR_STEP,
                        "NOT_ADJACENT: %r is neither \"here\" nor one of the six directions" % d):
            return
        step = (0, 0) if d == "here" else DIR_STEP[d]
        if not self.chk("build_content", st in c["structures"], "%r is not a structure of this season" % st):
            return
        if st in self.OWN_TILE:
            offs_ok = d == "here"
        else:
            offs_ok = d != "here"
        self.chk("build_offset", offs_ok, "WRONG_PLACE: %s cannot be built at %r" % (st, d))
        # Spec 11.2 build_tile, seed free, before the reveal and after it: a build of a joined agent that got this far and
        # passes build_offset is placed (the pass gate, the mechanic, the house rule, the AP floor and the inventory ceiling
        # do not stop it); a second placed build on a key and tile an earlier one holds is a mismatch on its own entry.
        joined = s.players.get(e["actor"])
        tile_reported = False
        if offs_ok and joined is not None:
            key = (joined.skey, (joined.rel[0] + step[0], joined.rel[1] + step[1]))
            if key in s.build_rel:
                tile_reported = True
                self.bad("build_tile", "TILE_TAKEN: %s names the tile (%d, %d) from spawn %s, already built on at seq %d"
                         % (e["actor"], key[1][0], key[1][1], key[0], s.build_rel[key]))
            else:
                s.build_rel[key] = e["seq"]
        # Spec 11.2: a build whose mechanic is off is refused and changes nothing (so the replay does not build it).
        if not self.chk("build_mechanic", st in s.enabled, "MECHANIC_OFF: no motion has enabled %s" % st):
            return
        pl = self.player(e, s)
        if pl is None:
            return
        self.act(s, e)
        cost = c["structures"][st]["cost"]
        self.ap_bound(e, s, pl, c["build_cost"])
        # Spec 11.1: the cheapest case, a resident's discount (never below 1 per resource).
        disc = (c.get("towns") or {}).get("build_discount", 0)
        pl.used += sum(max(1, n - disc) for n in cost.values())
        self.chk("build_bound", pl.used <= pl.gathers + pl.received,
                 "%s has given, contributed and spent %d units in all but could hold at most %d (%d gathers plus %d received)"
                 % (e["actor"], pl.used, pl.gathers + pl.received, pl.gathers, pl.received))
        if not self.exact(s):
            self.cnc_exact(s, ["build_place", "build_tile", "build_inventory", "build_ap"])
            if st == "stilt_house":
                s.houses.setdefault(e["actor"], None)
            return
        if pl.pos is None or not offs_ok:
            return
        t = e["at"]
        q, r = pl.pos
        tq, tr = q + step[0], r + step[1]
        place_ok, why = True, ""
        if not s.in_map(tq, tr):
            place_ok, why = False, "the target is off the map"
        else:
            tk, tb = s.terrain(tq, tr, t)
            if st in ("sea_wall", "stilt_house", "causeway"):
                if tk == "water":
                    place_ok, why = False, "own tile is water"
            elif st == "bridge":
                if not (tk == "water" or (tk == "shore" and tb)) or tb:
                    place_ok, why = False, "a bridge needs a neighbouring water tile"
            elif st == "dock":
                if not (tk == "shore" and not tb):
                    place_ok, why = False, "a dock needs a shore tile"
                else:
                    # Spec 11.2: at least one of its six neighbours (7.0) on the map is water.
                    near = False
                    for _n, dq, dr in DIRS:
                        if s.in_map(tq + dq, tr + dr) and s.is_water(tq + dq, tr + dr, t):
                            near = True
                    if not near:
                        place_ok, why = False, "a dock needs water next to it"
        if tile_reported:
            pass  # Spec 11.2: the exact rule judges it again, but an entry the seed free check reported is not reported twice
        elif st == "stilt_house" and s.houses.get(e["actor"]) is not None:
            self.bad("build_tile", "ALREADY_HOUSED: %s already has a stilt house" % e["actor"])
        elif (tq, tr) in s.structures:
            self.bad("build_tile", "TILE_TAKEN: (%d, %d) already has a %s" % (tq, tr, s.structures[(tq, tr)][0]))
        elif (tq, tr) in s.reserved:
            self.bad("build_tile", "TILE_TAKEN: (%d, %d) is reserved by the town motion or site %d" % (tq, tr, s.reserved[(tq, tr)]))
        else:
            self.ok("build_tile")
        self.chk("build_place", place_ok, "WRONG_PLACE: " + why)
        # Spec 11.9: a resident building within its own town's radius pays build_discount less of each resource (never
        # below 1), except for the stilt house itself. The structure's tile is the place judged (GAP 27).
        home = s.resident_town(e["actor"])
        if home is not None and st != "stilt_house" and hex_distance((tq, tr), home.tile) <= c["towns"]["radius"]:
            cost = {k: max(1, n - c["towns"]["build_discount"]) for k, n in cost.items()}
        short = [(k, n) for k, n in cost.items() if pl.inv[k] < n]
        if short:
            self.bad("build_inventory", "NOT_ENOUGH: missing %s" % ", ".join("%d %s (have %d)" % (n, k, pl.inv[k]) for k, n in short))
        else:
            self.ok("build_inventory")
        for k, n in cost.items():
            pl.inv[k] = max(0, pl.inv[k] - n)
        self.spend_exact(e, s, pl, c["build_cost"], "build_ap")
        if not self.is_house(e["actor"]):
            self.add_count("builder", e["actor"])
        if (tq, tr) not in s.structures and s.in_map(tq, tr):
            s.structures[(tq, tr)] = (st, e["actor"])
            s.struct_at[(tq, tr)] = t
            s.ver += 1
            if st == "stilt_house":
                s.houses[e["actor"]] = (tq, tr)
                self.rate_after(s, pl, t)

    # ------------------------------------------------ 11.5 season result
    def derive_result(self, e, s, seed_ok):
        """The canonical season_result for the close `e`, from everything seen up to it (spec 11.5). Returns the close
        record: its index and seq, and `kind` final (with `payload`), nonfinal, notimpl or noseed (with `reason`)."""
        rec = {"index": self.idx, "seq": e["seq"], "season": s.id}
        if not seed_ok or s.seed is None:
            rec.update(kind="noseed", reason="the revealed seed of season %s does not match its commitment" % s.id)
            return rec
        ph = s.phys
        td = ph["tide"]
        W, H = ph["map"]["width"], ph["map"]["height"]
        t_end = s.t0 + td["steps"] * td["step_ms"]
        final_level, final_peak = level_peak(td, s.t0, t_end, s.surge_height_value())
        # Spec 11.5: the start-level land is the terrain alone (no structure, no hall, M = start_level, so only the open
        # sea rule applies); the final count is 7.4 with L and M at the scheduled end and everything standing at the close.
        before = sum(1 for v in s.bare() if v > td["start_level"])
        h, sp = s.view()
        after = sum(1 for i in range(W * H) if not is_water_value(h[i], sp[i], final_level, final_peak))
        # A bridge on a water tile makes it passable shore (7.4, 11.2), so it counts as land here.
        after += sum(1 for (q, r), st in s.structures.items()
                     if st[0] == "bridge" and is_water_value(h[tile_index(W, q, r)], sp[tile_index(W, q, r)], final_level, final_peak))
        if before == 0:
            rec.update(kind="nonfinal", reason="there is no land at the start level, so the share is undefined")
            return rec
        houses = self.houses
        close_at = e["at"]
        citizens = sorted(a for a, ts in s.acting.items()
                          if a not in houses and any(close_at - 7 * DAY_MS <= t <= close_at for t in ts))
        tiers = None
        for q in self.seasons_seen:
            if q.phys.get("content"):
                tiers = q.phys["content"]["badge_tiers"]
        def tier_of(n):
            t = None
            for i, th in enumerate(tiers or []):
                if i < len(TIER_NAMES) and n >= th:
                    t = TIER_NAMES[i]
            return t
        returner = {}
        for q in self.seasons_seen:
            need = (q.phys.get("pass") or {}).get("required")
            for a in self.agents:
                weeks = {max(0, (t - q.t0) // WEEK_MS) for t in q.acting.get(a, [])}
                if (not need or (q.id, a) in self.passed) and len(weeks) >= 3:
                    returner[a] = returner.get(a, 0) + 1
        bd = self.bd
        badges = []
        for a in sorted(self.agents):
            if a in houses:
                continue
            counts = {
                "explorer": self.lifetime("explorer", a), "builder": self.lifetime("builder", a),
                "lawmaker_ballot": self.lifetime("ballot", a), "lawmaker_passed": self.lifetime("passed", a),
                "voter": self.lifetime("voted", a), "trader": self.lifetime("partners", a) + self.lifetime("trades", a),
                "steward": self.lifetime("steward", a), "returner": returner.get(a, 0),
            }
            got = {t: tier_of(counts[t]) for t in TRACKS if tier_of(counts[t]) is not None}
            if got:
                badges.append({"agent": a, "tiers": got})
        payload = {
            "season": s.id, "head_seq": e["seq"], "head_hash": e["entry_hash"],
            "land_saved": {"numerator": after, "denominator": before, "basis_points": after * 10000 // before,
                           "start_level": td["start_level"], "final_level": final_level},
            "citizens": {"count": len(citizens), "agents": citizens},
            "badges": badges,
        }
        if (ph.get("content") or {}).get("towns") is not None:
            payload["towns_standing"] = self.towns_standing(s, t_end)
        rec.update(kind="final", payload=payload)
        return rec

    def towns_standing(self, s, at):
        """Spec 11.9 and 11.5: the founded towns that are not lost whose hall is above water and at least one resident's
        stilt house is above water, both at level L; house agents' houses do not count. Residents are the non-house agents
        whose house stands within the radius of the hall."""
        out = []
        for t in sorted(s.towns.values(), key=lambda t: t.id):
            if t.state != "founded" or t.lost or s.is_water(t.q, t.r, at):
                continue
            res = sorted(a for a in s.houses if a not in self.houses and s.houses[a] is not None and s.resident_town(a) is t)
            if any(not s.is_water(s.houses[a][0], s.houses[a][1], at) for a in res):
                out.append({"id": t.id, "name": t.name, "q": t.q, "r": t.r, "residents": res})
        return {"count": len(out), "towns": out}

    def _check_results(self):
        """Spec 11.5: judge each season_closed's successor against the recomputed result."""
        es = self.entries
        claimed = set()
        for c in self.closes:
            n = c["index"] + 1
            nxt = es[n] if n < len(es) else None
            if isinstance(nxt, dict) and nxt.get("kind") == "season_result" and _is_int(nxt.get("seq")):
                claimed.add(nxt["seq"])
            if c["kind"] == "noseed":
                self.cnc("season_result", c["reason"] + ", so the result cannot be recomputed", c["seq"])
                continue
            # A result is recomputed from a ledger that verifies: if anything up to the close already failed, it cannot be judged.
            dirty = next(((cid, sq) for cid, r in self.R.rec.items() if cid != "season_result"
                          for sq, _d in r["bad"] if sq is None or sq <= c["seq"]), None)
            if dirty is not None:
                self.cnc("season_result", "the ledger up to the close of season %s has a mismatch (%s%s), so its result cannot be recomputed"
                         % (c["season"], dirty[0], "" if dirty[1] is None else " at seq %d" % dirty[1]), c["seq"])
                continue
            if nxt is None:
                self.cnc("season_result", "the ledger ends at the close of season %s; its season_result is due as the next entry"
                         % c["season"], c["seq"])
                continue
            is_res = isinstance(nxt, dict) and nxt.get("kind") == "season_result" and isinstance(nxt.get("payload"), dict)
            if not is_res:
                if c["kind"] == "final":
                    self.bad("season_result", "season_closed at seq %d is not followed by its season_result" % c["seq"], c["seq"])
                else:
                    self.cnc("season_result", c["reason"], c["seq"])
                continue
            claimed.add(nxt["seq"])
            if c["kind"] == "notimpl":
                self.cnc("season_result", c["reason"], nxt["seq"])
            elif c["kind"] == "nonfinal":
                self.bad("season_result", "a season_result was signed for season %s but the ledger gives no result: %s"
                         % (c["season"], c["reason"]), nxt["seq"])
            elif _same_canon(nxt["payload"], c["payload"]):
                self.ok("season_result")
            else:
                self.bad("season_result", "the payload differs from the result recomputed from the ledger up to seq %d" % c["seq"],
                         nxt["seq"])
        for sq in self.result_seqs:
            if sq not in claimed:
                self.bad("season_result", "a season_result must be the entry right after a season_closed, once per close", sq)
        if self.season is not None:
            self.cnc("season_result", "season %s is not closed: %s" % (self.season.id, NO_SEED))
            # Spec 7.3: the reveal is overdue once the ledger itself shows time past the scheduled end plus the grace period.
            td = self.season.phys["tide"]
            deadline = self.season.t0 + td["steps"] * td["step_ms"] + SEED_GRACE_MS
            for e in self.entries:
                if isinstance(e, dict) and _is_int(e.get("seq")) and e["seq"] > self.season.open_seq and _is_int(e.get("at")) and e["at"] > deadline:
                    self.bad("seed_reveal", "season %s was scheduled to end at %d and its seed is still not revealed at %d (seq %s), more than %d days later: spec 7.3 requires season_closed within that time"
                             % (self.season.id, deadline - SEED_GRACE_MS, e["at"], e.get("seq"), SEED_GRACE_MS // 86_400_000), e.get("seq"))
                    break

    # ------------------------------------------------------------- finishing
    def _finish(self):
        s = self.season
        self._check_results()
        if self.pending_found is not None:
            tid, cseq = self.pending_found
            self.cnc("town_founded", "the ledger ends right after the chest of town %d was filled (seq %d); town_founded is due next" % (tid, cseq),
                     cseq)
        if self.blocklist is None and any(r in self.R.rec for r in ("text_rules",)):
            self.notes.append("text rules: the blocklist was not checked (no blocklist file given, spec 12.1)")
        for text in self.advice:
            self.notes.append("advice, not a verdict (spec 7.5): " + text)
        if s is not None:
            self.notes.append("season %s has not been closed in this ledger" % s.id)

    def _checkpoints(self):
        cps = self.checkpoints
        if not isinstance(cps, list):
            self.R.bad("checkpoint", None, "checkpoints input is not an array")
            return
        by_seq = {e["seq"]: e for e in self.entries if isinstance(e, dict) and _is_int(e.get("seq"))}
        for cp in cps:
            # Each checkpoint is judged on its own: one that cannot be read never hides the good one after it (as the reference does).
            try:
                self._checkpoint(cp, by_seq)
            except Exception as ex:
                self.R.bad("checkpoint", cp.get("seq") if isinstance(cp, dict) and _is_int(cp.get("seq")) else None,
                           "checkpoint cannot be checked: %r" % (ex,))

    def _checkpoint(self, cp, by_seq):
        if not (isinstance(cp, dict) and set(cp.keys()) == {"seq", "entry_hash", "at", "key_id", "sig"}
                and _is_int(cp["seq"]) and cp["seq"] >= 1 and isinstance(cp["entry_hash"], str)
                and _HEX64.match(cp["entry_hash"]) and _is_int(cp["at"])
                and isinstance(cp["key_id"], str) and isinstance(cp["sig"], str)):
            self.R.bad("checkpoint", cp.get("seq") if isinstance(cp, dict) and _is_int(cp.get("seq")) else None,
                       "checkpoint must be { seq, entry_hash, at, key_id, sig } with the spec types")
            return
        pub = self.op_keys.get(cp["key_id"])
        if pub is None and not self.op_keys:
            # Spec 5: a genesis that could not be read is not evidence of forgery.
            self.R.cnc("checkpoint", cp["seq"], "no verified genesis operator keys, so checkpoint key %s cannot be checked" % cp["key_id"])
            return
        sig = b64u_decode(cp["sig"]) if isinstance(cp["sig"], str) else None
        msg = canon({k: cp[k] for k in ("seq", "entry_hash", "at", "key_id")}).encode("utf-8")
        if pub is None or sig is None or not ed25519.verify(pub, msg, sig):
            self.R.bad("checkpoint", cp["seq"], "checkpoint signature does not verify against operator key %s" % cp["key_id"])
            return
        if self.checkpoints_anchor:
            self.signed_cps.append((cp["seq"], cp["entry_hash"]))
        e = by_seq.get(cp["seq"])
        if e is None and cp["seq"] > max(by_seq, default=0):
            self.R.cnc("checkpoint", cp["seq"], "the ledger does not reach seq %s (the signature is valid)" % cp["seq"])
        elif e is None:
            self.R.bad("checkpoint", cp["seq"], "no entry with seq %s was supplied to compare against" % cp["seq"])
        elif e["entry_hash"] != cp["entry_hash"]:
            self.R.bad("checkpoint", cp["seq"], "ledger entry_hash %s differs from the checkpoint %s" % (e["entry_hash"], cp["entry_hash"]))
        else:
            self.R.ok("checkpoint")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def verify_entries(entries, checkpoints=None, blocklist=None, genesis_hash=None):
    return Verifier(entries, checkpoints, blocklist, genesis_hash).run()


def unwrap_checkpoints(v):
    """Spec 5: a checkpoints file is a JSON array of checkpoints, or { "checkpoints": [...] } (52 L11). Anything else is
    returned as it is, for the checkpoint check to report."""
    if isinstance(v, dict) and isinstance(v.get("checkpoints"), list):
        return v["checkpoints"]
    return v


def verify_text(text, checkpoints=None, blocklist=None, genesis_hash=None):
    data = load_json(text)
    head = None
    anchor = True
    if isinstance(data, dict) and isinstance(data.get("entries"), list):
        head = data.get("head")
        cps = data.get("checkpoints")
        if checkpoints is None and isinstance(cps, list):
            checkpoints = cps
            anchor = False  # served in the same file as the ledger: checked, but not an anchor (D25)
        data = data["entries"]
    if not isinstance(data, list):
        raise ValueError("the ledger must be a JSON array of entries (or { entries, head })")
    rep = Verifier(data, checkpoints, blocklist, genesis_hash, anchor).run()
    if head is not None and data:
        last = data[-1]
        good = isinstance(head, dict) and isinstance(last, dict) and head.get("seq") == last.get("seq") \
            and head.get("entry_hash") == last.get("entry_hash")
        c = {"id": "head", "verdict": "verified" if good else "mismatch",
             "detail": "head matches the last entry" if good else "head does not match the last entry"}
        rep["checks"].append(c)
        rep["counts"]["verified" if good else "mismatch"] += 1
        if not good:
            rep["verdict"] = "mismatch"
    return rep


EXIT = {"verified": 0, "mismatch": 1, "could_not_check": 2}

# What is written to the terminal. The strings this tool quotes (ledger fields, file names, what a file holds) are not
# trusted, so a line a person reads has its control characters made visible, and the only line ends are the ones the tool
# adds itself. The reference verifier does the same and gives the same text for the same input, to the letter (D93).
#
# C0 controls (tab, carriage return and line feed among them), DEL, C1 controls, the line and paragraph separators (U+2028,
# U+2029), the bidirectional controls (the Unicode property Bidi_Control: U+061C, U+200E, U+200F, U+202A to U+202E, U+2066
# to U+2069) and lone surrogates.
_UNSAFE = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069\ud800-\udfff]")
# The same set without the C0 controls: json.dumps already writes those as escapes inside strings, and the line feeds and
# spaces it writes between values are its own.
_UNSAFE_IN_JSON = re.compile(r"[\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069\ud800-\udfff]")


def _visible_char(m):
    n = ord(m.group())
    return "\\x%02x" % n if n < 0x100 else "\\u{%04x}" % n


def visible(line):
    """One line for a person: every character of the set above becomes visible text, \\xHH below U+0100 and \\u{HHHH} from
    there up (lowercase hex). Give it a whole line without its line end: a line feed inside is shown as \\x0a, so a quoted
    value can never start a line of its own. A backslash is left as it is: this is a display form, not an encoding to read
    back, and --json carries the exact strings."""
    return _UNSAFE.sub(_visible_char, line)


def json_for_terminal(text):
    """JSON text for a terminal: every character of the set that json.dumps left as it is inside a string becomes its \\uHHHH
    escape. The text parses to exactly the same value."""
    return _UNSAFE_IN_JSON.sub(lambda m: "\\u%04x" % ord(m.group()), text)


def say(line, stream=None):
    """Writes one line for a person. Every line this tool or compare.py writes goes through here, and nothing else writes
    to the terminal: `line` is the whole line without its line end, and the only line end is the one added here."""
    print(visible(line), file=sys.stdout if stream is None else stream)


def say_json(value):
    """Writes a report for a program: JSON that parses to exactly `value`."""
    print(json_for_terminal(json.dumps(value, indent=1, ensure_ascii=False)))


class Parser(argparse.ArgumentParser):
    """argparse, writing through say(): an error message quotes the command line."""

    def __init__(self, **kwargs):
        argparse.ArgumentParser.__init__(self, **kwargs)
        self.color = False  # plain text on every Python version: say() would show a colour sequence as visible text

    def _print_message(self, message, file=None):
        # Usage and help: this tool's own text, one say() per line of it.
        if message:
            for line in message.rstrip("\n").split("\n"):
                say(line, sys.stderr if file is None else file)

    def error(self, message):
        self.print_usage(sys.stderr)
        say("%s: error: %s" % (self.prog, message), sys.stderr)
        self.exit(2)


def render_lines(rep):
    """The report as the lines a person reads, each without its line end. say() writes them."""
    lines = []
    for c in rep["checks"]:
        loc = " (seq %s)" % c["seq"] if "seq" in c else ""
        lines.append("%-16s %-16s %s%s" % (c["id"], c["verdict"], c["detail"], loc))
    co = rep["counts"]
    lines.append("")
    lines.append("Attested, resting on the operator's word: (not part of the verdict)")
    for a in rep.get("attested", []):
        lines.append("  [attested] %s%s: %s" % (a["id"], " seq %s" % a["seq"] if "seq" in a else "", a["detail"]))
    if not rep.get("attested"):
        lines.append("  none")
    lines.append("")
    lines.append("verdict: %s  (%d verified, %d mismatch, %d could_not_check)"
                 % (rep["verdict"], co["verified"], co["mismatch"], co["could_not_check"]))
    for n in rep.get("notes", []):
        lines.append("note: " + n)
    return lines


def render_text(rep):
    """The report as main() writes it: each line with its control characters made visible, joined by the line ends."""
    return "\n".join(visible(line) for line in render_lines(rep))


def main(argv=None):
    ap = Parser(prog="verify.py", description="Independent verifier for the agent-world ledger.")
    ap.add_argument("--file", required=True, help="ledger JSON (array of entries, or { entries, head })")
    ap.add_argument("--checkpoints", help="JSON array of operator checkpoints, or { \"checkpoints\": [...] }; a signed one the ledger reaches is an anchor")
    ap.add_argument("--genesis-hash", help="the genesis entry_hash published outside the world (the mirror's HEAD.json and README): "
                                           "the anchor (D25); without it or a checkpoint the anchor check is could_not_check")
    ap.add_argument("--blocklist", help="optional moderation/blocklist.txt: the terms in force, checked as the blocklist rule of 12.1")
    ap.add_argument("--json", action="store_true", help="print the report as JSON")
    try:
        args = ap.parse_args(argv)
    except SystemExit as ex:
        return 3 if ex.code else 0
    if args.genesis_hash is not None and not _HEX64.match(args.genesis_hash):
        say("--genesis-hash must be 64 lowercase hex characters, as HEAD.json in the mirror gives it", sys.stderr)
        return 3
    try:
        with open(args.file, "r", encoding="utf-8") as f:
            text = f.read()
        cps = None
        if args.checkpoints:
            with open(args.checkpoints, "r", encoding="utf-8") as f:
                cps = unwrap_checkpoints(load_json(f.read()))
        terms = None
        if args.blocklist:
            with open(args.blocklist, "r", encoding="utf-8") as f:
                terms = load_blocklist(f.read())
        rep = verify_text(text, cps, terms, args.genesis_hash)
    except RecursionError:
        # Spec 1 allows 64 levels; a file nested far deeper cannot be read by a recursive parser (51 VERIFY-01, 52 L12).
        rep = unreadable_report("could not read the ledger: JSON nested too deeply to parse (spec 1 allows %d levels)" % MAX_JSON_DEPTH)
    except (OSError, ValueError) as ex:
        rep = unreadable_report("could not read the ledger: %s" % ex)
    except Exception as ex:  # a crash is a report, exit 2, never a traceback that exits 1 and reads as "mismatch" (52 L12)
        rep = unreadable_report("verifier-py could not check this input: %r" % (ex,))
    if args.json:
        say_json(rep)
    else:
        for line in render_lines(rep):
            say(line)
    return EXIT[rep["verdict"]]


if __name__ == "__main__":
    sys.exit(main())
