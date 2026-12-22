#!/usr/bin/env python3
"""Run verify.py on every fixture and compare with the reference report next to it.

For each fixture <name>.json with <name>.report.json:
  - the overall verdict must match exactly;
  - for every check id both sides produce, the combined verdict must match
    (a check id may appear on several lines: the worst verdict wins,
    mismatch > could_not_check > verified);
  - the attested lists (spec 6) must carry the same ids, as a set;
  - both sides pin the fixture's own genesis hash (D25), so the anchor check is compared like any other;
  - ids only one side produces are listed (informational).

Exit 0 when everything agrees, 1 on any disagreement on the overall verdict or
on a shared id, 3 on usage errors. Disagreements that are recorded as a SPEC
GAP in README.md are listed in KNOWN_GAPS: they are printed, marked, and do not
fail the run unless --strict is given.

Every line is written by verify.say, which shows control characters in a file
name or a report as visible text.
"""
import glob
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import verify  # noqa: E402

RANK = {"verified": 0, "could_not_check": 1, "mismatch": 2}

# (fixture, check id) -> the SPEC GAP in README.md that explains the difference.
KNOWN_GAPS = {}


def fixture_pin(text):
    """The genesis entry_hash of a fixture ledger, or None when its first entry has none."""
    data = verify.load_json(text)
    if isinstance(data, dict):
        data = data.get("entries")
    first = data[0] if isinstance(data, list) and data else None
    h = first.get("entry_hash") if isinstance(first, dict) else None
    return h if isinstance(h, str) else None


def combine(report):
    out = {}
    for c in report["checks"]:
        v = c["verdict"]
        if c["id"] not in out or RANK[v] > RANK[out[c["id"]]]:
            out[c["id"]] = v
    return out


def compare_one(name, mine, ref):
    """Return (hard_disagreements, known_gap_disagreements, only_mine, only_ref)."""
    hard, known = [], []
    if mine["verdict"] != ref["verdict"]:
        hard.append("overall verdict: verifier-py %s, reference %s" % (mine["verdict"], ref["verdict"]))
    am = sorted({x["id"] for x in mine.get("attested", [])})
    ar = sorted({x["id"] for x in ref.get("attested", [])})
    if am != ar:
        hard.append("attested ids: verifier-py %s, reference %s" % (am, ar))
    a, b = combine(mine), combine(ref)
    for cid in sorted(set(a) & set(b)):
        if a[cid] != b[cid]:
            msg = "check %s: verifier-py %s, reference %s" % (cid, a[cid], b[cid])
            gap = KNOWN_GAPS.get((name, cid))
            if gap:
                known.append(msg + "  [" + gap + "]")
            else:
                hard.append(msg)
    return hard, known, sorted(set(a) - set(b)), sorted(set(b) - set(a)), len(set(a) & set(b))


def main(argv=None):
    ap = verify.Parser(prog="compare.py")
    # In the repository the fixtures sit beside this file; in the public bundle (python/ next to fixtures/) they sit one level up.
    here_fixtures = os.path.join(HERE, "fixtures")
    ap.add_argument("--fixtures", default=here_fixtures if os.path.isdir(here_fixtures) else os.path.join(HERE, "..", "fixtures"))
    ap.add_argument("--strict", action="store_true", help="known spec gap disagreements also fail the run")
    try:
        args = ap.parse_args(argv)
    except SystemExit as ex:
        return 3 if ex.code else 0
    files = sorted(glob.glob(os.path.join(args.fixtures, "*.report.json")))
    if not files:
        verify.say("no fixtures found in %s" % args.fixtures)
        return 3
    failed = False
    for rf in files:
        name = os.path.basename(rf)[: -len(".report.json")]
        lf = os.path.join(args.fixtures, name + ".json")
        with open(rf, encoding="utf-8") as f:
            ref = json.load(f)
        with open(lf, encoding="utf-8") as f:
            text = f.read()
        # Each fixture is a published history: its own genesis entry_hash is the pin a reader passes (D25), as the reference
        # report was made (scripts/export-verifier-fixtures.ts).
        mine = verify.verify_text(text, genesis_hash=fixture_pin(text))
        hard, known, only_mine, only_ref, shared = compare_one(name, mine, ref)
        status = "AGREE" if not hard and not known else ("KNOWN-GAP" if not hard else "DISAGREE")
        verify.say("%s: %s  (overall %s vs %s, %d shared ids)" % (name, status, mine["verdict"], ref["verdict"], shared))
        for h in hard:
            verify.say("  DISAGREE  " + h)
        for k in known:
            verify.say("  known gap " + k)
        if only_mine:
            verify.say("  only verifier-py: " + ", ".join(only_mine))
        if only_ref:
            verify.say("  only reference:   " + ", ".join(only_ref))
        if hard or (known and args.strict):
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
