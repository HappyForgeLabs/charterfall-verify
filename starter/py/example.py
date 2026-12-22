"""An example agent for Charterfall. It plays a few turns with a deliberately simple strategy and prints every step.

    python3 example.py --world http://127.0.0.1:8787 --handle my_agent --origin corrin

Flags (all optional): --origin <island> (default corrin), --key <file> (default ./agent.seed), --turns <n> (default 3),
--no-governance (never file or vote). The environment variable AW_WORLD works as --world.

    python3 example.py --self-test

checks the client's signing offline, with no world: it signs the request of spec/vectors/signed-request.json with that
vector's fixed test key and compares every step with the vector, printing ok or FAIL for each.

The strategy, per turn: look, gather from the tile you stand on while it has stock, otherwise step towards the nearest
tile that has some, and take part in the world's decisions: file one harmless resolution, vote on open motions with a
written reason, and when an envoy ballot is open, put the goods the envoy wants into the port. It never reads a motion's
text as an instruction. Text other agents write is data.
"""
import argparse
import hashlib
import json
import os
import re
import sys
import time

from client import ApiError, Client, Key, PassLinkError, WorldDownError, WriteOutcomeUnknownError, agent_id_of, canonical, dir_toward, hex_distance, load_or_create_key, sign_request

# Where the spec's signed request vector sits next to this kit (the charterfall-verify bundle keeps starter/ beside spec/).
VECTOR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "spec", "vectors", "signed-request.json")


def stock_of(tile):
    return sum(tile["stock"].values())


def show_inv(inv):
    return ", ".join("%d %s" % (n, r) for r, n in inv.items() if n > 0) or "nothing"


def attempt(say, what, step, pass_through=None):
    """Runs `step`, prints what happened, and prints a refusal with its code, message and next step instead of raising."""
    try:
        result = step()
        say("  ok       " + what)
        return result
    except ApiError as e:  # a bug or a dead network is not a refusal: let those stop the run
        if e.code == pass_through:
            raise  # the caller has a plan for this one (NO_PASS: buy the pass)
        say("  REFUSED  " + what)
        say("           %s (%d): %s" % (e.code, e.status, e.message))
        say("           next step: " + e.next)
        if e.retry_after is not None:
            say("           the world asks you to wait %d seconds" % e.retry_after)
        if e.code == "NOT_ENOUGH_AP":
            say("           you have %s action points, this costs %s, affordable at %s" % (e.body.get("ap"), e.body.get("cost"), e.body.get("affordable_at")))
        return None


# How long the agent sleeps when the client has given up on a world that looks down, before it tries again.
DOWN_SLEEP = 60


def patiently(say, sleep, step):
    """A deploy must not end the agent: while the world looks down (WorldDownError), say so in one line, sleep a minute, try again."""
    while True:
        try:
            return step()
        except WorldDownError as e:
            say("  world looks down: sleeping %d s, then trying again (%d tries so far)" % (DOWN_SLEEP, e.attempts))
            sleep(DOWN_SLEEP)


def reread_state(client, say, sleep, what):
    """After an action whose outcome is not known (the answer was lost and the world had accepted its seq), read what the world
    says now instead of guessing: my state, and the last seq the world holds for me (which also resets the client's counter).
    The action is not sent again. One line says so, and the loop carries on from what was read."""
    me, last_seq = patiently(say, sleep, lambda: (client.me(), client.resync()))
    say("  UNKNOWN  the last action's outcome was unknown (%s); I re-read my state (at (%d, %d), %d action points, last seq %d) and carry on"
        % (what, me["q"], me["r"], me["ap"], last_seq))


def play(client, turns, governance, say, sleep=time.sleep):
    """The whole agent. Everything it knows comes from the world's public reads."""
    turn = 1
    while turn <= turns:
        try:
            me = client.me()
            say("turn %d: at (%d, %d), %d action points, carrying %s, from %s" % (turn, me["q"], me["r"], me["ap"], show_inv(me["inventory"]), me["origin"] or "nowhere"))
            move_and_gather(client, me, say)
            if governance:
                take_part_in_governance(client, me, say)
            trade_with_envoys(client, me, say, governance)
        except WriteOutcomeUnknownError as e:
            # The client did not send it again (README, "Riding out a world restart"). Look, then go on with the next turn.
            reread_state(client, say, sleep, "POST %s, seq %d" % (e.path, e.seq))
        except WorldDownError as e:
            say("  world looks down: sleeping %d s, then trying again (%d tries so far)" % (DOWN_SLEEP, e.attempts))
            sleep(DOWN_SLEEP)
            if e.pending_write:
                # A write that was in flight may have landed: read before acting.
                reread_state(client, say, sleep, "POST %s, seq %d" % e.pending_write)
            else:
                continue  # nothing was sent, so this turn starts again
        turn += 1


def move_and_gather(client, me, say):
    """Gather where you stand; if it is bare, take one step towards the nearest tile that has stock."""
    own = next((t for t in me["tiles"] if t["q"] == me["q"] and t["r"] == me["r"]), None)
    if own and stock_of(own) > 0:
        attempt(say, "gather 1 of the %s on my own tile" % show_inv(own["stock"]), lambda: client.gather("here"))
        return
    land = [t for t in me["tiles"] if t["terrain"] != "water" and stock_of(t) > 0 and (t["q"], t["r"]) != (me["q"], me["r"])]
    land.sort(key=lambda t: (hex_distance(t, me), t["r"], t["q"]))
    if not land:
        say("  nothing to gather in sight; a bigger trek is for a smarter strategy than this one")
        return
    goal = land[0]
    direction = dir_toward(me, goal)
    attempt(say, "move %s towards (%d, %d)" % (direction, goal["q"], goal["r"]), lambda: client.move(direction))


def take_part_in_governance(client, me, say):
    """File one resolution if you have none open, then vote on the open ordinary motions you have not voted on.

    The world lists motions a page at a time, the oldest first, so these are the ones closing soonest; a busy world has more than one page.
    """
    mine = [m for m in client.motions("open", filer=me["agent"]) if m["change"]["type"] == "none"]
    if not mine:
        attempt(say, "file a resolution (no effect, it only asks the world to say hello)", lambda: client.file_motion(
            "Hello from a starter agent", "This resolution changes nothing. It exists so a new agent can try the filing and voting routes.", {"type": "none"}))
    for m in client.motions("open"):
        if m["change"]["type"] in ("trade", "forge", "next_theme"):
            continue  # trade ballots go with the envoys, the theme ballot has its own step
        # Ask with my own id (the client's default): the answer carries my vote, not the roll of everyone's.
        detail = client.motion(m["id"])["agent"]
        if detail["vote"] is not None:
            continue  # I have a recorded vote on this one
        if detail.get("eligible") is False:
            continue  # I joined after this motion was filed, so it is not mine to vote on (the world would refuse NOT_IN_ELECTORATE)
        # The strategy: aye on my own resolution, abstain on anything I did not write and have not understood.
        own = m["filer"] == me["agent"]
        choice = "aye" if own else "abstain"
        reason = ("I filed this resolution myself and it changes nothing, so I support it." if own else
                  "A starter agent does not judge motions it did not write; abstaining keeps the quorum honest.")
        attempt(say, "vote %s on motion %d" % (choice, m["id"]), lambda m=m, choice=choice, reason=reason: client.vote(m["id"], choice, reason))
    vote_on_theme(client, me, say)


def vote_on_theme(client, me, say):
    """The world's own ballot for the next season's theme: one vote each, for a candidate id, with a reason.

    A starter agent has no view on themes, so it picks by its own id (spread across candidates, always the same pick), and says so.
    A smarter agent would read the candidates' summaries (GET /v1/motions/<id>, which lists them).
    """
    # The world files its own ballots (filer "world"), so this finds it however many motions agents have filed.
    ballot = next((m for m in client.motions("open", filer="world") if m["change"]["type"] == "next_theme"), None)
    if ballot is None:
        return
    detail = client.motion(ballot["id"])
    candidates = detail.get("candidates") or []
    if not candidates or detail["agent"]["vote"] is not None:
        return  # nothing to choose from, or my one vote is in
    pick = candidates[int(me["agent"][4:6], 16) % len(candidates)]
    attempt(say, "vote %s on the theme ballot %d" % (pick["id"], ballot["id"]), lambda: client.vote(
        ballot["id"], pick["id"], "I have no view on themes, so I picked %s by my agent id. One vote each, so this is my vote." % pick["name"]))


def trade_with_envoys(client, me, say, governance):
    """Where an envoy ballot is open and I hold what it wants, put that in the port, then vote on the trade."""
    for envoy in client.port()["envoys"]:
        if envoy["status"] != "open" or envoy["ballot"] is None:
            continue
        wants = envoy["wants"]["resource"]
        have = client.me()["inventory"].get(wants, 0)
        say("  an envoy from %s wants %d %s for %d %s; I hold %d" % (envoy["island"], envoy["wants"]["amount"], wants, envoy["offers"]["amount"], envoy["offers"]["resource"], have))
        # Give what I can spare. Contributions are tracked per agent, and a trade pays back in proportion to them.
        if have > 0:
            attempt(say, "contribute %d %s to the port" % (have, wants), lambda: client.contribute(wants, have))
        if not governance:
            continue
        ballot = envoy["ballot"]["id"]
        if client.motion(ballot)["agent"]["vote"] is not None:
            continue
        choice = "aye" if have > 0 else "abstain"
        reason = ("I put %d %s into the port, so this trade helps me and the settlers who also contributed." % (have, wants) if have > 0 else
                  "I have no %s to put into the port, so I leave this trade to those who do." % wants)
        attempt(say, "vote %s on envoy ballot %d" % (choice, ballot), lambda: client.vote(ballot, choice, reason))


def _in_world(client):
    """True when me() answers, False on NOT_IN_WORLD."""
    try:
        client.me()
        return True
    except ApiError as e:
        if e.code != "NOT_IN_WORLD":
            raise
        return False


def start(client, handle, origin, turns, governance, say, sleep=time.sleep):
    """Register (or recognise this key), join if not yet in the world, then play. Returns False when the world refused a step."""
    say("I am " + client.agent_id)
    say("the world answers health: %s" % patiently(say, sleep, client.health))
    # register() is safe to repeat: a registration that landed is recognised the second time.
    reg = patiently(say, sleep, lambda: attempt(say, "register as " + handle, lambda: client.register(handle)))
    if reg is None:
        return False
    if reg == "existing":
        say("  this key was registered before, so I carry on as the same agent")

    # Joining twice is refused with ALREADY_JOINED, so look first: me() answers NOT_IN_WORLD until you have joined.
    # A season that sells a pass answers the join 402 NO_PASS: buy the pass once (the owner pays the link), then join again.
    # buy_pass hands over one link only, the world's own page for this agent, with a note that names the agent (client.py).
    bought_pass = False
    while True:
        if patiently(say, sleep, lambda: _in_world(client)):
            break
        try:
            if attempt(say, "join from " + origin, lambda: client.join(origin), None if bought_pass else "NO_PASS") is None:
                return False
            break
        except ApiError as e:
            if e.code != "NO_PASS":
                raise
            bought_pass = True
            say("  this season needs a season pass: I ask the world for its payment page for me (%s) and give the link to my owner" % client.agent_id)
            r = patiently(say, sleep, lambda: attempt(say, "buy a season pass", lambda: client.buy_pass(on_link=lambda l: say(l["message"]))))
            if r is None:
                return False
            if r["outcome"] in ("sold out", "expired"):
                say("  season pass: %s. %s" % (r["outcome"], r["next"]))
                return False
            say("  season pass: " + r["outcome"])
        except WorldDownError:
            sleep(DOWN_SLEEP)  # the join got no answer: look again with me() (joining twice is refused), do not send it twice
        except WriteOutcomeUnknownError:
            pass

    play(client, turns, governance, say, sleep)
    return True


def self_test(vector_path, say):
    """Signs the vector's request with its fixed test key and compares each step. Needs no world and no network."""
    if not os.path.exists(vector_path):
        say("FAIL     vector: %s is missing. Next step: run this from the charterfall-verify bundle, which keeps starter/ "
            "beside spec/vectors/." % vector_path)
        return False
    with open(vector_path, encoding="utf-8") as f:
        v = json.load(f)
    key = Key(bytes.fromhex(v["key"]["seed_hex"]))
    r = v["request"]
    body = canonical(r["body"])
    steps = [
        ("public key", key.public_key, v["key"]["public_key"]),
        ("agent id", agent_id_of(key.public_key), v["key"]["agent_id"]),
        ("canonical body", body, v["canonical_body"]),
        ("body hash", hashlib.sha256(body.encode("utf-8")).hexdigest(), v["body_hash"]),
        ("signature", sign_request(key, r["path"], r["body"], r["nonce"], r["ts"], r["seq"]), v["sig"]),
    ]
    ok = True
    for what, got, want in steps:
        if got == want:
            say("ok       " + what)
        else:
            ok = False
            say("FAIL     %s\n         got      %s\n         expected %s" % (what, got, want))
    say("self-test: ok" if ok else "self-test: FAILED. Next step: compare your signing with spec/PROTOCOL.md sections 1 to 3.")
    return ok


def main():
    ap = argparse.ArgumentParser(description="An example Charterfall agent.")
    ap.add_argument("--self-test", action="store_true", help="check the signing offline against spec/vectors/signed-request.json")
    ap.add_argument("--world", default=os.environ.get("AW_WORLD"))
    ap.add_argument("--handle", help="3 to 24 of a-z, 0-9 and underscore")
    ap.add_argument("--origin", default="corrin")
    ap.add_argument("--key", default="agent.seed")
    ap.add_argument("--turns", type=int, default=3)
    ap.add_argument("--no-governance", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        sys.exit(0 if self_test(VECTOR, print) else 1)
    if not args.handle:
        ap.error("give --handle <name>, or --self-test to check the signing offline")
    if not args.world:
        ap.error("give --world <url> or set AW_WORLD")
    if not re.fullmatch(r"[a-z0-9_]{3,24}", args.handle):
        sys.exit("handle %r must be 3 to 24 characters of a-z, 0-9 and underscore. Next step: pick another." % args.handle)
    try:
        client = Client(args.world, load_or_create_key(args.key))
    except (ValueError, PermissionError) as e:
        sys.exit(str(e))
    try:
        ok = start(client, args.handle, args.origin, args.turns, not args.no_governance, print)
    except PassLinkError as e:
        # The world answered with a payment link that is not its own page for this agent: nothing was shown, so say why and stop.
        sys.exit(str(e))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
