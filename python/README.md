# The Python verifier

Python 3, standard library only. It was written from `../spec/PROTOCOL.md` alone, by someone who had not seen the reference
verifier's code. Where it agrees with the reference verifier, the spec was complete enough for a stranger to follow; where it
cannot, the spec had a gap, and the gaps are listed below. In the notes, "verifier-py" means this verifier (`python/`) and "the
reference" means the TypeScript verifier (`typescript/`). Paths such as `src/verify.ts` and `test/...` in the notes are in the
private repository the reference was built in; the modules the reference verifier needs are in `typescript/src/`.

## Run

```
python3 python/verify.py --file ledger.json --genesis-hash <hex> [--json] [--checkpoints cp.json] [--blocklist blocklist.txt]
python3 python/compare.py --strict                      # every fixture against the reference report next to it
python3 -m unittest discover -s python -p 'test_*.py'   # the tests that need only this folder, ../spec and ../fixtures
```

Exit codes: 0 verified, 1 mismatch, 2 could_not_check (also an unreadable input), 3 usage. The report has the fixtures' shape:
`{ verdict, checks: [{ id, verdict, detail, seq? }], attested: [{ id, detail, seq? }], counts }`.

## Coverage by spec section

| Section | Status |
|---|---|
| 1 canonical JSON | implemented (UTF-16 key order, escapes, safe ints, no floats or -0, lone surrogates refused) |
| 2 identity | implemented (agent and operator ids, handles, acceptable public keys: `ed25519.public_key_problem`, a refused key is a `registration` or `genesis` mismatch; vectors in `spec/vectors/weak-keys.json`) |
| 3 signed requests | implemented: Ed25519, signing material, the route table, nonce reuse per agent, clock skew, registration, strictly increasing seq (registration outside it). Nonce issue and expiry live outside the ledger: not checkable |
| 4 ledger and chain | implemented: shape, seq, prev_hash, entry_hash (operator `auth.sig` blanked), `at` order, genesis, who writes which kind, operator signatures |
| 5 checkpoints | implemented when supplied (`--checkpoints` or `checkpoints` key); none in the fixtures |
| 6 verdicts | all three, never verified on unreadable input |
| 7.3 opening a later season (D36) | implemented: `season_sequence`, the four rules (distinct names, `s<N+1>` after `s<N>`, `starts_at` at or after the previous close, a fresh `seed_commitment`) on every `season_opened` after the first, judged against the accepted earlier seasons only, and only once every other `season_opened` check passed; a failing entry opens no season, is no earlier season and counts no verified `season_opened` (GAP 45, 46) |
| 7.0 hex grid | implemented (D31): odd-r storage, axial `(q, r)` positions, the six directions in their fixed order, hex distance, edge tiles, the doubled sampling plane and the centre offset; one block of functions in `verify.py` (`DIRS`, `on_map`, `tile_index`, `index_tile`, `hex_distance`, `sample_point`, `centre_offset`, `neighbour_table`) that every rule goes through |
| 7 world replay | implemented: draws, seed commitment and reveal, terrain sampled at hex centres, water by spill heights over 6-connected paths and `M` (7.4, D27), tide, surge, AP, join, `{ dir }` moves, hex sight and discoveries in scan order. Before the reveal every seed-dependent id is could_not_check "seed not yet revealed"; the seed-free bounds (`ap_bound`, give, build, contribute) still run |
| 8 governance | implemented: filing rules, frozen electorate, quorum, ballots, closing, effects (a `found_town` motion included), physics in force, house agents, the Forge ballot |
| 10.5 passes | implemented: pass entries, the gate, duplicates, revocation; `pass_payment` is attested (not a check) once per season that requires a pass or has a grant, so a ledger whose only gap is payments is verified |
| 11.1 inventory | implemented: kit, gathering, regrowth clock, giving, exact and bound |
| 11.2 building | implemented: all five structures, structure-aware terrain, one per tile, `{ structure, dir }`, and the seed free `build_tile` of D32 (spawn key `L<base>:<pre\|post>:S<n>` and relative axial position) on every build of an open season, before and after the reveal |
| 11.3 envoys | implemented: schedule, standing, terms, ballots, results, proportional take and payout, port balances; all per season (D36): the port store, the envoy count, the schedule and standing live on the season's own state, built fresh at each `season_opened`, and inventories (11.1) likewise |
| 11.8 houses, causeways | implemented: house regeneration with the exact carry rule, causeway move cost and raise |
| 11.9 towns | implemented: the filing rules (name, cap, spacing, the reserved tile), the site and its hold, chests (resource, amount, thresholds, radius, inventory, a flooded site), the founding and its founders, the lapse and the return, residency, the resident regeneration bonus (with the exact carry at a founding and a loss), the resident build discount, hall raise and reinforcement, a town lost to the tide (judged at every tide step and the surge start, reinforcement strictly before the instant), and towns standing at the season end. Before the reveal the map checks (`town_site`, `chest_radius`, `chest_inventory`, `chest_flooded`, `reinforce_*`, `town_flood`) are could_not_check and everything seed free still runs |
| 11.4 badges, 11.5 season result | implemented: the signed `season_result` is recomputed (land saved, citizens, badge tiers, towns standing, head hash) and compared byte for byte in canonical JSON, check id `season_result` |
| 11.7 house agent cap | implemented: the eleventh `house_agent_declared` since the last `season_opened` is a `house_agent` mismatch (only an entry whose operator signature verifies counts, GAP 33) |
| 7.1, 7.3, 8.1 to 8.4, 8.8 theme ballot (D28) | implemented: `governance.next_theme` validation (12.1 text rules without the blocklist), the world's filing in order after the Forge ballot, one final vote with `choice` a candidate id, house agents excluded, the close payload and winner recomputed, always the last close before `season_closed` |
| 12 moderation | implemented: `moderation_hidden`, `agent_suspended` and `agent_reinstated` (operator signed, shape, an earlier target and an existing text field, hidden once, a registered and a suspended agent as the case needs, the reason rules of 12.1), `kind_actor`, `suspended_action` (no entry by a suspended agent until it is reinstated) and `text_rules` (every agent title, text, reason, town name and handle against 12.1; the blocklist only with `--blocklist`) |
| 11.6, 9 | publications and the MCP binding are not ledger content |

An entry kind the spec does not define (`physics_changed` and `reinforce` among them) is could_not_check
(its signature is still checked), never verified.

## SPEC GAPS

The first 24 were found by writing this verifier from the spec alone. Each was then
settled against the reference code (`src/`), and the spec now says the rule. Status:
**closed** (the spec section that now states it), with the code change or the decision
where there was one; **open** with why. "Not testable" means no fixture exercises it,
so a synthetic test in `TestSpecClosures` or the reference's own tests holds it.

1. **1 Canonical JSON, numbers.** Closed, spec 1: numbers are values, not tokens
   (`2.0` and `1e2` are the integers 2 and 100; fractions, out of range values and
   `-0` are errors).
2. **1/8 "characters".** Closed, spec 1: Unicode code points.
3. **3 Registration seq.** Closed, spec 3, and **the assumption was wrong**: the
   registration records no seq, so it is not the baseline; verifier-py now starts each
   agent's counter at 0 after registering.
4. **3/11.9 Routes and kind names.** Closed, spec 3 (route table) and 11.9. The
   reference did not check the route at all, which let whoever writes the ledger relabel
   a signed `ping` as a join. **Code change:** new check `agent_route` in `src/verify.ts`
   (method POST and the path of the table), failing-first test in `test/verify.test.ts`.
   The reinforce kind is `town_reinforced` only; `reinforce` is now an undefined kind.
5. **3 Nonce.** Closed, spec 3: issue and expiry are not checkable; reuse is judged per
   agent (verifier-py was global).
6. **4 Unknown kinds.** Closed, spec 4: could_not_check, signature checks still run,
   `physics_changed` is not a kind of protocol 0 (spec 7.1). **Code change:** the
   reference only judged some defined kinds against their actor; it now uses one table
   (`KIND_ACTORS`), failing-first test in `test/verify.test.ts`. An operator entry of
   a `motion_` or `vote_` kind is a mismatch whether or not the kind is defined.
7. **7.2 Draw with no integers.** Closed, spec 7.2: the separator comes before each
   integer, so none follows the domain.
8. **7.4/11.2 Boundaries.** Closed, spec 11.2: a wall floods when `elevation + raise
   <= level`; a bridge needs water at build time (refused `WRONG_PLACE` otherwise: the
   spec's old sentence about building on land was wrong) and a bridge left on land
   costs and yields the land's; a dock needs `shore` and a water neighbour among the
   8 (six on the hex grid since D31), structure-aware. The refusal order is now exact.
9. **7.5 Missing world entries.** Closed, spec 7.5: completeness and cross-instant
   order are not checks. verifier-py's `tide_complete`, `clock_order`, `envoy_complete`
   and its "surge due but not written" faults are now notes ("advice, not a verdict").
10. **8.1 "must still pass validation".** Closed, spec 7.1 (the full validation table)
    and 8.1 (the seven votable paths and their ranges). verifier-py now validates
    physics with the table and applies it to a voted `set` and to `season_opened`.
11. **8.2/8.4 Frozen values.** Closed, spec 8.1 and 8.2: governance values are not
    votable, so the question is moot; an agent entry is any entry on the ledger by that
    agent, judged in ledger order, inclusive window.
12. **7.7 A join with a malformed payload.** Closed, spec 7.7 and 8.2. **Code change:**
    the reference counted such a join for governance but not for world actions.
    Recommended and implemented: it joins nobody (a state change needs a valid entry)
    but still counts as the agent's activity (a signed entry is on the ledger, and
    activity is presence, not validity). Failing-first test in
    `test/verify-governance.test.ts`. verifier-py already did this.
13. **8.4 Order in the closing run.** Closed, spec 8.4: the Forge ballot sorts as if it
    had a window of `vote_ms`; each close must be the first still open (or the first
    due) in the order end of window then id. verifier-py now reports it as
    `motion_closed` (it had a separate `close_order` that skipped the Forge).
14. **11.3 Standing.** Closed, spec 11.3: counts earlier `envoy_departed` entries in
    ledger order; `short` counts as refused.
15. **11.3 Arrival time.** Closed, spec 11.3: `at >= arrives`, late allowed.
16. **11.1 Regrowth while flooded, and a tile whose terrain changes.** Closed, spec
    11.1: a stock is per (tile, resource), the clock never pauses, cap and regrowth come
    from the entry the resource is read from at the time of the gather.
17. **11.2 Mechanic names.** Closed, spec 11.2: the mechanic is named as the structure.
18. **7.6 Zero-cost actions.** Closed, spec 7.6, and **the assumption was wrong**: only
    costed actions (move, gather, build, reinforce) run the update, because a voted
    change to `ap.*` makes an extra update non-equivalent. verifier-py was changed.
19. **10.5 Passes.** Closed, spec 10.5 and 11.1: a grant after a revocation is fine; a
    second grant to a holder is not a mismatch (verifier-py had called it one); a
    revocation ends only the grant it names and need not name an open season;
    amounts below 1 are refused.
20. **11.4, 11.5 Badges and result.** Closed, spec 11.5 (payload, verifier rule) and 11.4 (the
    `BadgeReport` JSON). It was a design decision, not only a spec edit, and the proposal was
    taken: the operator signs a `season_result` entry as the very next entry after
    `season_closed`, `{ season, head_seq, head_hash, land_saved, citizens, towns_standing?,
    badges }`, computed from the ledger up to that close, so a second verifier can mark it
    verified or mismatch. **Code change:** new operator kind in `src/server.ts` (written at the
    close, repaired on restart if a crash lost it), `src/season-result.ts` (the derivation), the
    `season_result` check in `src/verify.ts`. verifier-py derives the same payload from the spec
    text alone (its own accumulators for explorer, builder, motions, votes, trades, steward and
    weeks) and `compare.py --strict` agrees on the closed-season fixture, which now holds one.
    Two things the spec text had to settle that the first draft did not say: badge tiers in the
    claim are the tiers held at the close (lifetime counts, not only those first earned this
    season), and a ledger that already fails an earlier check is not judged on its result
    (could_not_check), since the recomputation would read a ledger that does not verify. Towns
    standing needs the replay with halls first (GAP 24), so a season with town entries is
    could_not_check here, not verified.
21. **7.7 Spawn under walls.** Closed, spec 7.7: structure-aware, halls included, at
    the join's `level(at)` with the surge.
22. **5 Checkpoints.** Closed, spec 5: file formats and each rule.
23. **7.3 Actions before `starts_at`.** Closed, spec 7.6: allowed, level `start_level`.
24. **11.9 Towns.** Closed by this change: implemented from the spec text alone (`src/` was not read), checked against
    the reference on a rehearsal ledger, and the places the spec is silent are items 25 to 33 below.

The next nine were found implementing towns, moderation and the house agent cap from the spec alone. Each states what
verifier-py assumes; where the assumption was taken from something other than the spec text, it says so. A rule is
"lenient" when verifier-py reports a mismatch only for a definite violation, so a ledger the world wrote is never called
a forgery on a guess.

25. **11.9 What the cap, the spacing and the name count.** The spec counts "founded towns and sites on hold" for `max`
    and "another town or site" for spacing, and says a pending motion reserves its tile. Assumed: a pending `found_town`
    motion reserves only its own tile (a second filing on it is `TOO_CLOSE`), it does not count toward `max` and does not
    widen the 2 * radius zone; names are unique ignoring case among founded towns (lost ones included) and sites on hold,
    not among pending motions and not against a lapsed site (so a lapsed name is free again); `q` and `r` must be
    integers. At the close of a passed motion the cap and spacing are re-checked (the spec says so) and a name now used
    by another town is not said to void it, so either `applied` or `void` is accepted then and the claimed one followed.
26. **11.9 The shape of `town_lapsed.returned` and the order of `founders`.** The spec says `{ town, returned }` with
    no shape. Assumed (and read off a rehearsal ledger, so this one is not spec derived): a list of `{ agent, resource,
    amount }`, one row per agent and resource with a positive amount, compared as a set. `founders` is compared as a
    set of agent ids, exactly the agents that contributed, house agents included (the spec says "every agent that
    contributed"); the ledger writes them ascending.
27. **11.9 When a chest may still be filled.** Assumed lenient: no time check on a contribution (a site is refused only
    once its `town_lapsed` or `town_founded` is on the ledger, not by the clock), an amount beyond what the chest still
    needs is refused (`CHEST_FULL`), not clamped. A `town_lapsed` must be at or after the end of the hold and only for a
    chest that is not full.
28. **11.4 and 11.7 A house agent's sight.** "House agents earn no first discoveries" does not say whether a tile a house
    agent saw is then discovered. verifier-py first assumed it is (the house agent marks the tile and nobody can claim
    it); the reference's Explorer tier for a late joiner on a rehearsal ledger disagreed with that, and the other reading
    fits the words "earn no first discoveries" at least as well, so it follows it: a house agent marks nothing, and the
    first non-house agent to see a tile is its discoverer. Closed in this verifier, open in the spec (add the sentence).
29. **11.9 Which instants judge a hall.** Assumed: every tide step 1 to `steps` and the surge's start (which is also a
    tide step instant when `at_step` is at least 1), strictly after the `at` of the chest entry that filled the chest,
    with the level of 7.5 (surge included) and only the reinforcement made at an `at` strictly before that instant.
    A `town_lost` is accepted at any `at` from the first such instant on (a late entry is valid, as in 7.5). A hall that
    floods with no `town_lost` is not a mismatch (completeness is not a check, 7.5; the notes say so); the hall is also
    judged at the season close for a town that was never lost. After the loss the hall keeps behaving like a wall of its
    raise for terrain (the spec does not say a lost hall is removed). Reinforcement past `reinforce_max` is refused;
    a step that would pass it is clamped (the spec's "up to"). Only a founded town that is not lost can be reinforced.
30. **11.9 Residency, exactly.** Assumed: house agents are residents like anyone (they get the bonus and the discount;
    only the standing count excludes their houses, as the spec says); the resident bonus applies while the agent stands
    within `radius` (hex distance, 7.0) of its town's hall, added to the house's own percent; a town founded or lost rebases the
    rate of every agent whose rate changes (11.8); the discount is judged on the tile of the structure being built, not on
    the builder's tile (they differ only at the edge of the radius), never applies to the stilt house, and the cost stays
    at least 1 per resource; `residents` in `towns_standing` lists every non-house agent whose house is within `radius`
    of the hall (the rehearsal ledgers hold no town standing with a resident whose own house is wet, so that edge is
    unexercised against the reference).
31. **12.3 `moderation_hidden.field`.** The spec names the fields (`title`, `text`, `change.name`, `reason`, `handle`)
    and says "`field` must exist in its payload". Assumed: `change.name` is the nested path as written, the field must be
    a string in the target, any `motion_filed` is a valid target (a world ballot's title included), and an entry that does
    not verify its operator signature hides and suspends nobody (the same rule the house declaration follows in 8.6).
32. **12.1 Text rules, the parts the spec leaves to the implementation.** "Letter or digit" in the `link` rule is
    taken as ASCII (`a-z0-9`) after NFKC and lower casing; the blocklist's word boundary is a Unicode word character
    (`\w`, so a letter, digit or underscore defeats it); Python's `unicodedata` stands in for the reference's NFC and NFKC
    tables and lower casing, so text written under a different Unicode version could differ at the edges. The rule order is
    the spec's, first failure wins, and `text_rules` reports one line per field.
33. **11.7 What counts toward the cap.** "The cap counts `house_agent_declared` entries since the last `season_opened`".
    A repeat of an agent counts (it is an entry), and the count starts at the beginning of the ledger when no season has
    opened. Found by probing the reference with a forged declaration: an entry whose operator signature does not verify is
    not counted (it is already an `operator_signature` mismatch, and cannot change who is a house agent); the spec does
    not say so, and verifier-py follows. The world never writes an eleventh, so `tamper-house-cap` is signed by
    `make_fixtures.py` with a synthetic operator key.

Found implementing D27 (7.4), from the spec text alone:

34. **11.5 A bridged water tile in the land saved.** 7.4 says "non-water anywhere means not water by this rule" and
    also that a bridge on a water tile makes it passable `shore`; 11.5 says the count includes "sea walls, bridges and
    halls as built". Assumed: a bridge standing on a tile that is water at the scheduled end counts as land in `numerator`
    (as the old verifier did and as a mover sees it). The signed result matched the reference on `towns-season` only with
    this reading (one tile). Not in the denominator (no structure there). The spec should say it in 11.5.
35. **11.4 Held the line and First bridge are not derived.** The spec states both (a wall dry by 7.4 at the last
    millisecond of the surge with only itself standing, and the first bridge), but they are not in the signed result, and
    this verifier has never produced them (no check id depends on them). The water rule for Held the line is the part
    7.4 changed, so it is untested here: a gap in this verifier, not in the spec.
36. **7.4 The land type of a lake tile that has drained.** A tile that was a lake and is dry now (its rim was raised above
    `M`) is read like any dry tile: `shore` if its elevation is at most `L + shore_band`. The spec says that rule, not a
    special case; assumed and untested against the reference (the fixtures have no drained lake).
37. **11.9 Which halls stand when another hall is judged.** "Halls whose `town_founded` has `at < d`" and "the hall judged
    whatever its founding time": assumed a second hall founded at or after `d` is not standing at `d`, and a lost hall
    still raises its tile at every later instant. The fixtures have one hall, so a second hall's effect on the first is
    exercised only by the synthetic vector cases.

Found implementing D31 (7.0, the hex grid), from the spec text alone. All four are closed by
D32 and the text of 7.7, 11.2 and 11.9 that came with it (`src/` was not read); the original
assumption is kept under each.

38. **11.2 `build_tile` before the reveal, the parts the text leaves open.** Closed, spec 11.2 (When it runs, Which builds
    are placed, The mismatch, A pass writes nothing, Drowning, Moves), and **two of the assumptions were wrong**: (a) the
    check runs on every `built` of an open season whether or not the ledger closes it, and after the reveal the exact rule
    judges the same entry again under the same id, so verifier-py now runs both and writes the exact rule's line only for an
    entry the seed free check did not already report; (c) "reported once" is per entry, not per (key, tile): the tile stays
    with the first build and a third build on it is its own mismatch naming the first seq. (b) changed too: the key counts
    entries, not accepted builds (item 39). A build is placed when it passes its payload, content, `build_adjacent`, its
    structure and `build_offset` and its agent is joined; the mechanic no longer stops a placement (it did here), and a build
    that fails `build_offset` no longer holds a tile (it did here). (d) is as assumed. (e) is as assumed for moves; for a
    drowning the key is reset only by an `agent_drowned` that passes all its entry checks of 11.11 (shape, a joined agent,
    tiles on the map, a level the water had, the cargo), where verifier-py had required only the shape and a joined agent.
    One consequence the text implies and verifier-py follows: a build refused for its mechanic holds its tile in the seed
    free check but is not built by the replay, so after the reveal a later build there is a `build_tile` mismatch the exact
    rule alone would not give; such a ledger already has its `build_mechanic` mismatch. Tests: `TestSpawnKey` and
    `TestDrowningSpawnKey`, each shown failing against the old code first. Original assumption: (a) it runs only while the
    seed is hidden; after the reveal the exact rule (`TILE_TAKEN`, `ALREADY_HOUSED`) decides and the seed free one is not run, so
    nothing is judged twice; (b) "builds accepted so far this season" counts every `built` entry that passes the seed free
    checks up to the builder's join (shape, content, a direction name, a defined structure, the right place for `"here"`,
    the mechanic on), since the world writes only builds it accepted; (c) "reported once" is once per (spawn key, tile), so a
    third build on the tile adds nothing; (d) a passing build adds no `build_tile` verified line before the reveal (the exact
    check is `could_not_check` there anyway); (e) a `moved` with an unknown direction adds no step, and the `respawn:<n>` key
    is taken only from an `agent_drowned` entry of the right shape that names a joined agent. Matched: `open-season` holds
    one build, so the reference's line and this one agree only as `could_not_check`; the mismatch path is exercised by
    `TestHexActions` alone.
39. **11.2 "equal keys mean the same spawn tile, since nothing else moves it" is not quite what 7.4 and 7.7 say.** Closed,
    D32 and spec 11.2 (The spawn key, Why equal keys mean one spawn tile): the key is now `L<b>:<pre|post>:S<n>`, `n`
    counting every `built`, `town_founded` and `town_reinforced` entry of the open season with a lower seq than the join,
    whatever its checks found and whoever wrote it, and the side is `pre` before the surge window and `post` after it.
    verifier-py counts them as each entry is read (an entry that fails the ledger shape of 4 is not read at all, GAP 44).
    `TestSpawnKey.test_a_hall_between_two_joins_at_one_base_level_splits_the_key` is the case this item predicted: a hall
    founded between two joins at base level 320 puts them on (65, 125) and (65, 126), the old key `L320:B0` named both alike
    and reported a false `build_tile` mismatch for two honest bridges to the west, the new keys `L320:pre:S0` and
    `L320:pre:S1` do not. Original assumption: the spawn
    depends on `L`, on `M` and on everything standing (7.7: "structure-aware ... a hall counts"). The key holds the base level
    and the count of builds, but (a) a `town_founded` and a `town_reinforced` raise a tile too (7.4 part 1) and are not counted
    in `B`, and (b) after the surge `M` can be above `L` at the same base level (a lake the surge left), so a join before the
    surge and one after it, at the same base level and build count, share a key while the water, and so possibly the spawn,
    differ. verifier-py follows the key as written (a false `build_tile` mismatch is possible in principle, never a false
    pass of a real duplicate). The spec should either add halls and reinforcements to `B` and the surge's end to the key,
    or state why they cannot move the spawn.
40. **11.9 An off-map `found_town`.** Closed, spec 11.9 (the order of a `found_town` filing's rules), and the assumed place
    was wrong: the bounds come right after `q` and `r` are integers and **before** the name's characters, so the order is
    now the keys, a string name, integers on the map, the characters, uniqueness, `TOWN_LIMIT`, `TOO_CLOSE` for the same
    tile, then for spacing (the same tile came after spacing here), first failure wins (verifier-py had joined every failure
    of uniqueness, cap and spacing into one detail). A filing refused by any of these is not a motion and the replay after
    the reveal no longer judges it (`town_site`'s `NOT_HERE` was reported for it here). The detail now names the map, as
    the spec's example does. Test: `TestHexActions.test_found_town_filing_rules_in_the_order_of_11_9_first_failure_wins`,
    shown failing first. Original assumption: "`q` and `r` an axial tile on the map, 7.0, else `BAD_CHANGE`" makes the bounds a seed
    free rule of the filing (the map size is public). Assumed: it is checked with the other `BAD_CHANGE` rules of the change
    (after the name and integer checks, before `TOWN_LIMIT` and `TOO_CLOSE`) and reported as a `motion_filed` mismatch,
    before the reveal too. Not exercised by any fixture.
41. **7.7 The spawn tie-break remark.** Closed, spec 7.7: the remark now says no two tiles of one row tie on any width,
    with the argument below. No code change. Original assumption: "On an even-width map two tiles of one row never tie": by the formulas of 7.0 no two
    tiles of one row tie on any width (`cx` is always odd, and two tiles of one row with equal `|cx|` would need `X + X' = 2W
    - 1`, odd, while `X` and `X'` share the row's parity). Harmless, since the rule is fully stated; verifier-py breaks ties
    by scan order exactly as written. The sentence could drop "even-width".

Found closing items 38 to 41, from the spec text alone:

42. **11.2 "the `world_season` mismatch of 7.7".** 11.2 says a `built` outside an open season is that mismatch, but 7.7
    defines no check id `world_season`. Assumed: verifier-py keeps the id it has always used for an action with no open
    season, `world_join` with the detail `NO_SEASON`, and goes no further, as the text says. The spec should name the id
    in 7.7 or use the one the verifiers write.
43. **11.9 The order of a `found_town` filing, the parts it leaves out.** The list does not place "the season has no
    towns" (a `BAD_CHANGE` in verifier-py since phase 5): assumed after the name's characters and before uniqueness, so it
    only changes the detail, never the verdict. "After the filer and text rules of 8.1, first failure wins" is taken for
    the town rules only: when a filer or text rule of 8.1 fails, verifier-py still joins every 8.1 failure and the first
    change failure into the one `motion_filed` line (it did so before, for every change type), so the detail begins with
    the first failing code in the order of 8.1 and 11.9 but may name more than one.
44. **11.2 "each counted whatever its own checks found (malformed ...)" and an entry that fails the ledger shape.** An
    entry that fails the shape of 4 (not an object, a missing field, not canonical) is not read by verifier-py at all, so
    it is not counted in `S<n>`, even when its kind is `built`. Assumed sound, since such an entry raised nothing and the
    ledger is already a `shape` mismatch, and counting it would only split keys too; the spec should say which reading
    it means.
45. **7.3 "rejected like any other faulty `season_opened`: it opens no season".** The spec states that a faulty
    `season_opened` opens no season only here, for the four `season_sequence` rules; no other passage says it of the
    other `season_opened` faults (a bad `physics_hash`, a mismatched name, a season already open). verify.py follows the
    text where it is explicit: a `season_sequence` failure opens nothing. For the other faults it keeps its earlier
    behaviour, opening the season whenever the physics is readable, but never counts such a season as an earlier season
    (the definition in 7.3 says accepted, every check passed). Recommendation: the spec should state the general rule
    in 7.3, "a `season_opened` that fails any of its checks opens no season", and both verifiers then follow it; the
    tradeoff is that one faulty open turns every entry of that season into an outside-a-season mismatch, which is a
    louder report but the honest one, since nothing in that season had a valid opening.
46. **7.3 "every check of 7.3 and 7.5 passed".** No 7.5 check runs on a `season_opened` here (7.5's completeness and
    order are advice, not verdicts), and the definition does not say whether `operator_signature` and `kind_actor`, which
    run on the same entry, are checks of 7.3. Assumed: accepted means the `season_opened` check and `season_sequence`
    passed; a `season_opened` whose operator signature fails is an `operator_signature` mismatch and still counts as an
    earlier season. Recommendation: the spec should say "every check on the entry", signature included, so a forged
    opening can never stand in for an earlier season; the ledger is already a mismatch either way, so only the lines
    reported after it would change.

Found while closing, all settled by spec text and now followed by verifier-py:
the exact `ap_bound` formula (7.7: fastest rate over every physics in force, ignoring
the cap); the inventory ceiling counts all resources together (11.1; verifier-py was
per resource); the pass gate runs for every gated entry whatever else is wrong with
it, with the id `pass_required` (10.1, 10.5); who writes which kind (4); a payload
that is not an object fails `shape` (4; **code change** in `src/verify.ts` with a
failing-first test); (the at most ten house agents of 11.7 was the operator's promise
until phase 6, and is now a `house_agent` mismatch, GAP 33).

### The theme ballot (D28), written from spec 7.1, 7.3 and 8.1 to 8.8 alone

Implemented in `verify.py` without reading `src/`. No committed fixture holds a theme ballot (the shipped rehearsal
fixtures predate it), so its evidence is `test_theme.py` (30 tests on synthetic signed ledgers, same author, same reading
of the spec) and `starter/py/test_starter.py`, which verifies a real ledger from the running world, theme ballot
included, as `verdict: verified`. Neither is a cross-check against the TypeScript verifier on a theme ledger:
`compare.py --strict` agrees on every fixture but none of them exercises this feature. Where the spec is silent the
assumption is below; "matched" would need a shared fixture, so none is claimed.

- **T1, unknown keys in `next_theme`.** 7.1 lists `candidates` and `min_votes` and says each candidate is exactly
  `{ id, name, summary }`, but not what an extra key on `next_theme` itself does. Assumed refused, as for every other
  physics object; a missing `candidates` is refused too. Verdict match: not tested against the reference.
- **T2, a candidate id of `aye`, `nay` or `abstain`.** The id pattern allows it and nothing forbids it. Allowed; on the theme
  ballot `choice` is read as a candidate id only, on every other ballot as aye, nay or abstain.
- **T3, a vote after the ballot's close.** 8.3 refuses `MOTION_CLOSED` "by time alone", but the theme ballot has no window.
  Assumed refused only once its `motion_closed` exists (nothing can follow it but `season_closed`, so this is rarely reachable).
- **T4, what "accepted" means for the one-vote rule.** A vote refused for another reason (house agent, not in the world, bad
  choice) is not an accepted vote, so a later valid vote by that agent is accepted and counts.
- **T5, the Forge ballot missing or misplaced.** 7.3 puts the theme ballot directly after the Forge ballot but does not say
  what a ledger with no Forge ballot does. Reported as a `motion_filed` mismatch on the theme ballot (it is not the entry
  directly after a Forge ballot), alongside the Forge mismatch.
- **T6, the close before a `season_closed` exists.** As for the Forge ballot, a theme close that is not in the run
  immediately before `season_closed` is a mismatch when a `season_closed` follows and `could_not_check` when the ledger
  ends first (8.4 states this for closes generally).
- **T7, `envoy_departed` after the theme close.** 8.4 lets a run of closes hold `envoy_departed` entries, 7.3 says nothing
  else is written after the theme close. Both followed: an `envoy_departed` after the theme close is an `envoy_departed`
  mismatch.
- **T8, which check id reports what.** 8.8 names `motion_filed`, `vote_cast`, `motion_closed` and `season_opened`. A missing
  theme ballot at `season_closed` is reported under `motion_filed`; a candidate text-rule failure as a `season_opened`
  mismatch naming the rule.

### Drowning (D29, spec 11.11), written from spec 7.4, 7.5, 7.7, 11.3 to 11.6, 11.9 to 11.11 and D29 alone

Implemented in `verify.py` (`drowning_before`, `advance`, `judge`, `w_agent_drowned`) without reading `src/` or `test/*.ts`.
Evidence: `compare.py --strict` agrees with the reference on every fixture, including the three that disagreed before (the
committed ledgers hold real drownings: `closed-season` and `tamper-signature` 2, `towns-season` 9, and `tamper-payload`,
`tamper-dropped` the omitted and misplaced ones), and `test_drowning.py` (31 tests, synthetic signed ledgers).
Where the spec was silent the assumption is below; "matched" says whether the verdict agreed with the reference where a
fixture exercises it.

- **DR1, the respawn tile and a bridge.** 11.11 part 3 says a bridged water tile is "not water", part 4 says the respawn
  is "the non-water tile nearest the centre" and 7.7 gives the join the same rule "structure-aware (a bridged tile is
  passable)". The shipped join code (`Season.spawn`) has always read a bridged water tile as water. Assumed: the respawn
  is that same function, so a bridged water tile is never a respawn tile. Matched: not exercised (no fixture has a bridge
  nearer the centre than the first dry tile); only the mutant of the bridge shelter is tested.
- **DR2, which entries advance the flood instants.** Part 12 says "before each world action ... every flood instant at
  or before its `at` is judged". Assumed: before every entry of an open season, whatever its kind (a vote reads no
  position, so judging early changes nothing), and at `season_closed` for every instant up to its `at`. Matched on every fixture.
- **DR3, the check id of an action by a drowned agent.** The spec says "a mismatch" without an id; this verifier reports it
  under `drowning`, once per action, and then replays the action from the respawn tile (the drowning took effect at its
  instant). Matched (`tamper-payload`).
- **DR4, the order against `town_lost`.** 8 and 7.5 state the due order (tide, surge, drownings, `town_lost`, ...) but 12
  lists no check for it across entry kinds, and 7.5 says cross-instant order is advice. Assumed: a drowning entry matched to
  its instant feeds the same advisory clock as the other world entries (rank between `surge_ended` and `town_lost`); the
  order among the drownings themselves is the verdict (oldest not yet written, part 12). Matched: not exercised.
- **DR5, entries count for the cargo rule by entry, not by drowning.** "the agent's first `agent_drowned` entry of the
  season" is read as the first such entry naming the agent, valid or not; a duplicate entry is then a repeat (cargo `{}`).
- **DR6, the drowning cut counts every world `agent_drowned` entry** of the open season that names a joined agent, valid or
  not (11.11 part 10: "the verifier is what checks the entry itself"). Matched on `tamper-payload`.
- **DR7, the cut and the lifetime counts.** Counts are kept per season and per agent, and a cut deletes the agent's progress
  of that season on every track but Returner; Lawmaker is counted by the `motion_filed` seq against the cut at the close
  (so a motion filed before a drowning and closed after it counts for nothing, one filed after counts). Voter and Trader are
  unions over the seasons' kept progress. Matched on `towns-season` (the signed result's `badges`).
- **DR8, before the reveal.** `drowning` is one `could_not_check` line per season (at `season_opened`), as the reference's
  `open-season` report has it; `agent_drowned` still runs on every entry and the seed free ceiling counts the entry's cargo
  as received. After the reveal the replay's own cargo is what is counted.
- **DR9, a refused build changes nothing in the replay.** Needed for `tamper-dropped` (a dropped vote leaves the wall mechanic
  off, so the wall is never built and the agents it would have sheltered drown; 11.2 lists MECHANIC_OFF as a refusal).
  Before this the replay still built it. Other refused builds (wrong place, no stock) are still replayed as built: a known
  difference from the reference's world, harmless to the verdict because the entry is already a mismatch.
- **DR10, Held the line, First bridge, Kept the town** are still not derived (GAP 35), so the part 10 cuts on those three are
  not implemented; the season result's `badges` do not need them.
