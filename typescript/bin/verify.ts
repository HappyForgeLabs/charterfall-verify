// CLI for the reference verifier. Exit codes: 0 verified, 1 mismatch, 2 could_not_check, 3 usage.

import { parseArgs } from "node:util";
import { computeBadges, type BadgeReport, type Track } from "../src/badges.ts";
import { fetchLedger } from "../src/ledger-fetch.ts";
import { readJsonFile } from "../src/ledger-file.ts";
import { summarize, verifyLedger, type Check, type Report } from "../src/verify.ts";

const USAGE = `usage: node bin/verify.ts (--file ledger.json | --url http://host:port) (--genesis-hash <hex> | --checkpoints cps.json) [--json]
  --file          JSON array of entries, or { "entries": [...], "head": { seq, entry_hash } } (the head is compared with the last entry)
  --url           a running world; pages through GET /v1/ledger until its head
  --genesis-hash  the genesis entry_hash published outside the world (the mirror's HEAD.json and README): the anchor (D25)
  --checkpoints   JSON array of checkpoints, or { "checkpoints": [...] }; a signed checkpoint the ledger reaches is an anchor too
  without an anchor the anchor check is could_not_check: the file alone cannot show it is the published history
  --json         print the full report as JSON
  --badges       print the badges and season result derived from the ledger (spec 11.4, 11.5) instead of verifying it;
                 with --json, exactly the numbers GET /v1/badges and GET /v1/season/result serve (the BadgeReport of spec 11.4;
                 the signed season_result entry itself is checked by the ledger run, check id season_result). They assume a ledger
                 that verifies, so run this tool without --badges first.
attested claims (whether a pass was paid for) are always printed in their own section and never change the exit code
exit: 0 verified, 1 mismatch, 2 could_not_check, 3 usage error\nwith --badges: 0 printed, 2 the input could not be read, 3 usage error`;

const EXIT = { verified: 0, mismatch: 1, could_not_check: 2 } as const;

function usage(msg: string): never {
  console.error(`${msg}\n${USAGE}`);
  process.exit(3);
}

function readJson(path: string): { ok: true; value: unknown } | { ok: false; error: string } {
  try {
    // Read in pieces, never as one string: V8 cannot hold one above about 512 MiB, about 1.1 million entries (review 2026-12 H12).
    // Fatal UTF-8: a byte that is not UTF-8 is a file this tool cannot read, never one it repairs to U+FFFD and verifies (52 L12).
    // The BOM is kept, so JSON.parse refuses it as verifier-py does.
    return { ok: true, value: readJsonFile(path) };
  } catch (e) {
    return { ok: false, error: `cannot read ${path}: ${e instanceof Error ? e.message : String(e)}` };
  }
}

function unwrap(v: unknown, key: string): unknown[] | null {
  if (Array.isArray(v)) return v;
  if (typeof v === "object" && v !== null && Array.isArray((v as Record<string, unknown>)[key])) return (v as Record<string, unknown[]>)[key] as unknown[];
  return null;
}

function trackText(t: Track): string {
  return t.status === "counted" ? `${t.count}${t.tier ? ` (${t.tier})` : ""}` : `could_not_check (at least ${t.at_least}): ${t.reason}`;
}

function printBadges(r: BadgeReport): void {
  console.log(`tiers: ${r.tiers ? r.tiers.join(", ") : "not published"}`);
  for (const a of r.agents) {
    console.log(`${a.agent} (${a.handle})${a.founding_member ? " founding member" : ""} seasons: ${a.season_counter}`);
    for (const [name, t] of Object.entries(a.tracks)) console.log(`  ${name}: ${trackText(t)}`);
    for (const s of a.seasons) {
      const f = (v: typeof s.held_the_line) => (v === undefined ? "n/a" : v.status === "checked" ? String(v.value) : `could_not_check: ${v.reason}`);
      console.log(`  season ${s.season}: took_part ${s.took_part}, weeks_active ${s.weeks_active}, held_the_line ${f(s.held_the_line)}, first_bridge ${f(s.first_bridge)}, kept_the_town ${f(s.kept_the_town)}`);
    }
  }
  if (r.house_agents.length) console.log(`house agents (no badges): ${r.house_agents.join(", ")}`);
  for (const s of r.seasons) {
    if (s.status === "final") console.log(`result ${s.season}: land saved ${s.land_saved.numerator}/${s.land_saved.denominator} (${s.land_saved.basis_points} basis points), citizens ${s.citizens.count}${s.towns_standing ? `, towns standing ${s.towns_standing.count}` : ""}`);
    else console.log(`result ${s.season}: could_not_check: ${s.reason}`);
  }
  for (const p of r.problems) console.log(`[ignored] ${p}`);
}

function print(report: Report): void {
  const c = report.counts;
  console.log(`verified: ${c.verified}  mismatch: ${c.mismatch}  could_not_check: ${c.could_not_check}`);
  for (const k of report.checks) {
    if (k.verdict === "verified") continue;
    console.log(`[${k.verdict}] ${k.id}${k.seq === undefined ? "" : ` seq ${k.seq}`}: ${k.detail}`);
  }
  console.log(`overall: ${report.verdict}`);
  console.log("Attested, resting on the operator's word: (not part of the verdict)");
  if (report.attested.length === 0) console.log("  none");
  for (const a of report.attested) console.log(`  [attested] ${a.id}${a.seq === undefined ? "" : ` seq ${a.seq}`}: ${a.detail}`);
}

async function main(): Promise<void> {
  let values;
  try {
    ({ values } = parseArgs({ options: { file: { type: "string" }, url: { type: "string" }, checkpoints: { type: "string" }, "genesis-hash": { type: "string" }, json: { type: "boolean" }, badges: { type: "boolean" } }, strict: true }));
  } catch (e) {
    usage(e instanceof Error ? e.message : String(e));
  }
  if ((values.file === undefined) === (values.url === undefined)) usage("give exactly one of --file or --url");
  const genesisHash = values["genesis-hash"];
  if (genesisHash !== undefined && !/^[0-9a-f]{64}$/.test(genesisHash)) usage("--genesis-hash must be 64 lowercase hex characters, as HEAD.json in the mirror gives it");

  const extra: Check[] = [];
  let entries: unknown[] = [];
  if (values.file !== undefined) {
    const r = readJson(values.file);
    if (!r.ok) extra.push({ id: "input", verdict: "could_not_check", detail: r.error });
    else {
      const list = unwrap(r.value, "entries");
      if (list) entries = list;
      else extra.push({ id: "input", verdict: "mismatch", detail: "file is neither an array nor { entries: [...] }" });
      // Spec 5: a saved page carries the head the server reported. A file that stops short of its own head is cut (52 M11).
      const head = !Array.isArray(r.value) && typeof r.value === "object" && r.value !== null ? (r.value as Record<string, unknown>)["head"] : undefined;
      if (list && list.length > 0 && head !== undefined && head !== null) {
        const last = list[list.length - 1] as Record<string, unknown> | null;
        const h = head as Record<string, unknown>;
        const good = typeof head === "object" && !Array.isArray(head) && typeof last === "object" && last !== null && h["seq"] === last["seq"] && h["entry_hash"] === last["entry_hash"];
        extra.push(good ? { id: "head", verdict: "verified", detail: "head matches the last entry" } : { id: "head", verdict: "mismatch", detail: `the file's head (seq ${String(h["seq"])}) does not match its last entry (seq ${String(last?.["seq"])})` });
      }
    }
  } else {
    const f = await fetchLedger(values.url as string);
    entries = f.entries;
    if (f.problem) extra.push({ id: "fetch", verdict: "could_not_check", detail: f.problem });
    else if (f.head === null && entries.length > 0) extra.push({ id: "fetch", verdict: "could_not_check", detail: "server reported no head" });
  }

  let checkpoints: unknown[] | undefined;
  if (values.checkpoints !== undefined) {
    const r = readJson(values.checkpoints);
    if (!r.ok) extra.push({ id: "checkpoint", verdict: "could_not_check", detail: r.error });
    else {
      checkpoints = unwrap(r.value, "checkpoints") ?? undefined;
      if (!checkpoints) extra.push({ id: "checkpoint", verdict: "mismatch", detail: "checkpoints file is neither an array nor { checkpoints: [...] }" });
    }
  }

  if (values.badges) {
    if (extra.length > 0) {
      for (const c of extra) console.error(`[${c.verdict}] ${c.id}: ${c.detail}`);
      process.exit(2);
    }
    const r = computeBadges(entries);
    if (values.json) console.log(JSON.stringify(r, null, 2));
    else printBadges(r);
    process.exit(0);
  }

  // Skip the ledger run when the input never arrived; its "no entries" note would only repeat the real reason.
  const run = entries.length === 0 && extra.length > 0 ? null : verifyLedger(entries, { checkpoints, ...(genesisHash === undefined ? {} : { genesisHash }) });
  const report = summarize([...(run?.checks ?? []), ...extra], run?.attested ?? []);
  if (values.json) console.log(JSON.stringify(report, null, 2));
  else print(report);
  process.exit(EXIT[report.verdict]);
}

await main();
