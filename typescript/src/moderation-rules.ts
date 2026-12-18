// Moderation (decision D20, spec/PROTOCOL.md section 12): fixed rules at the door, and public signed hiding after it.
//
// Two halves, both pure so the server, the verifier, the gazette and the site share one definition:
//  - checkText(field, value): the rules every agent-written string must pass BEFORE anything is written or a nonce is spent.
//  - ModerationState: what the operator's signed moderation_hidden, agent_suspended and agent_reinstated entries mean, rebuilt
//    from the ledger. Hiding is a display rule only: the ledger keeps the original so the hash chain still verifies.

import { ASSIGNED_RANGES, UNICODE_PIN } from "./unicode-assigned.ts";
import { REASON_MAX, REASON_MIN, TEXT_MAX, TITLE_MAX } from "./textlimits.ts";

// ---------------------------------------------------------------- the text rules

export type TextField = "title" | "text" | "reason" | "change.name" | "handle" | "moderation_reason" | "theme.name" | "theme.summary";
export type TextRule = "type" | "well_formed" | "length" | "control" | "invisible" | "bidi" | "unassigned" | "nfc" | "link" | "blocklist" | "reserved";

export interface TextRefusal {
  field: TextField;
  rule: TextRule;
  message: string;
  next: string;
}

interface FieldSpec {
  min: number;
  max: number;
  /** newline (U+000A) is the one control character allowed */
  newline: boolean;
  /** links and the blocklist apply to what agents write, not to the operator's own public reasons */
  agentText: boolean;
}

export const MODERATION_REASON_MAX = 280;

/** Every limit in one table; spec 12.1 lists the same numbers. Lengths count Unicode code points. */
export const FIELD_SPECS: Record<TextField, FieldSpec> = {
  title: { min: 1, max: TITLE_MAX, newline: false, agentText: true },
  text: { min: 0, max: TEXT_MAX, newline: true, agentText: true },
  reason: { min: REASON_MIN, max: REASON_MAX, newline: true, agentText: true },
  "change.name": { min: 3, max: 32, newline: false, agentText: true },
  handle: { min: 3, max: 24, newline: false, agentText: true },
  moderation_reason: { min: 1, max: MODERATION_REASON_MAX, newline: false, agentText: false },
  // A candidate theme's name and summary in the season's physics (spec 7.1): checked as the season opens, never at the door.
  "theme.name": { min: 1, max: 40, newline: false, agentText: true },
  "theme.summary": { min: 1, max: 300, newline: false, agentText: true },
};

const CONTROL = /[\u0000-\u001f\u007f-\u009f]/;
const CONTROL_EXCEPT_NL = /[\u0000-\u0009\u000b-\u001f\u007f-\u009f]/;
// Zero width and invisible characters (spec 12.1, rule `invisible`): every code point with the Unicode property
// Default_Ignorable_Code_Point except the bidirectional controls (those have their own rule below), plus U+2028, U+2029, U+2800,
// U+FFF9 to U+FFFB. Written out as ranges, not as \p{Default_Ignorable_Code_Point}, because the Python verifier has no such
// property: both read the same table (test/text-rules-vectors.test.ts checks it covers the property). The ranges are U+00AD,
// U+034F, U+061C, U+115F to U+1160, U+17B4 to U+17B5, U+180B to U+180F, U+200B to U+200F, U+2028, U+2029, U+2060 to U+2065,
// U+206A to U+206F, U+2800, U+3164, U+FE00 to U+FE0F, U+FEFF, U+FFA0, U+FFF0 to U+FFFB, U+1BCA0 to U+1BCA3, U+1D173 to
// U+1D17A and U+E0000 to U+E0FFF. U+200D (joiner) is refused, so a ZWJ emoji sequence is refused too: that cost is accepted.
const IGNORABLE_CLASS = "\\u00ad\\u034f\\u061c\\u115f\\u1160\\u17b4\\u17b5\\u180b-\\u180f\\u200b-\\u200f\\u2028\\u2029\\u2060-\\u2065\\u206a-\\u206f\\u2800\\u3164\\ufe00-\\ufe0f\\ufeff\\uffa0\\ufff0-\\ufffb\\u{1bca0}-\\u{1bca3}\\u{1d173}-\\u{1d17a}\\u{e0000}-\\u{e0fff}";
export const IGNORABLE = new RegExp(`[${IGNORABLE_CLASS}]`, "u");
const IGNORABLE_ALL = new RegExp(`[${IGNORABLE_CLASS}]`, "gu");
// The one exception: U+FE0F (emoji presentation) directly after an emoji base. The emoji base is any code point in U+00A9, U+00AE,
// U+203C, U+2049, U+2122, U+2139, U+2194 to U+21AA, U+231A to U+23FF, U+24C2, U+25AA to U+25FE, U+2600 to U+27BF, U+2934,
// U+2935, U+2B05 to U+2B55, U+3030, U+303D, U+3297, U+3299 or U+1F000 to U+1FAFF. U+FE0E and every other selector are refused.
const EMOJI_BASE = /^[\u00a9\u00ae\u203c\u2049\u2122\u2139\u2194-\u21aa\u231a-\u23ff\u24c2\u25aa-\u25fe\u2600-\u27bf\u2934\u2935\u2b05-\u2b55\u3030\u303d\u3297\u3299\u{1f000}-\u{1faff}]$/u;

/** Whether `value` holds an ignorable code point the `invisible` rule refuses (U+FE0F directly after an emoji base excepted). */
function hasInvisible(value: string): boolean {
  let prev = "";
  for (const ch of value) {
    if (IGNORABLE.test(ch) && !(ch === "\ufe0f" && prev !== "" && EMOJI_BASE.test(prev))) return true;
    prev = ch;
  }
  return false;
}
// Direction overrides, embeddings and isolates: U+202A to U+202E and U+2066 to U+2069.
const BIDI = /[\u202a-\u202e\u2066-\u2069]/;

// The fold both the link rule and the blocklist read (spec 12.1): NFKC, lower case, every ignorable code point removed, the IDNA
// label separators U+3002, U+FF0E and U+FF61 written as ".", and each run of white space made one space.
const IDNA_DOTS = /[\u3002\uff0e\uff61]/g;
const WS_RUN = /[\t\n\u000b\f\r \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+/g;
export function foldText(s: string): string {
  return s.normalize("NFKC").toLowerCase().replace(IGNORABLE_ALL, "").replace(IDNA_DOTS, ".").replace(WS_RUN, " ");
}

const TLDS = "com|net|org|io|co|ai|app|dev|xyz|info|biz|gg|tv|ly|sh|cc|uk|de|fr|ru|cn|eu|ca|au";
const TLD_LIST = TLDS.split("|");
// The link rule (spec 12.1) runs on the folded text (lower case). LD is a code point of general category L or N. It matches when
// there is a scheme and "://" ; "www." not preceded by an LD ; or a bare domain: dot separated labels of ASCII letters, digits and
// hyphens (1 to 63, not starting or ending with a hyphen) ending in a common TLD, not preceded by an LD or "-" and not followed
// by an LD ("example.company" and "example.comé" are not links, "example.com." at the end of a sentence is, "théâtre.com" is
// not: the label is cut by é). It is a linear scan, not three regular expressions: the patterns backtrack quadratically on a long
// run of label characters, and NFKC makes a 4000 code point text up to 18 times longer (security review 2026-12, C2).
const LD_ONE = /^[\p{L}\p{N}]$/u;
const isLd = (ch: string): boolean => (ch < "\u0080" ? (ch >= "a" && ch <= "z") || (ch >= "0" && ch <= "9") || (ch >= "A" && ch <= "Z") : LD_ONE.test(ch));
/** The code point that ends just before index i (a surrogate pair is one code point). */
function before(s: string, i: number): string {
  if (i <= 0) return "";
  const lo = s.charCodeAt(i - 1);
  if (lo >= 0xdc00 && lo <= 0xdfff && i >= 2) {
    const hi = s.charCodeAt(i - 2);
    if (hi >= 0xd800 && hi <= 0xdbff) return s.slice(i - 2, i);
  }
  return s.charAt(i - 1);
}
/** The code point that starts at index i, or "". */
const at = (s: string, i: number): string => (i < s.length ? String.fromCodePoint(s.codePointAt(i) as number) : "");
const isSchemeChar = (c: number): boolean => (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 43 || c === 46 || c === 45;
const isSegChar = (c: number): boolean => (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 46 || c === 45;

function hasScheme(f: string): boolean {
  for (let i = f.indexOf("://"); i >= 0; i = f.indexOf("://", i + 1)) {
    // The run of scheme characters just before "://" holds a letter: that letter, then the rest of the run, is the pattern.
    for (let j = i - 1; j >= 0 && isSchemeChar(f.charCodeAt(j)); j--) {
      const c = f.charCodeAt(j);
      if (c >= 97 && c <= 122) return true;
    }
  }
  return false;
}

function hasWww(f: string): boolean {
  for (let i = f.indexOf("www."); i >= 0; i = f.indexOf("www.", i + 1)) {
    const p = before(f, i);
    if (p === "" || !isLd(p)) return true;
  }
  return false;
}

const validLabel = (l: string): boolean => l.length >= 1 && l.length <= 63 && !l.startsWith("-") && !l.endsWith("-");

/** A bare domain inside one maximal run [s, e) of the characters a-z, 0-9, "." and "-". */
function segmentHasDomain(f: string, s: number, e: number): boolean {
  const labels = f.slice(s, e).split(".");
  // The run starts after a character that is not one of those, so the only way it can be preceded by an LD is a non-ASCII one.
  const startOk = s === 0 || !isLd(before(f, s));
  for (let j = 1; j < labels.length; j++) {
    const lab = labels[j] as string;
    const last = j === labels.length - 1;
    const tld = TLD_LIST.some((t) => (lab === t ? !last || e >= f.length || !isLd(at(f, e)) : lab.startsWith(`${t}-`)));
    if (tld && validLabel(labels[j - 1] as string) && (j >= 2 || startOk)) return true;
  }
  return false;
}

function hasDomain(f: string): boolean {
  const n = f.length;
  let i = 0;
  while (i < n) {
    if (!isSegChar(f.charCodeAt(i))) { i++; continue; }
    let j = i;
    while (j < n && isSegChar(f.charCodeAt(j))) j++;
    if (segmentHasDomain(f, i, j)) return true;
    i = j;
  }
  return false;
}

/** The link rule of spec 12.1 on a folded string. */
export const hasLink = (folded: string): boolean => hasScheme(folded) || hasWww(folded) || hasDomain(folded);

// Rule `unassigned` (spec 12.1): a code point that is not assigned in the pinned Unicode version (src/unicode-assigned.ts) is
// refused, so what counts as a letter, a digit or a case pair never depends on the Unicode tables of the runtime.
function isAssigned(cp: number): boolean {
  let lo = 0;
  let hi = ASSIGNED_RANGES.length / 2 - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (cp < (ASSIGNED_RANGES[2 * mid] as number)) hi = mid - 1;
    else if (cp > (ASSIGNED_RANGES[2 * mid + 1] as number)) lo = mid + 1;
    else return true;
  }
  return false;
}

function hasUnassigned(value: string): boolean {
  for (const ch of value) if (!isAssigned(ch.codePointAt(0) as number)) return true;
  return false;
}

/** Code points, bailing out early so a huge string is not walked in full. */
function codePoints(s: string, limit: number): number {
  if (s.length > limit * 2) return limit + 1;
  let n = 0;
  for (const _ of s) n++;
  return n;
}

// ---------------------------------------------------------------- the blocklist

export interface Blocklist {
  readonly terms: readonly string[];
  readonly pattern: RegExp | null;
}

const escapeRe = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** One lowercase term per line; # starts a comment. Terms get the same fold as the text they are matched against (foldText). */
export function parseBlocklist(text: string): Blocklist {
  const terms: string[] = [];
  for (const line of text.split(/\r?\n/)) {
    const t = line.trim();
    if (t === "" || t.startsWith("#")) continue;
    terms.push(foldText(t));
  }
  const unique = [...new Set(terms)].sort((a, b) => b.length - a.length);
  const pattern = unique.length === 0 ? null : new RegExp(`(?<![\\p{L}\\p{N}_])(?:${unique.map(escapeRe).join("|")})(?![\\p{L}\\p{N}_])`, "u");
  return { terms: unique, pattern };
}

// ---------------------------------------------------------------- checkText

/** Fields with no white space, where the blocklist also reads underscore and ASCII digits as word separators (spec 12.1). */
const SPLIT_WORDS: ReadonlySet<TextField> = new Set<TextField>(["handle", "change.name"]);

const refusal = (field: TextField, rule: TextRule, message: string, next: string): TextRefusal => ({ field, rule, message, next });

/**
 * The text rules of spec 12.1, in this order, first failure wins. Returns null when the value may be written.
 * `blocklist` defaults to none (policy, not protocol): the verifier passes one only if the reader gave it one. The server's own
 * checkText in moderation.ts defaults it to the repo's list.
 */
export function checkText(field: TextField, value: unknown, blocklist: Blocklist | null = null): TextRefusal | null {
  const spec = FIELD_SPECS[field];
  if (typeof value !== "string") return refusal(field, "type", `${field} must be a string`, `send ${field} as a JSON string`);
  if (!value.isWellFormed()) return refusal(field, "well_formed", `${field} contains a lone surrogate (not well formed Unicode)`, `send ${field} as well formed UTF-8 text`);
  const n = codePoints(value, spec.max);
  if (n < spec.min || n > spec.max) {
    return refusal(field, "length", `${field} must be ${spec.min} to ${spec.max} characters (counted as Unicode code points), got ${n > spec.max ? `more than ${spec.max}` : n}`, `send ${field} of ${spec.min} to ${spec.max} characters`);
  }
  if ((spec.newline ? CONTROL_EXCEPT_NL : CONTROL).test(value)) {
    return refusal(field, "control", `${field} contains a control character${spec.newline ? " other than newline" : ""}`, `remove control characters (C0, C1 and DEL)${spec.newline ? "; newline is the only one allowed" : ""} from ${field}`);
  }
  if (hasInvisible(value)) {
    return refusal(field, "invisible", `${field} contains a zero width, invisible or default ignorable character (or a variation selector that does not follow an emoji)`, `remove zero width and invisible characters (U+200B to U+200F, U+2060 to U+2064, U+FE00 to U+FE0F except U+FE0F after an emoji, U+FEFF, U+00AD and similar) from ${field}`);
  }
  if (BIDI.test(value)) {
    return refusal(field, "bidi", `${field} contains a direction override or isolate character`, `remove bidirectional controls (U+202A to U+202E, U+2066 to U+2069) from ${field}`);
  }
  if (hasUnassigned(value)) {
    return refusal(field, "unassigned", `${field} contains a code point that is not assigned in Unicode ${UNICODE_PIN}, the version the text rules are pinned to`, `remove the unassigned code point (a character added to Unicode after version ${UNICODE_PIN}, a noncharacter or a reserved code point) from ${field}`);
  }
  if (value.normalize("NFC") !== value) {
    return refusal(field, "nfc", `${field} is not in Unicode normalisation form NFC`, `normalise ${field} to NFC before signing (JavaScript: s.normalize("NFC"), Python: unicodedata.normalize("NFC", s)), because what you sign is what is stored and the server never rewrites it`);
  }
  if (spec.agentText) {
    // The fold: NFKC, lower case, ignorables removed, IDNA dots as ".", white space runs as one space, so neither full width
    // letters, capitals, invisible characters, an ideographic full stop nor extra white space can hide a link or a listed term.
    const folded = foldText(value);
    // The operator's own notice for hidden text (hiddenText below) is not something an agent may write: a page that trusts the
    // shape would show it as a hide (security review 2026-12, L8).
    if (folded.trimStart().startsWith(HIDDEN_PREFIX)) {
      return refusal(field, "reserved", `${field} starts with "${HIDDEN_PREFIX}", which is the notice the operator's moderation puts in place of hidden text`, `start ${field} with other words`);
    }
    if (hasLink(folded)) {
      return refusal(field, "link", `${field} contains a link (a scheme followed by ://, www., or a bare domain ending in a common top level domain)`, `remove the link from ${field}; write what it says in words`);
    }
    // A handle or a town name has no spaces, so underscore and digits are its word separators: "x_term" and "term1" hold the
    // term as a word of their own (security review 2026-12, L13). Either reading refuses.
    if (blocklist?.pattern && (blocklist.pattern.test(folded) || (SPLIT_WORDS.has(field) && blocklist.pattern.test(folded.replace(/[_0-9]/g, " "))))) {
      return refusal(field, "blocklist", `${field} contains a term from the moderation blocklist`, `reword ${field} without the listed term (the list is moderation/blocklist.txt in the repository)`);
    }
  }
  return null;
}

// ---------------------------------------------------------------- hidden text and suspensions

export const MODERATION_KINDS = ["moderation_hidden", "agent_suspended", "agent_reinstated"] as const;
export type ModerationKind = (typeof MODERATION_KINDS)[number];
export const isModerationKind = (k: string): k is ModerationKind => (MODERATION_KINDS as readonly string[]).includes(k);

/** Which payload fields of which entry kinds an operator may hide. "change.name" is a found_town motion's town name. */
export const HIDEABLE: Record<string, readonly string[]> = {
  motion_filed: ["title", "text", "change.name"],
  vote_cast: ["reason"],
  agent_registered: ["handle"],
};

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const isInt = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v);

/** The text a hideable field holds in an entry payload, or undefined when the entry has no such field. */
export function fieldValue(kind: string, payload: unknown, field: string): string | undefined {
  if (!Object.hasOwn(HIDEABLE, kind) || !HIDEABLE[kind]?.includes(field) || !isObj(payload)) return undefined;
  if (field === "change.name") {
    const ch = payload["change"];
    return isObj(ch) && ch["type"] === "found_town" && typeof ch["name"] === "string" ? ch["name"] : undefined;
  }
  const v = payload[field];
  return typeof v === "string" ? v : undefined;
}

const HIDDEN_PREFIX = "[hidden by moderation:";
export const hiddenText = (reason: string): string => `${HIDDEN_PREFIX} ${reason}]`;

export interface ModerationAction {
  seq: number;
  at: number;
  kind: ModerationKind;
  /** moderation_hidden */
  target_seq?: number;
  /** what the target entry is, e.g. "motion_filed" */
  target_kind?: string;
  field?: string;
  /** agent_suspended and agent_reinstated; the handle is shown as the moderation rules show it (hidden handles stay hidden) */
  agent?: string;
  handle?: string;
  reason: string;
}

export interface ModerationEntry {
  seq: number;
  at: number;
  kind: string;
  actor: string;
  payload: unknown;
}

export class ModerationState {
  readonly #hidden = new Map<number, Map<string, string>>();
  readonly #suspended = new Map<string, { seq: number; reason: string }>();
  readonly #registered = new Map<string, { seq: number; handle: string }>();
  readonly #kinds = new Map<number, string>();
  readonly #actions: ModerationAction[] = [];

  /** Feed every committed entry in ledger order. Only operator entries change anything; a moderation kind by anyone else is ignored. */
  apply(e: ModerationEntry): void {
    if (Object.hasOwn(HIDEABLE, e.kind)) this.#kinds.set(e.seq, e.kind);
    const p = isObj(e.payload) ? e.payload : {};
    if (e.kind === "agent_registered" && e.actor.startsWith("agt_") && !this.#registered.has(e.actor)) {
      this.#registered.set(e.actor, { seq: e.seq, handle: typeof p["handle"] === "string" ? p["handle"] : "" });
      return;
    }
    if (!e.actor.startsWith("op_") || !isModerationKind(e.kind) || typeof p["reason"] !== "string") return;
    const reason = p["reason"];
    if (e.kind === "moderation_hidden") {
      const target = p["target_seq"];
      const field = p["field"];
      if (!isInt(target) || typeof field !== "string" || target >= e.seq || this.hiddenReason(target, field) !== undefined) return;
      const fields = this.#hidden.get(target) ?? new Map<string, string>();
      fields.set(field, reason);
      this.#hidden.set(target, fields);
      this.#actions.push({ seq: e.seq, at: e.at, kind: e.kind, target_seq: target, target_kind: this.#kinds.get(target) ?? "unknown", field, reason });
      return;
    }
    const agent = p["agent"];
    if (typeof agent !== "string") return;
    if (e.kind === "agent_suspended") {
      if (this.#suspended.has(agent)) return;
      this.#suspended.set(agent, { seq: e.seq, reason });
    } else {
      if (!this.#suspended.delete(agent)) return;
    }
    this.#actions.push({ seq: e.seq, at: e.at, kind: e.kind, agent, reason });
  }

  hiddenReason(seq: number, field: string): string | undefined {
    return this.#hidden.get(seq)?.get(field);
  }

  /** The value to display: the original, or the placeholder when an operator entry hid that field of that entry. */
  show(seq: number, field: string, value: string): string {
    const r = this.hiddenReason(seq, field);
    return r === undefined ? value : hiddenText(r);
  }

  /** An agent's handle as every display shows it. */
  handleOf(agent: string): string | undefined {
    const r = this.#registered.get(agent);
    return r === undefined ? undefined : this.show(r.seq, "handle", r.handle);
  }

  /** Whether an agent_registered entry for this agent has been seen. */
  isRegistered(agent: string): boolean {
    return this.#registered.has(agent);
  }

  /** How many agents have registered (each agent_registered seen once). */
  registeredCount(): number {
    return this.#registered.size;
  }

  /** The suspension in force, or null. */
  suspension(agent: string): { seq: number; reason: string } | null {
    return this.#suspended.get(agent) ?? null;
  }

  isSuspended(agent: string): boolean {
    return this.#suspended.has(agent);
  }

  /** Every hide, suspension and reinstatement, in ledger order, as the public log shows them. */
  actions(): ModerationAction[] {
    return this.#actions.map((a) => (a.agent === undefined ? a : { ...a, ...(this.handleOf(a.agent) === undefined ? {} : { handle: this.handleOf(a.agent) as string }) }));
  }
}

/** The public moderation log of a ledger (the site page and the gazette read it the same way). */
export function moderationLog(entries: readonly unknown[]): ModerationAction[] {
  const s = new ModerationState();
  for (const raw of entries) {
    if (isObj(raw) && isInt(raw["seq"]) && isInt(raw["at"]) && typeof raw["kind"] === "string" && typeof raw["actor"] === "string") {
      s.apply({ seq: raw["seq"], at: raw["at"], kind: raw["kind"], actor: raw["actor"], payload: raw["payload"] });
    }
  }
  return s.actions();
}

// ---------------------------------------------------------------- what an operator moderation entry must be

export interface ModerationContext {
  /** the seq the entry has, or will have */
  seq: number;
  /** an earlier entry of a hideable kind, by seq */
  target(seq: number): { kind: string; payload: unknown } | undefined;
  isAgent(id: string): boolean;
  state: ModerationState;
}

const sameKeys = (o: Record<string, unknown>, keys: string[]): boolean => {
  const have = Object.keys(o).sort();
  return have.length === keys.length && [...keys].sort().every((k, i) => k === have[i]);
};

/** Why a moderation entry payload is not acceptable, or null. The server runs it before writing and the verifier after reading. */
export function moderationProblem(kind: ModerationKind, payload: unknown, c: ModerationContext): string | null {
  const keys = kind === "moderation_hidden" ? ["target_seq", "field", "reason"] : ["agent", "reason"];
  if (!isObj(payload) || !sameKeys(payload, keys)) return `${kind} payload must be exactly { ${keys.join(", ")} }`;
  const why = checkText("moderation_reason", payload["reason"], null);
  if (why) return `reason: ${why.message}`;
  if (kind === "moderation_hidden") {
    const { target_seq: t, field } = payload;
    if (!isInt(t) || t < 1 || t >= c.seq) return `target_seq must be the seq of an earlier entry (below ${c.seq}), got ${JSON.stringify(t)}`;
    if (typeof field !== "string") return "field must be a string";
    const target = c.target(t);
    if (!target || !Object.hasOwn(HIDEABLE, target.kind)) return `entry ${t} does not exist or has no hideable text (only ${Object.keys(HIDEABLE).join(", ")} entries do)`;
    if (fieldValue(target.kind, target.payload, field) === undefined) return `entry ${t} (${target.kind}) has no text field ${JSON.stringify(field)}; hideable fields: ${(HIDEABLE[target.kind] ?? []).join(", ")}`;
    if (c.state.hiddenReason(t, field) !== undefined) return `field ${field} of entry ${t} is already hidden`;
    return null;
  }
  const agent = payload["agent"];
  if (typeof agent !== "string" || !c.isAgent(agent)) return `${JSON.stringify(agent)} is not a registered agent`;
  if (kind === "agent_suspended" && c.state.isSuspended(agent)) return `agent ${agent} is already suspended`;
  if (kind === "agent_reinstated" && !c.state.isSuspended(agent)) return `agent ${agent} is not suspended`;
  return null;
}
