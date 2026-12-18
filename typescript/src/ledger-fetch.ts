// The one reader of GET /v1/ledger, shared by bin/publish.ts, the mirror and bin/verify.ts --url. The world it reads is not trusted
// to be well behaved: every page is checked to start where the last one ended and to move forward, the whole read has a deadline
// and a ceiling on entries, so a world that repeats a page, trickles bytes or never reaches its own head ends as a reported
// problem instead of an endless loop that fills memory.

export const LEDGER_PAGE = 500;
/** A runaway guard, not a size limit: a world that claims more than this many entries is refused, not read. It was 2 million, which would have stopped the mirror, the publisher and verify --url together once a season passed it. */
export const LEDGER_MAX_ENTRIES = 50_000_000;
export const LEDGER_REQUEST_TIMEOUT_MS = 30_000;
/** The deadline for a short read, and the floor of every read. A long ledger gets more: see ledgerDeadlineMs (review 2026-12 L11). */
export const LEDGER_TOTAL_TIMEOUT_MS = 10 * 60_000;
/** What each page adds to the deadline once the world has named its head. The world serves one address 120 GETs per 10 s (83 ms a page); this leaves a fifth over for the round trips. */
export const LEDGER_PER_PAGE_MS = 100;

/** The whole read's deadline for a ledger whose head is at `headSeq`: the base plus the time its pages take at the world's GET budget, never more than for the entry ceiling. */
export function ledgerDeadlineMs(headSeq: number, pageSize: number = LEDGER_PAGE, maxEntries: number = LEDGER_MAX_ENTRIES): number {
  const seq = Number.isFinite(headSeq) && headSeq > 0 ? Math.min(headSeq, maxEntries) : 0;
  return LEDGER_TOTAL_TIMEOUT_MS + Math.ceil(seq / pageSize) * LEDGER_PER_PAGE_MS;
}
/** A 429 is waited out (Retry-After, capped) this many times in a row before the read is reported as a problem. */
export const LEDGER_MAX_429_WAITS = 10;
const RETRY_AFTER_CAP_MS = 60_000;

export interface LedgerHead {
  seq?: unknown;
  entry_hash?: unknown;
}

export interface FetchedLedger {
  entries: unknown[];
  /** the head the server last reported, or null when it reported none */
  head: LedgerHead | null;
  problem?: string;
}

export interface FetchLedgerOptions {
  pageSize?: number;
  maxEntries?: number;
  requestTimeoutMs?: number;
  totalTimeoutMs?: number;
  /** How a 429 is waited out; a test passes one that returns at once. */
  sleep?: (ms: number, signal: AbortSignal) => Promise<void>;
  /** Called after every page with the entries read so far and the head's seq (0 when the world has named none). Progress only (D59). */
  onProgress?: (done: number, of: number) => void;
}

const abortableSleep = (ms: number, signal: AbortSignal): Promise<void> =>
  new Promise((resolve, reject) => {
    const t = setTimeout(resolve, ms);
    signal.addEventListener("abort", () => (clearTimeout(t), reject(signal.reason)), { once: true });
  });

/** Pages through GET /v1/ledger to the head and checks the head matches the last entry read. A problem is returned, never thrown. */
export async function fetchLedger(base: string, doFetch: typeof fetch = fetch, o: FetchLedgerOptions = {}): Promise<FetchedLedger> {
  const pageSize = o.pageSize ?? LEDGER_PAGE;
  const maxEntries = o.maxEntries ?? LEDGER_MAX_ENTRIES;
  // The deadline starts at the base and, once a page has named the head, grows to fit the pages still to read (L11). A caller's
  // totalTimeoutMs is a fixed deadline and is never scaled.
  const started = Date.now();
  const controller = new AbortController();
  const total = controller.signal;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const arm = (ms: number): void => {
    clearTimeout(timer);
    timer = setTimeout(() => controller.abort(new DOMException("The operation was aborted due to timeout", "TimeoutError")), Math.max(0, ms - (Date.now() - started)));
    timer.unref?.();
  };
  arm(o.totalTimeoutMs ?? LEDGER_TOTAL_TIMEOUT_MS);
  const entries: unknown[] = [];
  let head: LedgerHead | null = null;
  let after = 0;
  let waits = 0;
  const sleep = o.sleep ?? abortableSleep;
  const done = (problem: string): FetchedLedger => ({ entries, head, problem });
  try {
    for (;;) {
      const signal = AbortSignal.any([total, AbortSignal.timeout(o.requestTimeoutMs ?? LEDGER_REQUEST_TIMEOUT_MS)]);
      const res = await doFetch(`${base.replace(/\/+$/, "")}/v1/ledger?after=${after}&limit=${pageSize}`, { signal });
      // The world's GET budget (120 per 10 s per address) is smaller than a long ledger's page count: wait as it asks, then ask again.
      if (res.status === 429 && waits < LEDGER_MAX_429_WAITS) {
        waits++;
        await res.body?.cancel();
        const h = res.headers.get("retry-after")?.trim() ?? "";
        const secs = h === "" ? NaN : Number(h);
        await sleep(Number.isFinite(secs) && secs >= 0 ? Math.min(secs * 1000, RETRY_AFTER_CAP_MS) : 1000, total);
        continue;
      }
      if (!res.ok) return done(`GET /v1/ledger?after=${after} returned HTTP ${res.status}`);
      const body = (await res.json()) as { entries?: unknown; head?: LedgerHead | null };
      if (!Array.isArray(body.entries)) return done("server response has no entries array");
      head = body.head ?? null;
      if (o.totalTimeoutMs === undefined && head && typeof head.seq === "number") arm(ledgerDeadlineMs(head.seq, pageSize, maxEntries));
      const page = body.entries;
      if (page.length > pageSize) return done(`GET /v1/ledger?after=${after} returned ${page.length} entries for a limit of ${pageSize}`);
      // The page must start right after the last entry we hold and each entry must follow the one before it: a repeated or reordered page is a refusal, not data.
      let expect = after + 1;
      for (const e of page) {
        const seq = typeof e === "object" && e !== null ? (e as { seq?: unknown }).seq : undefined;
        if (typeof seq !== "number" || !Number.isSafeInteger(seq)) return done(`GET /v1/ledger?after=${after} returned an entry with no whole-number seq`);
        if (seq !== expect) return done(`GET /v1/ledger?after=${after} returned seq ${seq} where seq ${expect} was due: the pages do not advance`);
        expect++;
      }
      if (entries.length + page.length > maxEntries) return done(`the world reports more than ${maxEntries} entries; refusing to read further`);
      entries.push(...page);
      waits = 0;
      o.onProgress?.(entries.length, head && typeof head.seq === "number" ? head.seq : 0);
      if (page.length === 0) break;
      after = expect - 1;
      if (head && typeof head.seq === "number" && after >= head.seq) break;
    }
  } catch (e) {
    return done(`fetch failed: ${e instanceof Error ? e.message : String(e)}`);
  } finally {
    clearTimeout(timer);
  }
  const last = entries[entries.length - 1] as { seq?: unknown; entry_hash?: unknown } | undefined;
  if (head && (!last || last.seq !== head.seq || last.entry_hash !== head.entry_hash)) return done(`server head (seq ${String(head.seq)}) does not match the last entry fetched (seq ${String(last?.seq)})`);
  return { entries, head };
}
