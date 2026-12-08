// The hex grid (spec/PROTOCOL.md 7.0, D31): THE one place that knows how tiles touch and how far apart they are.
// Every rule that needs a neighbour, a distance, an edge, an array index or a hex centre calls this module and never
// computes one itself, so the server, the verifier, the pictures and the house agents cannot disagree about the grid.
//
// Tiles are pointy-top hexes addressed by axial coordinates (q, r): r is the row, growing southwards, and q grows
// eastwards along a row. The map is a rectangle of W columns by H rows stored as "odd-r" offset rows (every odd row sits
// half a hex to the east), so a tile's column is col = q + floor(r / 2). Rules use axial coordinates; arrays use the
// row-major index row * W + col. Everything is integer arithmetic.

/** A tile in axial coordinates. */
export interface Hex {
  q: number;
  r: number;
}

/** The six directions, in the fixed order every search and tie-break uses (spec 7.0). */
export const DIRS = ["e", "ne", "nw", "w", "sw", "se"] as const;
export type Dir = (typeof DIRS)[number];

/** Axial steps of DIRS, same order: east, north-east, north-west, west, south-west, south-east. */
export const STEPS: readonly (readonly [number, number])[] = [
  [1, 0], [1, -1], [0, -1], [-1, 0], [-1, 1], [0, 1],
];

/** The axial step of a direction name. */
export function step(dir: Dir): readonly [number, number] {
  return STEPS[DIRS.indexOf(dir)] as readonly [number, number];
}

/** Whether `v` is one of the six direction names. */
export const isDir = (v: unknown): v is Dir => typeof v === "string" && (DIRS as readonly string[]).includes(v);

/** The direction from one tile to an adjacent one, or null when they are not neighbours. */
export function dirTo(from: Hex, to: Hex): Dir | null {
  const dq = to.q - from.q;
  const dr = to.r - from.r;
  const i = STEPS.findIndex(([a, b]) => a === dq && b === dr);
  return i < 0 ? null : (DIRS[i] as Dir);
}

/** The tile one step away in `dir`. */
export function neighbour(h: Hex, dir: Dir): Hex {
  const [dq, dr] = step(dir);
  return { q: h.q + dq, r: h.r + dr };
}

/** The six neighbours in DIRS order (some may be off the map). */
export function neighbours(q: number, r: number): Hex[] {
  return STEPS.map(([dq, dr]) => ({ q: q + dq, r: r + dr }));
}

/** Hex distance: the least number of steps between two tiles, (|dq| + |dr| + |dq + dr|) / 2. */
export function hexDistance(aq: number, ar: number, bq: number, br: number): number {
  const dq = aq - bq;
  const dr = ar - br;
  return (Math.abs(dq) + Math.abs(dr) + Math.abs(dq + dr)) / 2;
}

/** Axial to odd-r offset: col = q + floor(r / 2), row = r. */
export function toOffset(q: number, r: number): { col: number; row: number } {
  return { col: q + Math.floor(r / 2), row: r };
}

/** Odd-r offset to axial: q = col - floor(row / 2), r = row. */
export function fromOffset(col: number, row: number): Hex {
  return { q: col - Math.floor(row / 2), r: row };
}

/** Whether (q, r) lies on the W x H map. */
export function inMap(W: number, H: number, q: number, r: number): boolean {
  if (!Number.isInteger(q) || !Number.isInteger(r) || r < 0 || r >= H) return false;
  const col = q + Math.floor(r / 2);
  return col >= 0 && col < W;
}

/** Row-major array index of an on-map tile: row * W + col. */
export function index(W: number, q: number, r: number): number {
  return r * W + q + Math.floor(r / 2);
}

/** The tile at a row-major array index. */
export function fromIndex(W: number, i: number): Hex {
  const row = Math.floor(i / W);
  return fromOffset(i - row * W, row);
}

/**
 * An edge tile has fewer than six neighbours on the map; the open sea lies beyond it (spec 7.4). On an odd-r rectangle
 * that is exactly the first and last row and the first and last column.
 */
export function isEdge(W: number, H: number, q: number, r: number): boolean {
  const col = q + Math.floor(r / 2);
  return r === 0 || r === H - 1 || col === 0 || col === W - 1;
}

/**
 * Every tile within hex distance `radius` of (q, r), clipped to the map, in row-major order (lower r first, then lower q).
 * About 3 radius (radius + 1) + 1 tiles before clipping.
 */
export function within(W: number, H: number, q: number, r: number, radius: number): Hex[] {
  const out: Hex[] = [];
  for (let dr = -radius; dr <= radius; dr++) {
    const rr = r + dr;
    if (rr < 0 || rr >= H) continue;
    const lo = Math.max(-radius, -dr - radius);
    const hi = Math.min(radius, -dr + radius);
    for (let dq = lo; dq <= hi; dq++) if (inMap(W, H, q + dq, rr)) out.push({ q: q + dq, r: rr });
  }
  return out;
}

/**
 * The hex centre in the sampling plane (spec 7.4), in doubled units: X = 2 col + (row mod 2), Y = 2 row. A column is
 * 2 units wide and a row 2 units tall, and odd rows sit 1 unit east. Integers, so elevation needs no floating point.
 */
export function planeOf(q: number, r: number): { X: number; Y: number } {
  const col = q + Math.floor(r / 2);
  return { X: 2 * col + (r & 1), Y: 2 * r };
}

/** "q,r": a map key for a tile. */
export const keyOf = (q: number, r: number): string => `${q},${r}`;

const tables = new Map<string, Int32Array>();
/**
 * For every tile index, the indexes of its six neighbours in DIRS order, -1 where a neighbour is off the map. Cached per
 * map size; for hot loops (the spill flood) that would otherwise build six objects per tile.
 */
export function neighbourTable(W: number, H: number): Int32Array {
  const key = `${W}x${H}`;
  let t = tables.get(key);
  if (t) return t;
  t = new Int32Array(W * H * 6);
  for (let i = 0; i < W * H; i++) {
    const { q, r } = fromIndex(W, i);
    STEPS.forEach(([dq, dr], d) => {
      (t as Int32Array)[i * 6 + d] = inMap(W, H, q + dq, r + dr) ? index(W, q + dq, r + dr) : -1;
    });
  }
  tables.set(key, t);
  return t;
}
