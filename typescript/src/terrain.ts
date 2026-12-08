// Elevation, terrain, spawn and sight on the hex grid. Spec: spec/PROTOCOL.md sections 7.0, 7.4 and 7.7.
// Pure integer arithmetic so a verifier in any language agrees exactly.
// All intermediate values stay far below 2^53, so plain numbers are exact.

import { drawBelow } from "./rng.ts";
import { fromIndex, inMap, index, isEdge, neighbourTable, planeOf, within, type Hex } from "./hex.ts";
import type { Land, Physics, Terrain } from "./physics.ts";

function checkTile(physics: Physics, q: number, r: number): void {
  const { width, height } = physics.map;
  if (!inMap(width, height, q, r)) throw new RangeError(`tile (${q}, ${r}) is outside the ${width} x ${height} map`);
}

/** The centre offset of the falloff and the spawn search (spec 7.4): quadrupled units from the map's middle in the plane. */
export function centreOffset(W: number, H: number, q: number, r: number): { cx: number; cy: number } {
  const { X, Y } = planeOf(q, r);
  return { cx: 2 * X - (2 * W - 1), cy: 2 * Y - 2 * (H - 1) };
}

// Shared by both entry points so they cannot disagree: combines the four corner values of every octave for one hex,
// sampled at the hex centre in the doubled plane (X, Y), where an octave's cell spans P = 2 * cell units.
function combine(physics: Physics, q: number, r: number, corner: (k: number, cx: number, cy: number) => number): number {
  const { width: W, height: H, octaves, falloff } = physics.map;
  const { X, Y } = planeOf(q, r);
  let sum = 0;
  let wsum = 0;
  octaves.forEach((oc, k) => {
    const P = 2 * oc.cell;
    const gx = Math.floor(X / P);
    const fx = X % P;
    const gy = Math.floor(Y / P);
    const fy = Y % P;
    const num =
      corner(k, gx, gy) * (P - fx) * (P - fy) +
      corner(k, gx + 1, gy) * fx * (P - fy) +
      corner(k, gx, gy + 1) * (P - fx) * fy +
      corner(k, gx + 1, gy + 1) * fx * fy;
    sum += oc.weight * Math.floor(num / (P * P));
    wsum += oc.weight;
  });
  const e = Math.floor(sum / wsum);
  const { cx, cy } = centreOffset(W, H, q, r);
  const penalty = Math.floor((falloff * (cx * cx + cy * cy)) / ((2 * W - 1) * (2 * W - 1) + 4 * (H - 1) * (H - 1)));
  return Math.max(0, e - penalty);
}

/** Elevation of one tile, 0 to elevation_max. Throws outside the map. */
export function elevation(seed: Uint8Array, physics: Physics, q: number, r: number): number {
  checkTile(physics, q, r);
  const n = physics.map.elevation_max + 1;
  return combine(physics, q, r, (k, cx, cy) => drawBelow(seed, n, "elev", k, cx, cy));
}

/** Every tile's elevation, row major (index row * W + col, hex.ts). Corner draws are cached per octave. */
export function elevationMap(seed: Uint8Array, physics: Physics): Int32Array {
  const { width: W, height: H, octaves, elevation_max } = physics.map;
  const n = elevation_max + 1;
  // One grid per octave; corners run 0..W/G inclusive, so the far edge is covered.
  const grids = octaves.map((oc, k) => {
    const cols = W / oc.cell + 1;
    const rows = H / oc.cell + 1;
    const g = new Int32Array(cols * rows);
    for (let cy = 0; cy < rows; cy++) for (let cx = 0; cx < cols; cx++) g[cy * cols + cx] = drawBelow(seed, n, "elev", k, cx, cy);
    return { g, cols };
  });
  const corner = (k: number, cx: number, cy: number): number => grids[k]!.g[cy * grids[k]!.cols + cx]!;
  const out = new Int32Array(W * H);
  for (let i = 0; i < W * H; i++) {
    const { q, r } = fromIndex(W, i);
    out[i] = combine(physics, q, r, corner);
  }
  return out;
}

/**
 * Terrain of a tile by its elevation alone at water level `level`; first match wins. It knows nothing of basins or
 * structures, so the world never decides water with it (that is `isWater` over spill heights, spec 7.4); it remains the
 * land rule for a tile that is not water, through `landTerrain`.
 */
export function terrainAt(elev: number, level: number, physics: Physics): Terrain {
  if (elev <= level) return "water";
  return landTerrain(elev, level, physics);
}

/** The land type of a tile that is not water (spec 7.4): shore up to `level + shore_band` (a dry tile at or below the level included), then highland, then woods. */
export function landTerrain(elev: number, level: number, physics: Physics): Land {
  if (elev <= level + physics.terrain.shore_band) return "shore";
  if (elev >= physics.terrain.highland_from) return "highland";
  return "woods";
}

/**
 * Spill heights (spec 7.4, D27): for every tile, the least over 6-connected hex paths from the tile to any map-edge tile of
 * the highest effective height on the path, the tile and the edge tile included. The open sea lies beyond the edge.
 * A priority flood seeded from every edge tile: a tile takes its final value when first reached, as the max of its own
 * height and the value of the tile it was reached from, because tiles leave the queue in non-decreasing value. The order
 * in which equal values leave the queue cannot change any value (a min-max is unique), so no tie-break is specified.
 */
export function spillHeights(h: Int32Array, W: number, H: number): Int32Array {
  const N = W * H;
  if (h.length !== N) throw new Error(`height array has ${h.length} entries, expected ${N}`);
  const s = new Int32Array(N);
  const seen = new Uint8Array(N);
  // A binary min-heap of key * N + index (all below 2^53: keys stay under 2^31 and N under 2^21).
  const heap = new Float64Array(N);
  let n = 0;
  const push = (i: number, v: number): void => {
    s[i] = v;
    seen[i] = 1;
    let k = n++;
    const item = v * N + i;
    while (k > 0) {
      const p = (k - 1) >> 1;
      if (heap[p]! <= item) break;
      heap[k] = heap[p]!;
      k = p;
    }
    heap[k] = item;
  };
  const pop = (): number => {
    const top = heap[0]!;
    const last = heap[--n]!;
    let k = 0;
    for (;;) {
      let c = 2 * k + 1;
      if (c >= n) break;
      if (c + 1 < n && heap[c + 1]! < heap[c]!) c++;
      if (heap[c]! >= last) break;
      heap[k] = heap[c]!;
      k = c;
    }
    heap[k] = last;
    return top % N;
  };
  const nb = neighbourTable(W, H);
  for (let i = 0; i < N; i++) {
    const t = fromIndex(W, i);
    if (isEdge(W, H, t.q, t.r)) push(i, h[i]!);
  }
  while (n > 0) {
    const i = pop();
    const v = s[i]!;
    for (let d = 0; d < 6; d++) {
      const j = nb[i * 6 + d]!;
      if (j < 0 || seen[j]) continue;
      const hj = h[j]!;
      push(j, hj > v ? hj : v);
    }
  }
  return s;
}

/**
 * Spec 7.4 (D27): a tile is water when the sea reaches it now (its spill height is at most the level `L`), or when it is a
 * lake the sea filled earlier and its rim now holds (its effective height is below its spill height, and that spill height
 * is at most `M`, the highest level reached so far this season).
 */
export function isWater(h: number, s: number, L: number, M: number): boolean {
  return s <= L || (h < s && s <= M);
}

/** Test instrumentation: centre distances computed on a join since the process began (a join computes none: the order is built once per map size, D69). */
export const spawnWork = { distances: 0 };

/**
 * The non-water tile nearest the centre of the plane (spec 7.7, by centreOffset); ties go to lower r, then lower q (the
 * row-major scan). `dry` lets the caller decide what is land (structures, basins and the season's highest level change it,
 * spec 7.4 and 11.2); without it the bare map decides at `level`, with no structures and no water higher than `level` so
 * far (spill heights from the elevation alone).
 */
export function spawnTile(elev: Int32Array, physics: Physics, level: number, dry?: (q: number, r: number) => boolean): Hex {
  const { width: W, height: H } = physics.map;
  if (elev.length !== W * H) throw new Error(`elevation array has ${elev.length} entries, expected ${W * H}`);
  let isDry = dry;
  if (!isDry) {
    const s = spillHeights(elev, W, H);
    isDry = (q, r) => !isWater(elev[index(W, q, r)]!, s[index(W, q, r)]!, level, level);
  }
  // The tiles in (centre distance, index) order, built once per map size (D69). The old row-major scan with a strict "<" kept
  // the lowest index among the tiles at the least distance, which is the first dry tile in this order.
  const order = spawnOrder(W, H);
  for (let k = 0; k < order.length; k++) {
    const { q, r } = fromIndex(W, order[k] as number);
    if (isDry(q, r)) return { q, r };
  }
  throw new Error(`no spawn tile: every tile is water at level ${level}`);
}

const spawnOrders = new Map<number, Int32Array>();
function spawnOrder(W: number, H: number): Int32Array {
  const key = W * 65_536 + H;
  let o = spawnOrders.get(key);
  if (!o) {
    const n = W * H;
    const d = new Float64Array(n);
    for (let i = 0; i < n; i++) {
      const { q, r } = fromIndex(W, i);
      const { cx, cy } = centreOffset(W, H, q, r);
      d[i] = cx * cx + cy * cy;
    }
    o = Int32Array.from({ length: n }, (_, i) => i).sort((x, y) => (d[x] as number) - (d[y] as number) || x - y);
    spawnOrders.set(key, o);
  }
  return o;
}

/** Tiles within hex distance sight_radius, clipped to the map, row major. */
export function visibleTiles(physics: Physics, q: number, r: number): Hex[] {
  checkTile(physics, q, r);
  return within(physics.map.width, physics.map.height, q, r, physics.sight_radius);
}
