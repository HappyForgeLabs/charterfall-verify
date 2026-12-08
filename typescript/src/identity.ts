// Ed25519 identities and ids. Spec: spec/PROTOCOL.md section 2.

import { createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify, type KeyObject } from "node:crypto";
import { fromBase64url, sha256Hex, toBase64url } from "./canonical.ts";

export interface KeyPair {
  /** base64url of the raw 32 byte public key */
  publicKey: string;
  privateKey: KeyObject;
}

// DER prefix of an Ed25519 SubjectPublicKeyInfo; the raw 32 bytes follow it.
const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export function generateKeyPair(): KeyPair {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return { publicKey: rawPublicKey(publicKey), privateKey };
}

export function rawPublicKey(key: KeyObject): string {
  const der = key.export({ format: "der", type: "spki" });
  return toBase64url(der.subarray(SPKI_PREFIX.length));
}

/**
 * Raw base64url key from a DER SubjectPublicKeyInfo, as AWS KMS GetPublicKey returns it. Throws unless it
 * is a well formed Ed25519 key, so a P-256 or RSA key can never be mistaken for an operator key.
 */
export function rawPublicKeyFromSpki(der: Uint8Array): string {
  const key = createPublicKey({ key: Buffer.from(der), format: "der", type: "spki" });
  if (key.asymmetricKeyType !== "ed25519") throw new Error(`public key is ${key.asymmetricKeyType ?? "unknown"}, not ed25519`);
  return rawPublicKey(key);
}

// Acceptable public keys, spec/PROTOCOL.md section 2. Node (OpenSSL) takes any 32 bytes as an Ed25519 key,
// small order points and non-canonical encodings included, and under the identity point the constant
// signature R = identity, S = 0 verifies for every message. So every key is checked here first, with the
// field arithmetic of RFC 8032 5.1: decompress (5.1.3) and refuse what does not decode canonically, then
// refuse a point whose [8] multiple is the identity. Decompress and check rather than a list of bad
// encodings: a list cannot also refuse non-canonical encodings of ordinary points (y >= p) and off curve
// bytes, which verifier-py refuses by decoding, so only decoding keeps the two verifiers byte for byte.
// The 14 small order encodings are the test vectors (spec/vectors/weak-keys.json).

const P = (1n << 255n) - 19n;
const modP = (a: bigint): bigint => {
  const r = a % P;
  return r < 0n ? r + P : r;
};
function powP(b: bigint, e: bigint): bigint {
  let r = 1n;
  b = modP(b);
  while (e > 0n) {
    if (e & 1n) r = (r * b) % P;
    b = (b * b) % P;
    e >>= 1n;
  }
  return r;
}
const D = modP(-121665n * powP(121666n, P - 2n));
const SQRT_M1 = powP(2n, (P - 1n) / 4n);

/** Extended coordinates (X, Y, Z, T), x = X/Z, y = Y/Z, T = XY/Z. */
type Point = readonly [bigint, bigint, bigint, bigint];

function addPoints(p: Point, q: Point): Point {
  const a = modP((p[1] - p[0]) * (q[1] - q[0]));
  const b = modP((p[1] + p[0]) * (q[1] + q[0]));
  const c = modP(2n * p[3] * q[3] * D);
  const d = modP(2n * p[2] * q[2]);
  const e = b - a, f = d - c, g = d + c, h = b + a;
  return [modP(e * f), modP(g * h), modP(f * g), modP(e * h)];
}

/** RFC 8032 5.1.3 for y < p: x with the given parity, or null when there is none (x = 0 with sign 1 included). */
function recoverX(y: bigint, sign: bigint): bigint | null {
  const x2 = modP((y * y - 1n) * powP(D * y * y + 1n, P - 2n));
  if (x2 === 0n) return sign === 1n ? null : 0n;
  let x = powP(x2, (P + 3n) / 8n);
  if (modP(x * x - x2) !== 0n) x = modP(x * SQRT_M1);
  if (modP(x * x - x2) !== 0n) return null;
  if ((x & 1n) !== sign) x = P - x;
  return x;
}

export type PublicKeyProblem = "not 32 bytes" | "non-canonical: y >= p" | "non-canonical: x = 0 with the sign bit set" | "not on the curve" | "small order";

/**
 * Null when `raw` is an acceptable public key (spec section 2): 32 bytes, the canonical encoding of a point on
 * the curve, not of small order. Otherwise the class of refusal, the same string verifier-py returns.
 */
export function publicKeyProblem(raw: Uint8Array): PublicKeyProblem | null {
  if (raw.length !== 32) return "not 32 bytes";
  let n = 0n;
  for (let i = 31; i >= 0; i--) n = (n << 8n) | BigInt(raw[i] as number);
  const sign = n >> 255n;
  const y = n & ((1n << 255n) - 1n);
  if (y >= P) return "non-canonical: y >= p";
  const x = recoverX(y, sign);
  if (x === null) return recoverX(y, 0n) === 0n ? "non-canonical: x = 0 with the sign bit set" : "not on the curve";
  let q: Point = [x, y, 1n, modP(x * y)];
  for (let i = 0; i < 3; i++) q = addPoints(q, q);
  // [8]A is the identity (0, 1) exactly when X = 0 and Y = Z.
  if (q[0] === 0n && q[1] === q[2]) return "small order";
  return null;
}

// Verdicts for keys already seen, so a ledger of many entries per agent decompresses each key once.
const keyVerdicts = new Map<string, PublicKeyProblem | null>();
const KEY_CACHE_MAX = 65_536;

/**
 * The shared key check for a base64url public key: null when acceptable, else a sentence naming the refusal.
 * Registration (HTTP and MCP), genesis, ledger load and both verifiers apply it before any signature.
 */
export function checkPublicKey(pubkey: string): string | null {
  let problem = keyVerdicts.get(pubkey);
  if (problem === undefined) {
    let raw: Buffer;
    try {
      raw = fromBase64url(pubkey);
    } catch {
      return "public key is not base64url";
    }
    problem = publicKeyProblem(raw);
    if (keyVerdicts.size >= KEY_CACHE_MAX) keyVerdicts.clear();
    keyVerdicts.set(pubkey, problem);
  }
  return problem === null ? null : `public key is refused (${problem}): spec/PROTOCOL.md section 2 accepts only the canonical encoding of a point not of small order`;
}

// KeyObjects for accepted keys (only those that passed checkPublicKey are ever stored): every signed request is verified against
// its agent's key, and building the object is a DER parse inside OpenSSL that is the same every time. Bounded like keyVerdicts.
const keyObjects = new Map<string, KeyObject>();

/** Parses a base64url raw public key; throws unless it passes checkPublicKey (32 bytes, canonical, not small order). */
export function publicKeyObject(pubkey: string): KeyObject {
  const cached = keyObjects.get(pubkey);
  if (cached !== undefined) return cached;
  const raw = fromBase64url(pubkey);
  if (raw.length !== 32) throw new Error(`public key must be 32 bytes, got ${raw.length}`);
  const problem = checkPublicKey(pubkey);
  if (problem !== null) throw new Error(problem);
  const key = createPublicKey({ key: Buffer.concat([SPKI_PREFIX, raw]), format: "der", type: "spki" });
  if (keyObjects.size >= KEY_CACHE_MAX) keyObjects.clear();
  keyObjects.set(pubkey, key);
  return key;
}

/** PKCS8 PEM round trip, for keeping keys on disk. */
export function privateKeyFromPem(pem: string): KeyObject {
  return createPrivateKey(pem);
}

function idFrom(prefix: string, pubkey: string): string {
  const raw = fromBase64url(pubkey);
  if (raw.length !== 32) throw new Error(`public key must be 32 bytes, got ${raw.length}`);
  return prefix + sha256Hex(raw).slice(0, 20);
}

export function agentId(pubkey: string): string {
  return idFrom("agt_", pubkey);
}

export function operatorKeyId(pubkey: string): string {
  return idFrom("op_", pubkey);
}

/** Ed25519 signature over the given bytes, base64url. */
export function signBytes(privateKey: KeyObject, data: Uint8Array): string {
  return toBase64url(sign(null, data, privateKey));
}

/** False for any malformed or refused key (checkPublicKey) or malformed signature; never throws. */
export function verifyBytes(pubkey: string, data: Uint8Array, sig: string): boolean {
  try {
    const s = fromBase64url(sig);
    if (s.length !== 64) return false;
    return verify(null, data, publicKeyObject(pubkey), s);
  } catch {
    return false;
  }
}
