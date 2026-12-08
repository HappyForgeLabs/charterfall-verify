// The operator signer: whatever holds the operator private key (a local key or AWS KMS) behind one async call.
// Spec: spec/PROTOCOL.md section 2 (Ed25519 over the 32 raw bytes of an entry hash).

import { createPublicKey, sign, type KeyObject } from "node:crypto";
import { rawPublicKey } from "./identity.ts";

export interface OperatorSigner {
  /** base64url of the raw 32 byte operator public key, the one the ledger publishes */
  readonly pubkey: string;
  /** Pure Ed25519 (RFC 8032) over exactly these bytes; resolves to the raw 64 byte signature. */
  sign(message: Uint8Array): Promise<Uint8Array>;
  /** Where the key is configured, for the refusal message when a ledger was made with another key. */
  readonly configHint: string;
}

const cache = new WeakMap<KeyObject, OperatorSigner>();

/** Today's behaviour: a PKCS8 PEM key from AW_OPERATOR_KEY_FILE, or the ephemeral dev key. */
export function localSigner(privateKey: KeyObject): OperatorSigner {
  let s = cache.get(privateKey);
  if (!s) {
    s = {
      pubkey: rawPublicKey(createPublicKey(privateKey)),
      configHint: "AW_OPERATOR_KEY_FILE",
      sign: async (message) => new Uint8Array(sign(null, message, privateKey)),
    };
    cache.set(privateKey, s);
  }
  return s;
}
