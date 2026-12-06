// Ed25519 approval tokens, verified by the Rust engine (pdp/src/approval.rs).
// Format: v1.<base64url(payload)>.<base64url(signature over "v1.<payload>")>

import { createPrivateKey, createPublicKey, sign, type KeyObject } from "node:crypto";

// PKCS#8 DER prefix for a raw 32-byte Ed25519 seed.
const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

export interface Signer {
  publicKey: string; // base64url raw 32 bytes, the value for PDP_APPROVAL_PUBKEYS
  token(payload: TokenPayload): string;
}

export interface TokenPayload {
  approval_id: string;
  approver: string;
  group: string;
  fingerprint: string;
  exp: number; // unix seconds
}

export function signerFromSeed(seedB64url: string): Signer {
  const seed = Buffer.from(seedB64url.trim(), "base64url");
  if (seed.length !== 32) throw new Error("APPROVAL_SIGNING_SEED must be 32 bytes base64url (use `pdp keygen`)");
  const key: KeyObject = createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]),
    format: "der",
    type: "pkcs8",
  });
  const jwk = createPublicKey(key).export({ format: "jwk" });
  return {
    publicKey: String(jwk.x),
    token(payload) {
      const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
      const signed = `v1.${body}`;
      const sig = sign(null, Buffer.from(signed), key).toString("base64url");
      return `${signed}.${sig}`;
    },
  };
}
