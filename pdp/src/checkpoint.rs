//! Audit checkpoints: verification.
//!
//! The Enterprise edition anchors the audit chain head with an ECDSA P-256 signature made by a
//! cloud key service (AWS KMS, Azure Key Vault / Managed HSM, Google Cloud KMS) and appends it to
//! the log as a `checkpoint` record. Anyone can verify those records with the public key:
//! `pdp audit-verify <log> --checkpoint-key <pem>` works in every edition.
//!
//! Signed message: SHA-256 of `"action-firewall/audit-checkpoint/v1\n{upto_seq}\n{head_hash}"`.
//! Signatures are stored DER-encoded, base64url.

use p256::{
    ecdsa::{signature::hazmat::PrehashVerifier, Signature, VerifyingKey},
    pkcs8::{DecodePublicKey, EncodePublicKey, LineEnding},
};
use sha2::{Digest, Sha256};

pub const DOMAIN: &str = "action-firewall/audit-checkpoint/v1";

pub fn digest(upto_seq: u64, head: &str) -> [u8; 32] {
    Sha256::digest(format!("{DOMAIN}\n{upto_seq}\n{head}").as_bytes()).into()
}

pub fn verifying_key_from_pem(pem: &str) -> anyhow::Result<VerifyingKey> {
    VerifyingKey::from_public_key_pem(pem.trim()).map_err(|e| anyhow::anyhow!("not a P-256 public key PEM: {e}"))
}

/// Verify a checkpoint signature (DER or raw r||s).
pub fn verify(key: &VerifyingKey, upto_seq: u64, head: &str, sig: &[u8]) -> anyhow::Result<()> {
    let sig = Signature::from_der(sig)
        .or_else(|_| Signature::from_slice(sig))
        .map_err(|e| anyhow::anyhow!("signature encoding: {e}"))?;
    key.verify_prehash(&digest(upto_seq, head), &sig)
        .map_err(|e| anyhow::anyhow!("{e}"))
}

pub fn pem(key: &VerifyingKey) -> anyhow::Result<String> {
    key.to_public_key_pem(LineEnding::LF)
        .map_err(|e| anyhow::anyhow!("{e}"))
}
