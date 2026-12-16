//! Signed approval tokens.
//!
//! The approvals service signs a token with Ed25519 when a human approves. The token is bound to
//! one exact action through a fingerprint of who, what, which object and how much, so an approval
//! for EUR 184,000 on order 4500012345 cannot be reused for another order, a larger amount or
//! different business attributes (for example a 25% discount approval does not cover 35%).
//!
//! Format: `v1.<base64url(payload json)>.<base64url(signature over "v1.<payload>")>`
//! Payload: `{"approval_id","approver","group","fingerprint","exp"}` (exp = unix seconds).

use crate::model::ActionRequest;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine as _};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedApproval {
    pub approval_id: String,
    pub approver: String,
    pub group: String,
}

#[derive(Deserialize)]
struct Payload {
    approval_id: String,
    approver: String,
    group: String,
    fingerprint: String,
    exp: u64,
}

/// Hex SHA-256 over the fields an approval is bound to: agent, user, action, object, amount and
/// every connector-supplied attribute (sorted keys).
pub fn fingerprint(req: &ActionRequest) -> String {
    let attributes = serde_json::to_string(&req.attributes).unwrap_or_default();
    let amount = req
        .amount
        .as_ref()
        .map(|a| {
            // Whole cents keep the format they always had, so pending approvals stay valid; a
            // finer amount (0.015 USDC) is bound to the micro-unit so 0.015 and 0.02 differ.
            if a.micro() % 10_000 == 0 {
                format!("{}{}", a.minor(), a.currency)
            } else {
                format!("{}u{}", a.micro(), a.currency)
            }
        })
        .unwrap_or_default();
    let canonical = [
        req.actor.agent.id.as_str(),
        req.actor.on_behalf_of.as_ref().map(|p| p.id.as_str()).unwrap_or(""),
        req.action.name.as_str(),
        req.resource.system.as_str(),
        req.resource.kind.as_str(),
        req.resource.id.as_deref().unwrap_or(""),
        amount.as_str(),
        attributes.as_str(),
    ]
    .join("\u{1f}");
    Sha256::digest(canonical.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[derive(Default, Clone)]
pub struct ApprovalVerifier {
    keys: Vec<VerifyingKey>,
}

impl ApprovalVerifier {
    /// Comma-separated base64url raw Ed25519 public keys (32 bytes each).
    pub fn from_b64_list(list: &str) -> anyhow::Result<Self> {
        let mut keys = vec![];
        for k in list.split(',').map(str::trim).filter(|k| !k.is_empty()) {
            let bytes: [u8; 32] = B64
                .decode(k)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("approval public key must be 32 bytes"))?;
            keys.push(VerifyingKey::from_bytes(&bytes)?);
        }
        Ok(Self { keys })
    }

    pub fn is_configured(&self) -> bool {
        !self.keys.is_empty()
    }

    pub fn verify(&self, token: &str, req: &ActionRequest, now_unix: u64) -> Result<VerifiedApproval, String> {
        if self.keys.is_empty() {
            return Err("no approval keys configured".into());
        }
        let mut parts = token.splitn(3, '.');
        let (Some("v1"), Some(payload_b64), Some(sig_b64)) = (parts.next(), parts.next(), parts.next()) else {
            return Err("malformed approval token".into());
        };
        let sig_bytes: [u8; 64] = B64
            .decode(sig_b64)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or("malformed signature")?;
        let sig = Signature::from_bytes(&sig_bytes);
        let signed = format!("v1.{payload_b64}");
        if !self.keys.iter().any(|k| k.verify(signed.as_bytes(), &sig).is_ok()) {
            return Err("approval signature does not verify".into());
        }
        let payload: Payload = B64
            .decode(payload_b64)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .ok_or("malformed approval payload")?;
        if payload.exp < now_unix {
            return Err("approval expired".into());
        }
        if payload.fingerprint != fingerprint(req) {
            return Err("approval was granted for a different action".into());
        }
        Ok(VerifiedApproval {
            approval_id: payload.approval_id,
            approver: payload.approver,
            group: payload.group,
        })
    }
}
