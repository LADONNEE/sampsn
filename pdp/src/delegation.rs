//! Delegation: an agent hires another agent, and what the hired agent does stays tied to it.
//!
//! 1. Agent A asks to hire agent B: an action with verb `delegate`, resource type `agent` and
//!    resource id `B`. Policies decide it like any action, so an allow-list of who may hire whom
//!    is an ordinary rule.
//! 2. When the answer is allow, the engine signs a grant for B: `Decision.delegation_grant.token`
//!    (over the MCP gateway: the `x-action-firewall-delegation` response header).
//! 3. B presents it with every call (`delegation_token`, or the `x-delegation-token` header).
//!    The engine checks it was signed by an engine, is unexpired and names B, then adds
//!    `context.delegation = {origin, chain, depth}`. B may hire C the same way; C's grant then
//!    carries the chain A, B. A grant cannot go deeper than `PDP_DELEGATION_MAX_DEPTH`, and an
//!    agent cannot appear twice in a chain.
//!
//! `PDP_DELEGATION_MODE` decides what limits a delegate:
//!
//! - `nested` (default): each of B's actions is also checked as if every agent up the chain had
//!   done it, with that agent's rules and running totals, and counts in their totals. A's daily
//!   budget covers what A spent itself plus what B and C spent for it. The strictest answer wins.
//! - `own`: B is limited by its own rules and totals only.
//!
//! Token: `d1.<base64url(payload json)>.<base64url(Ed25519 signature over "d1.<payload>")>`,
//! payload `{"grant_id","to","chain","exp"}`. Replicas share the key, `PDP_DELEGATION_KEY`
//! (a seed from `pdp keygen`); `PDP_DELEGATION_PUBLIC_KEYS` adds keys that are still accepted
//! (rotation).

use crate::model::{ActionRequest, Delegated, DelegationGrant, Outcome};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine as _};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Every agent up the chain checks and counts the delegate's actions.
    Nested,
    /// Only the acting agent's rules and totals.
    Own,
}

impl Mode {
    pub fn label(self) -> &'static str {
        match self {
            Mode::Nested => "nested",
            Mode::Own => "own",
        }
    }
}

pub struct Delegation {
    key: SigningKey,
    accepted: Vec<VerifyingKey>,
    pub mode: Mode,
    pub max_depth: usize,
    pub ttl_secs: u64,
}

#[derive(Serialize, Deserialize)]
struct Payload {
    grant_id: String,
    to: String,
    chain: Vec<String>,
    exp: u64,
}

/// A verified grant: who the presenting agent works for.
#[derive(Debug, Clone, PartialEq)]
pub struct Verified {
    /// From the agent that started it to the one that hired the presenting agent.
    pub chain: Vec<String>,
    pub grant_id: String,
}

/// Agent id without a `@version` suffix: what grants and totals are keyed by.
pub fn agent_key(id: &str) -> &str {
    id.split('@').next().unwrap_or(id)
}

/// Whether this request asks to hire another agent.
pub fn is_hire(req: &ActionRequest) -> bool {
    req.action.verb == "delegate" && req.resource.kind == "agent" && req.resource.id.is_some()
}

impl Delegation {
    pub fn new(key: SigningKey, extra: Vec<VerifyingKey>, mode: Mode, max_depth: usize, ttl_secs: u64) -> Self {
        let mut accepted = vec![key.verifying_key()];
        accepted.extend(extra);
        Self {
            key,
            accepted,
            mode,
            max_depth,
            ttl_secs,
        }
    }

    /// From `PDP_DELEGATION_*`; `None` when `PDP_DELEGATION_KEY` is not set (delegation off:
    /// requests that carry a delegation token are refused).
    pub fn from_env() -> anyhow::Result<Option<Self>> {
        let Ok(seed) = std::env::var("PDP_DELEGATION_KEY") else {
            return Ok(None);
        };
        let key = crate::audit::signing_key_from_b64(&seed)?;
        let mut extra = Vec::new();
        for k in std::env::var("PDP_DELEGATION_PUBLIC_KEYS")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|k| !k.is_empty())
        {
            let bytes: [u8; 32] = B64
                .decode(k)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("PDP_DELEGATION_PUBLIC_KEYS: keys are 32 bytes"))?;
            extra.push(VerifyingKey::from_bytes(&bytes)?);
        }
        let mode = match std::env::var("PDP_DELEGATION_MODE").as_deref() {
            Err(_) | Ok("nested") => Mode::Nested,
            Ok("own") => Mode::Own,
            Ok(other) => anyhow::bail!("PDP_DELEGATION_MODE={other}: use nested or own"),
        };
        let num = |name: &str, default: u64| -> anyhow::Result<u64> {
            std::env::var(name)
                .ok()
                .map(|v| v.parse().map_err(|_| anyhow::anyhow!("{name}: not a number")))
                .transpose()
                .map(|v| v.unwrap_or(default))
        };
        let max_depth = num("PDP_DELEGATION_MAX_DEPTH", 3)? as usize;
        anyhow::ensure!((1..=10).contains(&max_depth), "PDP_DELEGATION_MAX_DEPTH: 1 to 10");
        let ttl = num("PDP_DELEGATION_TTL_SECS", 3600)?;
        anyhow::ensure!((60..=86_400).contains(&ttl), "PDP_DELEGATION_TTL_SECS: 60 to 86400");
        Ok(Some(Self::new(key, extra, mode, max_depth, ttl)))
    }

    /// Check a presented token for the agent `agent_id` at `now_unix`.
    pub fn verify(&self, token: &str, agent_id: &str, now_unix: u64) -> Result<Verified, String> {
        let mut parts = token.splitn(3, '.');
        let (Some("d1"), Some(payload_b64), Some(sig_b64)) = (parts.next(), parts.next(), parts.next()) else {
            return Err("malformed delegation token".into());
        };
        let sig: [u8; 64] = B64
            .decode(sig_b64)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or("malformed delegation signature")?;
        let sig = Signature::from_bytes(&sig);
        let signed = format!("d1.{payload_b64}");
        if !self.accepted.iter().any(|k| k.verify(signed.as_bytes(), &sig).is_ok()) {
            return Err("delegation signature does not verify".into());
        }
        let p: Payload = B64
            .decode(payload_b64)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .ok_or("malformed delegation payload")?;
        if p.exp < now_unix {
            return Err("delegation expired".into());
        }
        if p.to != agent_key(agent_id) {
            return Err(format!(
                "delegation was granted to {}, not {}",
                p.to,
                agent_key(agent_id)
            ));
        }
        if p.chain.is_empty() || p.chain.len() > self.max_depth {
            return Err("delegation chain is empty or deeper than allowed".into());
        }
        Ok(Verified {
            chain: p.chain,
            grant_id: p.grant_id,
        })
    }

    /// What a delegated request records: who it was done for and whose totals it counts in.
    pub fn delegated(&self, v: &Verified) -> Delegated {
        Delegated {
            origin: v.chain[0].clone(),
            chain: v.chain.clone(),
            grant_id: v.grant_id.clone(),
            counts_for: match self.mode {
                Mode::Nested => v.chain.clone(),
                Mode::Own => Vec::new(),
            },
        }
    }

    /// Sign a grant for an allowed hire. `Err(reason)` when the chain would be too deep or loop.
    pub fn grant(
        &self,
        req: &ActionRequest,
        chain_so_far: &[String],
        now_unix: u64,
    ) -> Result<DelegationGrant, &'static str> {
        let hirer = agent_key(&req.actor.agent.id).to_owned();
        let to = agent_key(req.resource.id.as_deref().unwrap_or("")).to_owned();
        let mut chain = chain_so_far.to_vec();
        chain.push(hirer);
        if to.is_empty() || chain.contains(&to) {
            return Err("delegation-loop");
        }
        if chain.len() > self.max_depth {
            return Err("delegation-too-deep");
        }
        let exp = now_unix + self.ttl_secs;
        let payload = Payload {
            grant_id: req.request_id.clone(),
            to: to.clone(),
            chain,
            exp,
        };
        let body = B64.encode(serde_json::to_vec(&payload).expect("serializable"));
        let signed = format!("d1.{body}");
        let sig = self.key.sign(signed.as_bytes());
        Ok(DelegationGrant {
            token: format!("{signed}.{}", B64.encode(sig.to_bytes())),
            to,
            expires_at: exp,
        })
    }
}

/// The most restrictive of two outcomes: deny over approval over allow.
pub fn stricter(a: Outcome, b: Outcome) -> Outcome {
    let rank = |o| match o {
        Outcome::Allow => 0,
        Outcome::RequireApproval => 1,
        Outcome::Deny => 2,
    };
    if rank(b) > rank(a) {
        b
    } else {
        a
    }
}
