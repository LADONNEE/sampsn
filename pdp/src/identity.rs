//! Verified agent identity: the extension point and what the engine does with its answer.
//!
//! An [`IdentityResolver`] works out which agent is acting from the connection (certificates),
//! not from what the request says. The Community edition has none: the request's own agent id is
//! used. The Enterprise edition resolves SPIFFE identities over mutual TLS.
//!
//! A request that names a different agent than the verified one is denied
//! (`agent-identity-mismatch`); a version suffix after `@` is ignored for the comparison. Policies see `context.agent.verified` and `context.agent.spiffe_id`.

use crate::{
    engine::Engine,
    model::{ActionRequest, Decision},
    peer::PeerInfo,
};
use serde::Serialize;

pub const FORWARDED_HEADER: &str = "x-agent-spiffe-id";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifiedAgent {
    pub agent_id: String,
    pub spiffe_id: String,
    /// `mtls` (the agent called the engine) or `forwarded` (a trusted caller passed it on).
    pub via: &'static str,
    /// SPIFFE ID of the connection's peer.
    pub caller: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolved {
    Agent(VerifiedAgent),
    /// A trusted caller that did not forward an agent identity (allowed unless `require_agent`).
    Unverified {
        caller: String,
    },
    Reject(String),
}

/// Resolves the acting agent from the connection.
pub trait IdentityResolver: Send + Sync {
    /// May this peer talk to the engine at all?
    fn check_caller(&self, peer: &PeerInfo) -> Result<(), String>;
    /// The verified agent, a trusted caller without one, or a refusal. `forwarded`: an agent
    /// identity a trusted caller verified itself (Envoy `source.principal`, header
    /// [`FORWARDED_HEADER`]).
    fn resolve(&self, peer: &PeerInfo, forwarded: Option<&str>) -> Resolved;
    /// Summary for `/healthz`.
    fn describe(&self) -> serde_json::Value;
}

/// Outcome of reconciling the caller's identity with the request.
pub enum Reconciled {
    /// Go on and evaluate policies, with the verified agent if there is one.
    Evaluate(ActionRequest, Option<VerifiedAgent>),
    /// Refused before policies: the decision is final.
    Refused(ActionRequest, Box<Decision>, Option<VerifiedAgent>),
}

/// Resolve the identity and reconcile it with the request (fills in the agent when the request
/// names none). Every refusal is a normal `deny` decision, so it is logged and audited.
pub fn reconcile(
    engine: &Engine,
    policy: Option<&dyn IdentityResolver>,
    peer: &PeerInfo,
    forwarded: Option<&str>,
    mut req: ActionRequest,
) -> Reconciled {
    let Some(policy) = policy else {
        return Reconciled::Evaluate(req, None);
    };
    match policy.resolve(peer, forwarded) {
        Resolved::Reject(why) => {
            tracing::warn!(target: "identity", reason = %why, peer = ?peer.addr, "caller refused");
            let d = engine.refuse(&req, "caller-not-authenticated", why);
            Reconciled::Refused(req, Box::new(d), None)
        }
        Resolved::Unverified { .. } => Reconciled::Evaluate(req, None),
        Resolved::Agent(v) => {
            let claimed = req.actor.agent.id.as_str();
            if claimed.is_empty() || claimed == "unknown" {
                req.actor.agent.id = v.agent_id.clone();
            } else if !same_agent(claimed, &v.agent_id) {
                let why = format!("request names agent {claimed}, certificate says {}", v.agent_id);
                let d = engine.refuse(&req, "agent-identity-mismatch", why);
                return Reconciled::Refused(req, Box::new(d), Some(v));
            }
            Reconciled::Evaluate(req, Some(v))
        }
    }
}

/// Reconcile and decide with the in-process running totals.
pub fn decide(
    engine: &Engine,
    policy: Option<&dyn IdentityResolver>,
    peer: &PeerInfo,
    forwarded: Option<&str>,
    req: ActionRequest,
) -> (ActionRequest, Decision, Option<VerifiedAgent>) {
    match reconcile(engine, policy, peer, forwarded, req) {
        Reconciled::Refused(r, d, v) => (r, *d, v),
        Reconciled::Evaluate(r, v) => {
            let d = engine.decide_with(&r, v.as_ref());
            (r, d, v)
        }
    }
}

/// Same, using the engine's configured running-totals backend (in process or Postgres).
pub async fn decide_async(
    engine: &Engine,
    policy: Option<&dyn IdentityResolver>,
    peer: &PeerInfo,
    forwarded: Option<&str>,
    req: ActionRequest,
) -> (ActionRequest, Decision, Option<VerifiedAgent>) {
    match reconcile(engine, policy, peer, forwarded, req) {
        Reconciled::Refused(r, d, v) => (r, *d, v),
        Reconciled::Evaluate(r, v) => {
            let d = engine.decide_async(&r, v.as_ref()).await;
            (r, d, v)
        }
    }
}

/// SPIFFE paths cannot hold `@`, so a request may add a version after it:
/// `o2c-assistant@v3` is agent `o2c-assistant`.
fn same_agent(claimed: &str, verified: &str) -> bool {
    claimed == verified || claimed.split_once('@').is_some_and(|(base, _)| base == verified)
}
