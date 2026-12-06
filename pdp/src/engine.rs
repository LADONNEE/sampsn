//! Cedar evaluation and the mapping from Cedar's allow/deny to allow/deny/require_approval.
//!
//! Policy annotations the engine understands:
//! - `@id("...")`            stable name reported in `Decision.reasons`
//! - `@approval("group")`    on a `forbid`: a match means "needs approval by group", not "deny"
//! - `@approval_sla_minutes("240")`, `@approval_message("...")`
//! - `@obligation("attach_change_id")` on a `permit`: added to `Decision.obligations` when it applies
//!
//! Fail closed: any evaluation error (for example a policy reading a missing attribute)
//! turns the decision into `deny`, because Cedar would otherwise skip the erroring policy.

use crate::approval::{fingerprint, ApprovalVerifier, VerifiedApproval};
use crate::identity::VerifiedAgent;
use crate::model::{ActionRequest, Approval, ApprovedBy, Decision, Obligation, Outcome, SPEC_VERSION};
use anyhow::{Context as _, Result};
use cedar_policy::{Authorizer, Context, Entities, EntityId, EntityTypeName, EntityUid, PolicyId, PolicySet, Request};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, path::Path, str::FromStr};

#[derive(Debug, Clone)]
struct PolicyMeta {
    label: String,
    approval: Option<Approval>,
    obligation: Option<String>,
}

pub struct Engine {
    policies: PolicySet,
    authorizer: Authorizer,
    entities: Entities,
    meta: HashMap<PolicyId, PolicyMeta>,
    version: String,
    approvals: ApprovalVerifier,
    agent_type: EntityTypeName,
    action_type: EntityTypeName,
    resource_type: EntityTypeName,
    totals: std::sync::Arc<crate::totals::Totals>,
    shared_totals: Option<std::sync::Arc<dyn crate::totals::SharedTotals>>,
}

impl Engine {
    /// Load every `*.cedar` file in `dir` (sorted by name).
    pub fn from_dir(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref();
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .with_context(|| format!("reading policy dir {}", dir.display()))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "cedar"))
            .collect();
        files.sort();
        anyhow::ensure!(!files.is_empty(), "no .cedar files in {}", dir.display());
        let mut src = String::new();
        for f in files {
            src.push_str(&std::fs::read_to_string(&f).with_context(|| format!("reading {}", f.display()))?);
            src.push('\n');
        }
        Self::from_src(&src)
    }

    pub fn from_src(src: &str) -> Result<Self> {
        let policies = PolicySet::from_str(src).map_err(|e| anyhow::anyhow!("policy parse error: {e}"))?;
        let mut meta = HashMap::new();
        for p in policies.policies() {
            let label = p
                .annotation("id")
                .map(str::to_owned)
                .unwrap_or_else(|| p.id().to_string());
            let approval = p.annotation("approval").map(|group| Approval {
                approver_group: group.to_owned(),
                fingerprint: None,
                sla_minutes: p.annotation("approval_sla_minutes").and_then(|s| s.parse().ok()),
                message: p.annotation("approval_message").map(str::to_owned),
            });
            let obligation = p.annotation("obligation").map(str::to_owned);
            meta.insert(
                p.id().clone(),
                PolicyMeta {
                    label,
                    approval,
                    obligation,
                },
            );
        }
        let digest = Sha256::digest(src.as_bytes());
        let version = digest.iter().take(6).map(|b| format!("{b:02x}")).collect::<String>();
        Ok(Self {
            policies,
            authorizer: Authorizer::new(),
            entities: Entities::empty(),
            meta,
            version: format!("sha256:{version}"),
            approvals: ApprovalVerifier::default(),
            agent_type: EntityTypeName::from_str("Agent").expect("valid type"),
            action_type: EntityTypeName::from_str("Action").expect("valid type"),
            resource_type: EntityTypeName::from_str("Resource").expect("valid type"),
            totals: std::sync::Arc::new(crate::totals::Totals::new(200_000)),
            shared_totals: None,
        })
    }

    /// Trust approval tokens signed by these keys.
    pub fn with_approvals(mut self, verifier: ApprovalVerifier) -> Self {
        self.approvals = verifier;
        self
    }

    /// Use this running-totals store (see `totals.rs`).
    pub fn with_totals(mut self, totals: std::sync::Arc<crate::totals::Totals>) -> Self {
        self.totals = totals;
        self
    }

    pub fn totals(&self) -> &crate::totals::Totals {
        &self.totals
    }

    /// Keep running totals in a backend shared by every replica (Enterprise: Postgres).
    pub fn with_shared_totals(mut self, pg: std::sync::Arc<dyn crate::totals::SharedTotals>) -> Self {
        self.shared_totals = Some(pg);
        self
    }

    /// Decide with whichever running-totals backend is configured.
    pub async fn decide_async(&self, req: &ActionRequest, identity: Option<&VerifiedAgent>) -> Decision {
        match &self.shared_totals {
            Some(pg) if crate::totals::tracked(req) => pg.decide(self, req, identity).await,
            _ => self.decide_with(req, identity),
        }
    }

    /// After the final answer: count the write if it goes ahead, drop its reservation if not.
    pub async fn settle_totals(&self, req: &ActionRequest, went_ahead: bool) {
        if !crate::totals::tracked(req) {
            return;
        }
        match &self.shared_totals {
            Some(pg) => {
                let r = if went_ahead {
                    pg.ensure(req).await
                } else {
                    pg.release(&req.request_id).await
                };
                if let Err(e) = r {
                    tracing::error!(target: "decision", request_id = %req.request_id, error = %e, "running totals not updated");
                }
            }
            None if went_ahead => self.totals.ensure(req, crate::totals::now_ms()),
            None => self.totals.release(&req.request_id),
        }
    }

    /// The system refused the change: it no longer counts.
    pub async fn release_totals(&self, request_id: &str) {
        match &self.shared_totals {
            Some(pg) => {
                if let Err(e) = pg.release(request_id).await {
                    tracing::error!(target: "decision", %request_id, error = %e, "running totals not released");
                }
            }
            None => self.totals.release(request_id),
        }
    }

    /// For `/healthz`.
    pub async fn totals_status(&self) -> Value {
        match &self.shared_totals {
            Some(pg) => match pg.len().await {
                Ok(n) => json!({ "backend": pg.backend(), "entries": n }),
                Err(e) => json!({ "backend": pg.backend(), "error": e.to_string() }),
            },
            None => json!({ "backend": "memory", "entries": self.totals.len() }),
        }
    }

    /// Evaluate with a `context.totals` record supplied by the caller (shared backends).
    pub fn evaluate_with_totals(
        &self,
        req: &ActionRequest,
        identity: Option<&VerifiedAgent>,
        totals: Value,
    ) -> Decision {
        self.evaluate(req, identity, Some(totals))
    }

    pub fn policy_version(&self) -> &str {
        &self.version
    }

    pub fn policy_count(&self) -> usize {
        self.meta.len()
    }

    pub fn decide(&self, req: &ActionRequest) -> Decision {
        self.decide_with(req, None)
    }

    /// A deny that never reached the policies (e.g. an unauthenticated caller).
    pub fn refuse(&self, req: &ActionRequest, reason: &str, detail: String) -> Decision {
        Decision {
            spec_version: SPEC_VERSION.to_owned(),
            request_id: req.request_id.clone(),
            outcome: Outcome::Deny,
            policy_version: self.version.clone(),
            reasons: vec![reason.to_owned()],
            approval: None,
            obligations: vec![],
            errors: vec![detail],
            approved_by: None,
            shadow: None,
        }
    }

    /// Decide with a verified agent identity (see `identity.rs`); policies see it as
    /// `context.agent.verified` and `context.agent.spiffe_id`.
    ///
    /// Writes also see `context.totals` (see `totals.rs`); an allowed write is counted in the
    /// running totals under the same lock, so concurrent calls cannot both slip under a cap.
    pub fn decide_with(&self, req: &ActionRequest, identity: Option<&VerifiedAgent>) -> Decision {
        if !crate::totals::tracked(req) {
            return self.evaluate(req, identity, None);
        }
        let mut guard = self.totals.lock(req, crate::totals::now_ms());
        let ctx = guard.context(req);
        let mut d = self.evaluate(req, identity, Some(ctx));
        if d.outcome == Outcome::Allow {
            if let Err(e) = guard.reserve(req) {
                d.outcome = Outcome::Deny;
                d.reasons = vec!["running-totals-full".into()];
                d.errors.push(e);
                d.obligations.clear();
            }
        }
        d
    }

    fn evaluate(&self, req: &ActionRequest, identity: Option<&VerifiedAgent>, totals: Option<Value>) -> Decision {
        let mut d = Decision {
            spec_version: SPEC_VERSION.to_owned(),
            request_id: req.request_id.clone(),
            outcome: Outcome::Deny,
            policy_version: self.version.clone(),
            reasons: vec![],
            approval: None,
            obligations: vec![],
            errors: vec![],
            approved_by: None,
            shadow: None,
        };

        let approval = match req.approval_token.as_deref() {
            None => None,
            Some(token) => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                match self.approvals.verify(token, req, now) {
                    Ok(a) => Some(a),
                    Err(e) => {
                        d.reasons.push("invalid-approval-token".into());
                        d.errors.push(e);
                        return d;
                    }
                }
            }
        };
        d.approved_by = approval.as_ref().map(|a| ApprovedBy {
            approval_id: a.approval_id.clone(),
            approver: a.approver.clone(),
            group: a.group.clone(),
        });

        let request = match self.cedar_request(req, approval.as_ref(), identity, totals) {
            Ok(r) => r,
            Err(e) => {
                d.reasons.push("invalid-request".into());
                d.errors.push(e.to_string());
                return d;
            }
        };

        let resp = self.authorizer.is_authorized(&request, &self.policies, &self.entities);
        let errors: Vec<String> = resp.diagnostics().errors().map(|e| e.to_string()).collect();
        let matched: Vec<&PolicyMeta> = resp.diagnostics().reason().filter_map(|id| self.meta.get(id)).collect();

        if !errors.is_empty() {
            d.reasons.push("evaluation-error".into());
            d.errors = errors;
            return d;
        }

        match resp.decision() {
            cedar_policy::Decision::Allow => {
                d.outcome = Outcome::Allow;
                for m in &matched {
                    d.reasons.push(m.label.clone());
                    if let Some(o) = &m.obligation {
                        d.obligations.push(Obligation {
                            kind: o.clone(),
                            target: None,
                        });
                    }
                }
            }
            cedar_policy::Decision::Deny if matched.is_empty() => {
                d.reasons.push("default-deny".into());
            }
            cedar_policy::Decision::Deny => {
                let hard: Vec<_> = matched.iter().filter(|m| m.approval.is_none()).collect();
                if hard.is_empty() {
                    d.outcome = Outcome::RequireApproval;
                    d.reasons = matched.iter().map(|m| m.label.clone()).collect();
                    d.approval = matched.first().and_then(|m| m.approval.clone()).map(|mut a| {
                        a.fingerprint = Some(fingerprint(req));
                        a
                    });
                } else {
                    d.reasons = hard.iter().map(|m| m.label.clone()).collect();
                }
            }
        }
        d
    }

    fn cedar_request(
        &self,
        req: &ActionRequest,
        approval: Option<&VerifiedApproval>,
        identity: Option<&VerifiedAgent>,
        totals: Option<Value>,
    ) -> Result<Request> {
        let principal = EntityUid::from_type_name_and_id(self.agent_type.clone(), EntityId::new(&req.actor.agent.id));
        let action = EntityUid::from_type_name_and_id(self.action_type.clone(), EntityId::new(&req.action.name));
        let res_id = format!(
            "{}/{}/{}",
            req.resource.system,
            req.resource.kind,
            req.resource.id.as_deref().unwrap_or("")
        );
        let resource = EntityUid::from_type_name_and_id(self.resource_type.clone(), EntityId::new(res_id));
        let mut ctx = cedar_context_with(req, approval, identity);
        if let Some(t) = totals {
            ctx["totals"] = t;
        }
        let context = Context::from_json_value(ctx, None).map_err(|e| anyhow::anyhow!("context: {e}"))?;
        Request::new(principal, action, resource, context, None).map_err(|e| anyhow::anyhow!("request: {e}"))
    }
}

/// Build the Cedar `context` record. Cedar has no floats, so:
/// `amount` = whole units (truncated), `amount_minor` = value x 100 rounded;
/// non-integer attribute numbers become strings.
pub fn cedar_context(req: &ActionRequest, approval: Option<&VerifiedApproval>) -> Value {
    cedar_context_with(req, approval, None)
}

pub fn cedar_context_with(
    req: &ActionRequest,
    approval: Option<&VerifiedApproval>,
    identity: Option<&VerifiedAgent>,
) -> Value {
    let mut c = Map::new();
    c.insert("verb".into(), json!(req.action.verb));
    c.insert("action".into(), json!(req.action.name));
    if let Some(t) = &req.action.tool {
        c.insert("tool".into(), json!(t));
    }
    c.insert("system".into(), json!(req.resource.system));
    c.insert("resource_type".into(), json!(req.resource.kind));
    if let Some(id) = &req.resource.id {
        c.insert("resource_id".into(), json!(id));
    }
    if let Some(a) = &req.amount {
        c.insert("amount".into(), json!(a.value.trunc() as i64));
        c.insert("amount_minor".into(), json!((a.value * 100.0).round() as i64));
        c.insert("currency".into(), json!(a.currency));
    }
    if let Some(j) = req.justification.as_deref().filter(|j| !j.trim().is_empty()) {
        c.insert("justification".into(), json!(j));
    }
    // Only a verified, unexpired token bound to this exact action counts as approved.
    c.insert("approved".into(), json!(approval.is_some()));
    if let Some(a) = approval {
        c.insert("approver".into(), json!(a.approver));
        c.insert("approval_group".into(), json!(a.group));
    }

    let mut agent = Map::new();
    agent.insert("id".into(), json!(req.actor.agent.id));
    if let Some(m) = &req.actor.agent.model {
        agent.insert("model".into(), json!(m));
    }
    // Only true when the agent was proven by a certificate, never from the request body.
    agent.insert("verified".into(), json!(identity.is_some()));
    if let Some(v) = identity {
        agent.insert("spiffe_id".into(), json!(v.spiffe_id));
    }
    c.insert("agent".into(), Value::Object(agent));

    if let Some(p) = &req.actor.on_behalf_of {
        let mut u = Map::new();
        u.insert("id".into(), json!(p.id));
        u.insert("roles".into(), json!(p.roles));
        if let Some(dep) = &p.department {
            u.insert("department".into(), json!(dep));
        }
        c.insert("on_behalf_of".into(), Value::Object(u));
    }

    let attrs: Map<String, Value> = req
        .attributes
        .iter()
        .filter_map(|(k, v)| {
            let v = match v {
                Value::Number(n) if n.is_i64() => v.clone(),
                Value::Number(n) => json!(n.to_string()),
                Value::String(_) | Value::Bool(_) => v.clone(),
                _ => return None,
            };
            Some((k.clone(), v))
        })
        .collect();
    c.insert("attributes".into(), Value::Object(attrs));

    if let Some(env) = req.context.as_ref().and_then(|x| x.environment.as_ref()) {
        c.insert("environment".into(), json!(env));
    }
    Value::Object(c)
}
