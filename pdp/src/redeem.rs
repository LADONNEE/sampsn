//! Single-use approvals. When an approval token leads to `allow`, the engine redeems the approval
//! at the approvals service before answering. The service marks it used; a second redeem fails,
//! so the same approval cannot run the action twice, on any engine replica.
//!
//! Fails closed: if the approvals service cannot be reached, the action is denied.
//! Configured with `PDP_APPROVALS_URL` and `PDP_APPROVALS_REDEEM_TOKEN`; without them approval
//! tokens stay reusable until they expire (the engine logs a warning at start).

use crate::model::{Decision, Outcome};
use serde_json::json;
use std::time::Duration;
use tracing::Instrument;

pub struct Redeemer {
    http: reqwest::Client,
    base: String,
    token: String,
}

impl Redeemer {
    pub fn new(base: &str, token: &str) -> anyhow::Result<Self> {
        Ok(Self {
            http: reqwest::Client::builder().timeout(Duration::from_secs(2)).build()?,
            base: base.trim_end_matches('/').to_owned(),
            token: token.to_owned(),
        })
    }

    pub fn from_env() -> anyhow::Result<Option<Self>> {
        match (
            std::env::var("PDP_APPROVALS_URL"),
            std::env::var("PDP_APPROVALS_REDEEM_TOKEN"),
        ) {
            (Ok(url), Ok(tok)) if !url.is_empty() && !tok.is_empty() => Ok(Some(Self::new(&url, &tok)?)),
            (Ok(url), _) if !url.is_empty() => anyhow::bail!("PDP_APPROVALS_URL needs PDP_APPROVALS_REDEEM_TOKEN"),
            _ => Ok(None),
        }
    }

    /// Redeem the approval behind an `allow`, turning the decision into a deny if that fails.
    pub async fn finalize(&self, mut d: Decision, fingerprint: &str) -> Decision {
        if d.outcome != Outcome::Allow {
            return d;
        }
        let Some(by) = d.approved_by.clone() else {
            return d;
        };
        let url = format!("{}/v0/approvals/{}/redeem", self.base, by.approval_id);
        let span = tracing::info_span!("action_firewall.redeem_approval", approval_id = %by.approval_id);
        // Carry the trace to the approvals service, so its span joins the decision's trace.
        let trace_headers = crate::otel::inject(&span);
        let mut req = self.http.post(url);
        for (k, v) in trace_headers {
            req = req.header(k, v);
        }
        let res = req
            .bearer_auth(&self.token)
            .json(&json!({ "fingerprint": fingerprint, "request_id": d.request_id }))
            .send()
            .instrument(span)
            .await;
        let (reason, detail) = match res {
            Ok(r) if r.status().is_success() => {
                crate::otel::redeemed("used");
                return d;
            }
            Ok(r) if r.status() == reqwest::StatusCode::CONFLICT => {
                let body = r.text().await.unwrap_or_default();
                ("approval-already-used", body)
            }
            Ok(r) => ("approval-service-error", format!("redeem answered {}", r.status())),
            Err(e) => ("approval-service-unavailable", e.to_string()),
        };
        crate::otel::redeemed(reason);
        tracing::warn!(target: "decision", request_id = %d.request_id, approval_id = %by.approval_id, reason, %detail, "approval not redeemed: deny");
        d.outcome = Outcome::Deny;
        d.reasons = vec![reason.to_owned()];
        d.errors.push(detail);
        d.obligations.clear();
        d.delegation_grant = None;
        d
    }
}

/// Apply the redeemer if there is one.
pub async fn finalize(r: Option<&Redeemer>, d: Decision, req: &crate::model::ActionRequest) -> Decision {
    match r {
        Some(r) if d.approved_by.is_some() => r.finalize(d, &crate::approval::fingerprint(req)).await,
        _ => d,
    }
}
