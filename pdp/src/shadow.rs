//! Shadow mode: evaluate and record every action as usual, but let it through.
//!
//! Used for a pilot: the engine sits in the real path for a few weeks, the audit log shows what
//! it *would* have blocked or sent for approval, and the customer tunes policies before switching
//! enforcement on. Nothing about policy evaluation changes; only the answer to the caller does.
//!
//! - `PDP_MODE=shadow` shadows every system; `PDP_MODE=enforce` (default) enforces.
//! - `PDP_SHADOW_SYSTEMS=salesforce,s4hana` shadows only those systems, whatever `PDP_MODE` says,
//!   so a new system can run in shadow next to one already enforced.
//!
//! In shadow the caller gets `outcome: allow` with `shadow: {would_be, reasons}`; the audit log
//! records the real decision with `"mode": "shadow"`. `pdp audit-report` counts what would have
//! been blocked. Malformed requests and unauthenticated callers are still refused: shadow mode
//! is about policy, not about letting unknown workloads in.

use crate::model::{ActionRequest, Decision, Outcome, ShadowInfo};
use std::collections::BTreeSet;

/// Refusals that stay enforced in shadow mode: the caller itself is not trusted.
pub const NEVER_SHADOWED: &[&str] = &["caller-not-authenticated"];

#[derive(Debug, Clone, Default)]
pub struct Mode {
    /// Every system is shadowed.
    pub all: bool,
    /// Systems shadowed even when `all` is false.
    pub systems: BTreeSet<String>,
}

impl Mode {
    pub fn enforce() -> Self {
        Self::default()
    }

    pub fn shadow_all() -> Self {
        Self {
            all: true,
            systems: BTreeSet::new(),
        }
    }

    pub fn parse(mode: &str, systems: &str) -> anyhow::Result<Self> {
        let all = match mode.trim() {
            "" | "enforce" => false,
            "shadow" => true,
            other => anyhow::bail!("PDP_MODE must be enforce or shadow, not {other:?}"),
        };
        let systems = systems
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        Ok(Self { all, systems })
    }

    pub fn from_env() -> anyhow::Result<Self> {
        Self::parse(
            &std::env::var("PDP_MODE").unwrap_or_default(),
            &std::env::var("PDP_SHADOW_SYSTEMS").unwrap_or_default(),
        )
    }

    pub fn is_shadow(&self, req: &ActionRequest) -> bool {
        self.all || self.systems.contains(&req.resource.system)
    }

    /// `"enforce"`, `"shadow"` or `"mixed"` (some systems shadowed), for health and logs.
    pub fn label(&self) -> &'static str {
        if self.all {
            "shadow"
        } else if self.systems.is_empty() {
            "enforce"
        } else {
            "mixed"
        }
    }

    /// The decision to return to the caller. The real decision `d` is what gets recorded.
    pub fn answer(&self, req: &ActionRequest, d: &Decision) -> Decision {
        if !self.is_shadow(req) || d.reasons.iter().any(|r| NEVER_SHADOWED.contains(&r.as_str())) {
            return d.clone();
        }
        let mut out = d.clone();
        out.shadow = Some(ShadowInfo {
            would_be: d.outcome,
            reasons: d.reasons.clone(),
        });
        if d.outcome != Outcome::Allow {
            out.outcome = Outcome::Allow;
            out.reasons = vec!["shadow-mode".to_owned()];
            // No approval is opened in shadow: the action already ran.
            out.approval = None;
            out.obligations.clear();
        }
        out
    }
}
