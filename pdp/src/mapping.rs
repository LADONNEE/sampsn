//! Generic MCP mapping: turns a JSON-RPC `tools/call` body plus HTTP headers into an
//! [`ActionRequest`] using a declarative config. Connectors (M2) can replace or enrich this,
//! but a config file is enough to put any MCP server behind the engine.
//!
//! ```json
//! {
//!   "system": "sap-s4-sandbox",
//!   "tools": {
//!     "release_credit_block": {
//!       "action": "sales_order.release_credit_block", "verb": "release",
//!       "resource_type": "sales_order", "resource_id": "/sales_order",
//!       "amount": "/amount", "currency": "/currency", "justification": "/reason",
//!       "attributes": { "company_code": "/company_code" }
//!     }
//!   }
//! }
//! ```
//! Values starting with `/` are JSON pointers into the tool arguments.

use crate::model::{Action, ActionRequest, Actor, Agent, Amount, Principal, Resource, SPEC_VERSION};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpMapping {
    /// Value of `resource.system` for every call through this route.
    pub system: String,
    #[serde(default = "default_agent_header")]
    pub agent_header: String,
    #[serde(default = "default_user_header")]
    pub user_header: String,
    #[serde(default = "default_roles_header")]
    pub roles_header: String,
    #[serde(default)]
    pub tools: HashMap<String, ToolMapping>,
    /// The MCP server behind this route, to check its tools against `pins` (see `pins.rs`).
    #[serde(default)]
    pub upstream: Option<crate::pins::Upstream>,
    /// Tool name -> `sha256:<hex>` of its definition, as printed by `pdp pins`.
    #[serde(default)]
    pub pins: BTreeMap<String, String>,
}

fn default_agent_header() -> String {
    "x-agent-id".into()
}
fn default_user_header() -> String {
    "x-on-behalf-of".into()
}
fn default_roles_header() -> String {
    "x-user-roles".into()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolMapping {
    pub action: String,
    #[serde(default = "default_verb")]
    pub verb: String,
    pub resource_type: String,
    #[serde(default)]
    pub resource_id: Option<String>,
    #[serde(default)]
    pub amount: Option<String>,
    /// JSON pointer or a literal ISO currency code such as "EUR".
    #[serde(default)]
    pub currency: Option<String>,
    #[serde(default)]
    pub justification: Option<String>,
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
}

fn default_verb() -> String {
    "execute".into()
}

/// What to do with an MCP message.
#[derive(Debug, PartialEq)]
pub enum Mapped {
    /// Protocol housekeeping (initialize, tools/list, notifications...): no business action.
    Passthrough { method: String },
    /// A tool call to evaluate.
    Action(Box<ActionRequest>),
    /// Malformed or unsupported input: fail closed.
    Reject { reason: String },
}

impl McpMapping {
    pub fn from_json(src: &str) -> anyhow::Result<Self> {
        let m: Self = serde_json::from_str(src)?;
        anyhow::ensure!(
            m.pins.is_empty() || m.upstream.is_some(),
            "mapping has pins but no upstream to check them against"
        );
        for (tool, pin) in &m.pins {
            let hex = pin.strip_prefix("sha256:").unwrap_or("");
            anyhow::ensure!(
                hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()),
                "pin for {tool} is not sha256:<64 hex digits>"
            );
        }
        if let Some(u) = &m.upstream {
            anyhow::ensure!(
                u.url.starts_with("https://")
                    || u.url.starts_with("http://127.0.0.1")
                    || u.url.starts_with("http://localhost"),
                "upstream.url must be https (plain http only to localhost)"
            );
        }
        Ok(m)
    }

    /// The pin checker for this route, if it names an upstream.
    pub fn pins(&self) -> Option<crate::pins::Pins> {
        let up = self.upstream.clone()?;
        Some(crate::pins::Pins::new(&self.system, up, self.pins.clone()))
    }

    /// `headers` keys must be lower-case (as Envoy sends them).
    pub fn map(&self, body: &[u8], headers: &HashMap<String, String>, request_id: &str) -> Mapped {
        let msg: Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                return Mapped::Reject {
                    reason: format!("body is not JSON: {e}"),
                }
            }
        };
        if msg.is_array() {
            return Mapped::Reject {
                reason: "JSON-RPC batches are not supported".into(),
            };
        }
        let method = msg.get("method").and_then(Value::as_str).unwrap_or_default();
        if method != "tools/call" {
            return Mapped::Passthrough {
                method: method.to_owned(),
            };
        }
        let params = msg.get("params").cloned().unwrap_or(Value::Null);
        let Some(tool) = params.get("name").and_then(Value::as_str) else {
            return Mapped::Reject {
                reason: "tools/call without params.name".into(),
            };
        };
        let args = params.get("arguments").cloned().unwrap_or(Value::Null);

        let agent_id = headers
            .get(&self.agent_header)
            .cloned()
            .unwrap_or_else(|| "unknown".into());
        let on_behalf_of = headers.get(&self.user_header).map(|id| Principal {
            id: id.clone(),
            roles: headers
                .get(&self.roles_header)
                .map(|r| {
                    r.split(',')
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default(),
            department: None,
        });

        let (action, resource_type, resource_id, amount, justification, attributes) = match self.tools.get(tool) {
            Some(m) => {
                let amount = m
                    .amount
                    .as_deref()
                    .and_then(|p| pointer_f64(&args, p))
                    .map(|value| Amount {
                        value,
                        currency: m
                            .currency
                            .as_deref()
                            .and_then(|c| {
                                if c.starts_with('/') {
                                    pointer_string(&args, c)
                                } else {
                                    Some(c.to_owned())
                                }
                            })
                            .unwrap_or_else(|| "XXX".into()),
                    });
                let attributes = m
                    .attributes
                    .iter()
                    .filter_map(|(k, p)| args.pointer(p).map(|v| (k.clone(), v.clone())))
                    .collect();
                (
                    Action {
                        verb: m.verb.clone(),
                        name: m.action.clone(),
                        tool: Some(tool.to_owned()),
                    },
                    m.resource_type.clone(),
                    m.resource_id.as_deref().and_then(|p| pointer_string(&args, p)),
                    amount,
                    m.justification.as_deref().and_then(|p| pointer_string(&args, p)),
                    attributes,
                )
            }
            None => (
                Action {
                    verb: default_verb(),
                    name: format!("mcp.{tool}"),
                    tool: Some(tool.to_owned()),
                },
                "tool".to_owned(),
                Some(tool.to_owned()),
                None,
                None,
                BTreeMap::new(),
            ),
        };

        Mapped::Action(Box::new(ActionRequest {
            spec_version: SPEC_VERSION.into(),
            request_id: request_id.to_owned(),
            actor: Actor {
                agent: Agent {
                    id: agent_id,
                    model: None,
                    run_id: None,
                },
                on_behalf_of,
            },
            action,
            resource: Resource {
                system: self.system.clone(),
                kind: resource_type,
                id: resource_id,
            },
            amount,
            attributes,
            justification,
            approval_token: headers.get("x-approval-token").cloned(),
            delegation_token: headers.get("x-delegation-token").cloned(),
            context: None,
        }))
    }
}

fn pointer_string(v: &Value, p: &str) -> Option<String> {
    match v.pointer(p)? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn pointer_f64(v: &Value, p: &str) -> Option<f64> {
    match v.pointer(p)? {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.parse().ok(),
        _ => None,
    }
}
