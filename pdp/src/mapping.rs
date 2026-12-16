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
//!
//! For tools that send messages, `recipients` names where the addresses are. The mapping then
//! adds `attributes.recipients` (unique addresses, lower case), `attributes.recipient_domains`
//! and `attributes.recipient_count`; with `"as_amount": true` the count is also the action's
//! amount in the unit `RECIPIENTS`, so running totals add up recipients per hour and day:
//!
//! ```json
//! "send_email": { "action": "email.send", "verb": "send", "resource_type": "email",
//!                 "recipients": { "fields": ["/to", "/cc", "/bcc"], "as_amount": true },
//!                 "attributes": { "attachments": "/attachments" } }
//! ```
//! A field may hold one address, a list separated by commas or semicolons (`"Doe, John"
//! <j@x.com>` is one address), an array of those, or an array of objects with `email` or
//! `address`. Something that is not an address still counts, with the domain `""`, so a rule
//! that lists allowed domains refuses it.
//!
//! `justification` is a JSON pointer (`"/reason"`) or, for servers whose tools take no reason, a
//! template that describes the change from its arguments: `"add {/user_name} to {/group_name}"`.
//! A template needs at least one `{/pointer}`; if any of them is missing or empty there is no
//! justification at all, so `writes-need-reason` refuses the call. A list of strings is joined
//! with spaces, so `"gcloud {/args}"` gives the command as typed.
//!
//! For cloud CLI tools (`aws ...`, `gcloud ...`), `command` reads the command and prices what it
//! starts: see [`crate::cli`].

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
    /// JSON pointer, or a template with `{/pointer}` placeholders (see the module docs).
    #[serde(default)]
    pub justification: Option<String>,
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
    #[serde(default)]
    pub recipients: Option<Recipients>,
    /// A cloud CLI command to read (see `cli.rs`).
    #[serde(default)]
    pub command: Option<crate::cli::CommandSpec>,
}

/// Where a message tool's recipients are (see the module docs).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recipients {
    /// JSON pointers into the tool arguments, e.g. `["/to", "/cc", "/bcc"]`.
    pub fields: Vec<String>,
    /// Use the recipient count as the amount (unit `RECIPIENTS`) for running totals.
    #[serde(default)]
    pub as_amount: bool,
}

/// Unit of the amount when `recipients.as_amount` is set.
pub const RECIPIENTS_UNIT: &str = "RECIPIENTS";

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
        for (name, t) in &m.tools {
            if let Some(j) = &t.justification {
                if !j.starts_with('/') {
                    let pointers = template_pointers(j)
                        .map_err(|e| anyhow::anyhow!("tool {name}: justification template: {e}"))?;
                    anyhow::ensure!(
                        !pointers.is_empty(),
                        "tool {name}: justification must be a JSON pointer or a template with at least one {{/pointer}}"
                    );
                }
            }
            if let Some(c) = &t.command {
                c.validate().map_err(|e| anyhow::anyhow!("tool {name}: {e}"))?;
                anyhow::ensure!(
                    t.amount.is_none() && t.recipients.is_none(),
                    "tool {name}: command cannot be combined with amount or recipients"
                );
                for k in crate::cli::ATTRIBUTES
                    .iter()
                    .copied()
                    .chain(c.flags.keys().map(String::as_str))
                {
                    anyhow::ensure!(
                        !t.attributes.contains_key(k),
                        "tool {name}: attribute {k} is set by command"
                    );
                }
            }
            if let Some(r) = &t.recipients {
                anyhow::ensure!(!r.fields.is_empty(), "tool {name}: recipients.fields is empty");
                anyhow::ensure!(
                    r.fields.iter().all(|f| f.starts_with('/')),
                    "tool {name}: recipients.fields must be JSON pointers starting with /"
                );
                anyhow::ensure!(
                    !(r.as_amount && t.amount.is_some()),
                    "tool {name}: recipients.as_amount and amount cannot both be set"
                );
                for k in ["recipients", "recipient_domains", "recipient_count"] {
                    anyhow::ensure!(
                        !t.attributes.contains_key(k),
                        "tool {name}: attribute {k} is set by recipients"
                    );
                }
            }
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
                let mut attributes: BTreeMap<String, Value> = m
                    .attributes
                    .iter()
                    .filter_map(|(k, p)| args.pointer(p).map(|v| (k.clone(), v.clone())))
                    .collect();
                let mut amount = amount;
                if let Some(r) = &m.recipients {
                    let mut all = std::collections::BTreeSet::new();
                    for f in &r.fields {
                        if let Some(v) = args.pointer(f) {
                            collect_addresses(v, &mut all);
                        }
                    }
                    let domains: std::collections::BTreeSet<&str> = all.iter().map(|a| domain_of(a)).collect();
                    attributes.insert("recipient_count".into(), Value::from(all.len()));
                    attributes.insert("recipient_domains".into(), serde_json::json!(domains));
                    if r.as_amount {
                        amount = Some(Amount {
                            value: all.len() as f64,
                            currency: RECIPIENTS_UNIT.into(),
                        });
                    }
                    attributes.insert("recipients".into(), serde_json::json!(all));
                }
                if let Some(c) = &m.command {
                    let read = c.read(&args);
                    attributes.extend(read.attributes);
                    if read.amount.is_some() {
                        amount = read.amount;
                    }
                }
                (
                    Action {
                        verb: m.verb.clone(),
                        name: m.action.clone(),
                        tool: Some(tool.to_owned()),
                    },
                    m.resource_type.clone(),
                    m.resource_id.as_deref().and_then(|p| pointer_string(&args, p)),
                    amount,
                    m.justification.as_deref().and_then(|j| justification(&args, j)),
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

/// Add every address in `v` (see the module docs), lower case.
fn collect_addresses(v: &Value, out: &mut std::collections::BTreeSet<String>) {
    match v {
        Value::String(s) => {
            for a in split_addresses(s) {
                out.insert(a);
            }
        }
        Value::Array(items) => {
            for i in items {
                collect_addresses(i, out);
            }
        }
        Value::Object(o) => {
            if let Some(a) = o.get("email").or_else(|| o.get("address")) {
                collect_addresses(a, out);
            } else {
                // An object we cannot read is still a recipient: counted, domain "".
                out.insert(v.to_string().to_lowercase());
            }
        }
        Value::Null => {}
        other => {
            out.insert(other.to_string().to_lowercase());
        }
    }
}

/// `a@x.com, "Doe, John" <j@y.com>; b@z.com` -> the three addresses. Commas and semicolons
/// inside quotes or angle brackets do not split; an address in `<...>` wins over its name.
pub fn split_addresses(s: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let (mut cur, mut quoted, mut angle) = (String::new(), false, false);
    for c in s.chars() {
        match c {
            '"' if !angle => quoted = !quoted,
            '<' if !quoted => angle = true,
            '>' if !quoted => angle = false,
            ',' | ';' | '\n' if !quoted && !angle => {
                parts.push(std::mem::take(&mut cur));
                continue;
            }
            _ => {}
        }
        cur.push(c);
    }
    parts.push(cur);
    parts
        .into_iter()
        .filter_map(|p| {
            let p = p.trim();
            if p.is_empty() {
                return None;
            }
            let addr = match (p.rfind('<'), p.rfind('>')) {
                (Some(a), Some(b)) if a < b => &p[a + 1..b],
                _ => p,
            };
            let addr = addr.trim().trim_start_matches("mailto:").trim();
            (!addr.is_empty()).then(|| addr.to_lowercase())
        })
        .collect()
}

/// The domain of an address (after the last `@`, without a trailing dot), or `""`.
pub fn domain_of(addr: &str) -> &str {
    match addr.rsplit_once('@') {
        Some((local, d)) if !local.is_empty() && !d.is_empty() && !d.contains(char::is_whitespace) => {
            d.trim_end_matches('.')
        }
        _ => "",
    }
}

/// The `{/pointer}` placeholders of a justification template, in order.
fn template_pointers(t: &str) -> Result<Vec<&str>, String> {
    let mut out = Vec::new();
    let mut rest = t;
    while let Some(open) = rest.find(['{', '}']) {
        if rest[open..].starts_with('}') {
            return Err("'}' without '{'".into());
        }
        let after = &rest[open + 1..];
        let close = after.find('}').ok_or("'{' without '}'")?;
        let p = &after[..close];
        if !p.starts_with('/') || p.contains('{') {
            return Err(format!("{{{p}}} is not a JSON pointer"));
        }
        out.push(p);
        rest = &after[close + 1..];
    }
    Ok(out)
}

/// The justification for one call: the string at a pointer, or a filled-in template. `None` if a
/// value is missing or blank, so the call has no reason rather than half a reason.
fn justification(args: &Value, j: &str) -> Option<String> {
    if j.starts_with('/') {
        return pointer_text(args, j);
    }
    let mut out = String::new();
    let mut rest = j;
    for p in template_pointers(j).ok()? {
        let open = rest.find('{')?;
        out.push_str(&rest[..open]);
        let v = pointer_text(args, p)?;
        let v = v.trim();
        if v.is_empty() {
            return None;
        }
        out.push_str(v);
        rest = &rest[open + p.len() + 2..];
    }
    out.push_str(rest);
    Some(out)
}

fn pointer_string(v: &Value, p: &str) -> Option<String> {
    match v.pointer(p)? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Like `pointer_string`, and a list of strings is joined with spaces (a command as words).
fn pointer_text(v: &Value, p: &str) -> Option<String> {
    match v.pointer(p)? {
        Value::Array(items) if !items.is_empty() && items.iter().all(Value::is_string) => {
            Some(items.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(" "))
        }
        _ => pointer_string(v, p),
    }
}

fn pointer_f64(v: &Value, p: &str) -> Option<f64> {
    match v.pointer(p)? {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.parse().ok(),
        _ => None,
    }
}
