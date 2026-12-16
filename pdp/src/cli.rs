//! Cloud CLI commands in MCP tool calls: `aws ...` (the awslabs AWS API MCP server's `call_aws`)
//! and `gcloud ...` (Google's gcloud MCP server's `run_gcloud_command`). A mapping's `command`
//! option names where the command is; the engine then adds what policies need to judge it:
//!
//! | Attribute | Value |
//! |---|---|
//! | `command_count` | commands in the call (AWS accepts a list) |
//! | `command` | `"ec2 run-instances"`, `"compute instances create"`: what runs, without names |
//! | `operation` | `"run-instances"`, `"create"` |
//! | `read_only` | `describe-*`, `list-*`, `get-*` (AWS); `list`, `describe` (gcloud) |
//! | `targets`, `target_count` | the names after a gcloud command (instances, clusters) |
//! | one per `flags` entry | the flag's value, e.g. `region`, `zone` (`""` if given twice) |
//! | `priced`, `cost_known` | the command is in `priced`; its cost could be worked out |
//! | `size`, `count` | for a priced command |
//!
//! For a priced command with a known size, `count x prices_per_hour[size]` is the amount, in the
//! unit `<price_currency>_PER_HOUR`, so running totals add up the hourly cost started per day.
//!
//! When in doubt the cost is unknown rather than low: a size flag given twice, an abbreviated
//! flag (the AWS CLI accepts `--cou` for `--count`), parameters from a file (`--cli-input-json`,
//! `--flags-file`), an unreadable count, a regional cluster without its zones. And a gcloud word
//! that might be a flag's value or a name is counted as a name.

use crate::model::Amount;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Program {
    Aws,
    Gcloud,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandSpec {
    /// JSON pointer to the command: a string, or a list (of commands for AWS, of words for gcloud).
    pub field: String,
    pub program: Program,
    /// Attribute name -> flags that set it, e.g. `"region": ["--region"]`.
    #[serde(default)]
    pub flags: BTreeMap<String, Vec<String>>,
    /// Command -> how to work out its cost.
    #[serde(default)]
    pub priced: BTreeMap<String, Priced>,
    /// Size (instance type, machine type) -> price per hour of one.
    #[serde(default)]
    pub prices_per_hour: BTreeMap<String, f64>,
    #[serde(default = "usd")]
    pub price_currency: String,
}

fn usd() -> String {
    "USD".into()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Priced {
    /// Flags that give the size; the command has no known cost without one.
    pub size: Vec<String>,
    /// Flags that give how many; the largest wins (`--num-nodes`, `--max-nodes`; `2:5` is 5).
    #[serde(default)]
    pub count: Vec<String>,
    /// How many when no count flag is given.
    #[serde(default = "one")]
    pub count_default: u64,
    /// Without a count flag, one per name (`gcloud compute instances create a b c`).
    #[serde(default)]
    pub count_from_targets: bool,
    /// The count is per zone (GKE node pools): times the zones in `--node-locations`; with
    /// `--region` and no `--node-locations` the cost is unknown.
    #[serde(default)]
    pub per_zone: bool,
}

fn one() -> u64 {
    1
}

/// Attributes the command option sets; a mapping may not set them itself.
pub const ATTRIBUTES: &[&str] = &[
    "command_count",
    "command",
    "operation",
    "read_only",
    "targets",
    "target_count",
    "priced",
    "cost_known",
    "size",
    "count",
];

/// AWS global options that take no value.
const AWS_SWITCHES: &[&str] = &[
    "--debug",
    "--no-verify-ssl",
    "--no-paginate",
    "--no-sign-request",
    "--no-cli-pager",
    "--cli-auto-prompt",
    "--no-cli-auto-prompt",
    "--dry-run",
    "--no-dry-run",
];

/// Options that put parameters out of sight.
const HIDDEN_PARAMETERS: &[&str] = &["--cli-input-json", "--cli-input-yaml", "--flags-file"];

/// gcloud command words after which the rest are names.
const GCLOUD_VERBS: &[&str] = &[
    "create",
    "delete",
    "list",
    "describe",
    "update",
    "resize",
    "set-machine-type",
    "start",
    "stop",
    "reset",
    "suspend",
    "resume",
    "patch",
    "deploy",
    "restart",
    "add-labels",
    "remove-labels",
    "upgrade",
    "clone",
    "import",
    "export",
    "get-iam-policy",
    "set-iam-policy",
    "add-iam-policy-binding",
    "remove-iam-policy-binding",
    "access",
    "print-access-token",
    "get-credentials",
    "ssh",
    "scp",
    "attach-disk",
    "detach-disk",
    "promote-replica",
    "failover",
];

/// gcloud flags known to take a value, beside those the mapping names. A word after any other
/// flag counts as a name, so a switch never hides an instance.
const GCLOUD_VALUE_FLAGS: &[&str] = &[
    "--project",
    "--zone",
    "--region",
    "--machine-type",
    "--image",
    "--image-family",
    "--image-project",
    "--network",
    "--subnet",
    "--tier",
    "--num-nodes",
    "--max-nodes",
    "--min-nodes",
    "--count",
    "--boot-disk-size",
    "--boot-disk-type",
    "--labels",
    "--tags",
    "--metadata",
    "--format",
    "--service-account",
    "--scopes",
    "--database-version",
    "--cluster-version",
    "--node-locations",
    "--disk-size",
    "--size",
    "--account",
    "--configuration",
    "--verbosity",
    "--filter",
    "--limit",
    "--sort-by",
    "--page-size",
    "--name-pattern",
    "--predefined-names",
    "--accelerator",
    "--provisioning-model",
];

/// What one tool call's command adds to the request.
#[derive(Debug, Default, PartialEq)]
pub struct Read {
    pub attributes: BTreeMap<String, Value>,
    pub amount: Option<Amount>,
}

impl CommandSpec {
    pub fn validate(&self) -> Result<(), String> {
        if !self.field.starts_with('/') {
            return Err("command.field must be a JSON pointer starting with /".into());
        }
        for (k, flags) in &self.flags {
            if ATTRIBUTES.contains(&k.as_str()) {
                return Err(format!("command.flags: attribute {k} is set by the command"));
            }
            if flags.is_empty() || !flags.iter().all(|f| f.starts_with("--")) {
                return Err(format!("command.flags.{k}: flags must start with --"));
            }
        }
        for (cmd, p) in &self.priced {
            if p.size.is_empty() || !p.size.iter().chain(&p.count).all(|f| f.starts_with("--")) {
                return Err(format!(
                    "command.priced.{cmd}: size (and count) must be flags starting with --"
                ));
            }
        }
        for (size, price) in &self.prices_per_hour {
            if !(price.is_finite() && *price >= 0.0) {
                return Err(format!("command.prices_per_hour.{size}: not a price"));
            }
        }
        if !self.price_currency.bytes().all(|b| b.is_ascii_uppercase()) || self.price_currency.is_empty() {
            return Err("command.price_currency must be a code such as USD".into());
        }
        Ok(())
    }

    /// Every flag the mapping relies on (for the abbreviation check).
    fn known_flags(&self) -> BTreeSet<&str> {
        let mut out: BTreeSet<&str> = self.flags.values().flatten().map(String::as_str).collect();
        for p in self.priced.values() {
            out.extend(p.size.iter().chain(&p.count).map(String::as_str));
            if p.per_zone {
                out.extend(["--node-locations", "--region"]);
            }
        }
        out
    }

    pub fn read(&self, args: &Value) -> Read {
        let commands: Vec<Vec<String>> = match (self.program, args.pointer(&self.field)) {
            (_, Some(Value::String(s))) => vec![split_words(s).unwrap_or_default()],
            (Program::Aws, Some(Value::Array(items))) => items
                .iter()
                .map(|i| i.as_str().and_then(split_words).unwrap_or_default())
                .collect(),
            (Program::Gcloud, Some(Value::Array(items))) if items.iter().all(Value::is_string) => {
                vec![items.iter().filter_map(|i| i.as_str().map(str::to_owned)).collect()]
            }
            _ => vec![],
        };
        let mut out = Read::default();
        out.attributes.insert("command_count".into(), json!(commands.len()));
        if commands.len() != 1 {
            out.attributes.insert("command".into(), json!(""));
            return out;
        }
        let parsed = match self.program {
            Program::Aws => self.parse_aws(&commands[0]),
            Program::Gcloud => self.parse_gcloud(&commands[0]),
        };
        let Some(p) = parsed else {
            out.attributes.insert("command".into(), json!(""));
            return out;
        };
        self.judge(p, &mut out);
        out
    }

    fn parse_aws(&self, words: &[String]) -> Option<Parsed> {
        let mut it = words.iter();
        if it.next().map(String::as_str) != Some("aws") {
            return None;
        }
        let mut p = Parsed::default();
        let mut path = Vec::new();
        let rest: Vec<&String> = it.collect();
        let mut i = 0;
        while i < rest.len() {
            let w = rest[i].as_str();
            if let Some(flag) = w.strip_prefix("--").map(|_| w) {
                let (name, value) = match flag.split_once('=') {
                    Some((n, v)) => (n, Some(v.to_owned())),
                    None if AWS_SWITCHES.contains(&flag) => (flag, None),
                    None => match rest.get(i + 1) {
                        Some(v) if !v.starts_with("--") => {
                            i += 1;
                            (flag, Some((*v).clone()))
                        }
                        _ => (flag, None),
                    },
                };
                p.flag(name, value);
            } else if path.len() < 2 {
                path.push(w.to_owned());
            } else {
                p.targets.push(w.to_owned());
            }
            i += 1;
        }
        if path.len() != 2 {
            return None;
        }
        let op = path[1].clone();
        p.read_only = ["describe-", "list-", "get-"].iter().any(|r| op.starts_with(r));
        p.command = path.join(" ");
        p.operation = op;
        Some(p)
    }

    fn parse_gcloud(&self, words: &[String]) -> Option<Parsed> {
        let words: &[String] = match words.first().map(String::as_str) {
            Some("gcloud") => &words[1..],
            _ => words,
        };
        let known = self.known_flags();
        let mut p = Parsed::default();
        let mut path: Vec<String> = Vec::new();
        let mut verb = None;
        let mut i = 0;
        while i < words.len() {
            let w = words[i].as_str();
            if w.starts_with('-') && w.len() > 1 {
                let (name, value) = match w.split_once('=') {
                    Some((n, v)) => (n, Some(v.to_owned())),
                    None if known.contains(w) || GCLOUD_VALUE_FLAGS.contains(&w) => match words.get(i + 1) {
                        Some(v) if !v.starts_with('-') => {
                            i += 1;
                            (w, Some(v.clone()))
                        }
                        _ => (w, None),
                    },
                    None => (w, None),
                };
                p.flag(name, value);
            } else if verb.is_none() {
                path.push(w.to_owned());
                if GCLOUD_VERBS.contains(&w) {
                    verb = Some(w.to_owned());
                }
            } else {
                p.targets.push(w.to_owned());
            }
            i += 1;
        }
        if path.is_empty() {
            return None;
        }
        p.read_only = matches!(verb.as_deref(), Some("list" | "describe"));
        p.operation = verb.unwrap_or_default();
        p.command = path.join(" ");
        if !p.flags.contains_key("--region") {
            // A zone (us-central1-a) is in the region before its last dash.
            if let Some(z) = p.flags.get("--zone").filter(|v| v.len() == 1).map(|v| v[0].clone()) {
                if let Some((region, _)) = z.rsplit_once('-') {
                    p.derived_region = Some(region.to_owned());
                }
            }
        }
        Some(p)
    }

    fn judge(&self, p: Parsed, out: &mut Read) {
        let a = &mut out.attributes;
        a.insert("command".into(), json!(p.command));
        a.insert("operation".into(), json!(p.operation));
        a.insert("read_only".into(), json!(p.read_only));
        let targets: BTreeSet<&str> = p.targets.iter().map(String::as_str).collect();
        a.insert("targets".into(), json!(targets));
        a.insert("target_count".into(), json!(p.targets.len()));
        for (attr, flags) in &self.flags {
            let values: Vec<&String> = flags.iter().filter_map(|f| p.flags.get(f.as_str())).flatten().collect();
            match values.as_slice() {
                [] if attr == "region" => {
                    if let Some(r) = &p.derived_region {
                        a.insert(attr.clone(), json!(r));
                    }
                }
                [] => {}
                [one] => {
                    a.insert(attr.clone(), json!(one));
                }
                _ => {
                    a.insert(attr.clone(), json!(""));
                }
            }
        }

        let Some(rule) = self.priced.get(&p.command) else {
            a.insert("priced".into(), json!(false));
            return;
        };
        a.insert("priced".into(), json!(true));
        let cost = self.cost(&p, rule);
        a.insert("cost_known".into(), json!(cost.is_some()));
        if let Some((size, count, per_hour)) = cost {
            a.insert("size".into(), json!(size));
            a.insert("count".into(), json!(count));
            out.amount = Some(Amount {
                value: per_hour,
                currency: format!("{}_PER_HOUR", self.price_currency),
            });
        } else if let Some(size) = single(&p, &rule.size) {
            a.insert("size".into(), json!(size));
        }
    }

    /// Size, count and price per hour, or `None` when any of them is in doubt.
    fn cost(&self, p: &Parsed, rule: &Priced) -> Option<(String, u64, f64)> {
        if HIDDEN_PARAMETERS.iter().any(|h| p.flags.contains_key(*h)) {
            return None;
        }
        // A flag that is a shortened form of one we read (the AWS CLI accepts those).
        let known = self.known_flags();
        if p.flags
            .keys()
            .any(|f| !known.contains(f.as_str()) && known.iter().any(|k| k.starts_with(f.as_str())))
        {
            return None;
        }
        let size = single(p, &rule.size)?;
        let price = *self.prices_per_hour.get(&size)?;
        let mut counts = Vec::new();
        for f in &rule.count {
            for v in p.flags.get(f.as_str()).into_iter().flatten() {
                counts.push(parse_count(v)?);
            }
            if p.flags.get(f.as_str()).is_some_and(|v| v.len() > 1) {
                return None;
            }
        }
        let mut count = match counts.iter().max() {
            Some(c) => *c,
            None if rule.count_from_targets && !p.targets.is_empty() => p.targets.len() as u64,
            None => rule.count_default,
        };
        if rule.per_zone {
            match p.flags.get("--node-locations").map(Vec::as_slice) {
                Some([zones]) => count *= zones.split(',').filter(|z| !z.trim().is_empty()).count().max(1) as u64,
                Some(_) => return None,
                None if p.flags.contains_key("--region") => return None,
                None => {}
            }
        }
        Some((size, count, price * count as f64))
    }
}

/// The one value of a size flag, or `None` if it is missing, empty or given more than once.
fn single(p: &Parsed, flags: &[String]) -> Option<String> {
    let values: Vec<&String> = flags.iter().filter_map(|f| p.flags.get(f.as_str())).flatten().collect();
    match values.as_slice() {
        [v] if !v.is_empty() => Some((*v).clone()),
        _ => None,
    }
}

/// `5`, or `2:5` (at least 2, at most 5) as 5.
fn parse_count(v: &str) -> Option<u64> {
    let max = v.rsplit(':').next()?;
    max.trim().parse().ok()
}

#[derive(Debug, Default)]
struct Parsed {
    command: String,
    operation: String,
    read_only: bool,
    targets: Vec<String>,
    /// Flag -> its values; a switch has none. Each occurrence adds one.
    flags: BTreeMap<String, Vec<String>>,
    derived_region: Option<String>,
}

impl Parsed {
    fn flag(&mut self, name: &str, value: Option<String>) {
        let e = self.flags.entry(name.to_owned()).or_default();
        if let Some(v) = value {
            e.push(v);
        }
    }
}

/// Split a command line into words like a POSIX shell does: whitespace, '...', "..." and
/// backslash escapes. `None` for an unclosed quote.
pub fn split_words(s: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                in_word = true;
                loop {
                    match chars.next()? {
                        '\'' => break,
                        x => cur.push(x),
                    }
                }
            }
            '"' => {
                in_word = true;
                loop {
                    match chars.next()? {
                        '"' => break,
                        '\\' => match chars.next()? {
                            x @ ('"' | '\\' | '$' | '`') => cur.push(x),
                            x => {
                                cur.push('\\');
                                cur.push(x);
                            }
                        },
                        x => cur.push(x),
                    }
                }
            }
            '\\' => {
                in_word = true;
                if let Some(x) = chars.next() {
                    cur.push(x);
                }
            }
            c if c.is_whitespace() => {
                if in_word {
                    out.push(std::mem::take(&mut cur));
                    in_word = false;
                }
            }
            c => {
                in_word = true;
                cur.push(c);
            }
        }
    }
    if in_word {
        out.push(cur);
    }
    Some(out)
}
