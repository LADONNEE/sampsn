//! `pdp audit-report`: what the engine decided over a period, read from the audit log.
//!
//! Its main use is the end of a shadow-mode pilot: how many actions would have been blocked or
//! sent for approval, by which policy, for which agents and systems. Run `pdp audit-verify` first
//! if the log's integrity matters; this command only reads.

use serde::Serialize;
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufRead, BufReader},
    path::Path,
};

#[derive(Debug, Default, Serialize, PartialEq)]
pub struct Counts {
    pub allow: u64,
    pub deny: u64,
    pub require_approval: u64,
}

impl Counts {
    fn add(&mut self, outcome: &str) {
        match outcome {
            "allow" => self.allow += 1,
            "deny" => self.deny += 1,
            "require_approval" => self.require_approval += 1,
            _ => {}
        }
    }
}

#[derive(Debug, Default, Serialize)]
pub struct Report {
    pub decisions: u64,
    pub first_ts_ms: Option<u64>,
    pub last_ts_ms: Option<u64>,
    /// Decisions that were enforced, by outcome.
    pub enforced: Counts,
    /// Decisions made in shadow mode, by the outcome enforcement would have given.
    pub shadow: Counts,
    /// Shadow decisions that would not have been allowed, by policy / reason.
    pub would_block_by_reason: BTreeMap<String, u64>,
    pub would_block_by_agent: BTreeMap<String, u64>,
    pub would_block_by_system: BTreeMap<String, u64>,
    pub would_block_by_action: BTreeMap<String, u64>,
    /// Up to `examples` request ids of shadow decisions that would not have been allowed.
    pub examples: Vec<Example>,
}

#[derive(Debug, Serialize)]
pub struct Example {
    pub request_id: String,
    pub ts_ms: u64,
    pub would_be: String,
    pub reasons: Vec<String>,
    pub agent: String,
    pub action: String,
    pub system: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount: Option<f64>,
}

/// `since_ms`: ignore records older than this (epoch milliseconds).
pub fn report_file(path: impl AsRef<Path>, since_ms: Option<u64>, examples: usize) -> anyhow::Result<Report> {
    let mut r = Report::default();
    for line in BufReader::new(File::open(path)?).lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let rec: Value = serde_json::from_str(&line)?;
        if rec["kind"] != "decision" {
            continue;
        }
        let ts = rec["ts_ms"].as_u64().unwrap_or(0);
        if since_ms.is_some_and(|s| ts < s) {
            continue;
        }
        let body = &rec["body"];
        let d = &body["decision"];
        let req = &body["request"];
        let outcome = d["outcome"].as_str().unwrap_or("");
        r.decisions += 1;
        r.first_ts_ms = Some(r.first_ts_ms.map_or(ts, |f| f.min(ts)));
        r.last_ts_ms = Some(r.last_ts_ms.map_or(ts, |l| l.max(ts)));
        if body["mode"] != "shadow" {
            r.enforced.add(outcome);
            continue;
        }
        r.shadow.add(outcome);
        if outcome == "allow" {
            continue;
        }
        let reasons: Vec<String> = d["reasons"]
            .as_array()
            .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect())
            .unwrap_or_default();
        for reason in &reasons {
            *r.would_block_by_reason.entry(reason.clone()).or_default() += 1;
        }
        let agent = req["actor"]["agent"]["id"].as_str().unwrap_or("").to_owned();
        let system = req["resource"]["system"].as_str().unwrap_or("").to_owned();
        let action = req["action"]["name"].as_str().unwrap_or("").to_owned();
        *r.would_block_by_agent.entry(agent.clone()).or_default() += 1;
        *r.would_block_by_system.entry(system.clone()).or_default() += 1;
        *r.would_block_by_action.entry(action.clone()).or_default() += 1;
        if r.examples.len() < examples {
            r.examples.push(Example {
                request_id: d["request_id"].as_str().unwrap_or("").to_owned(),
                ts_ms: ts,
                would_be: outcome.to_owned(),
                reasons,
                agent,
                action,
                system,
                amount: req["amount"]["value"].as_f64(),
            });
        }
    }
    Ok(r)
}
