//! Per-agent running totals: how much an agent has already done with an action recently, so a
//! policy can cap it ("an agent releases at most EUR 500,000 of credit blocks per day").
//!
//! For every write (any verb but `read`) policies see, for the same agent and action:
//!
//! ```text
//! context.totals = { hour_count, day_count,                 // actions allowed so far
//!                    hour_amount, day_amount,               // whole units, same currency
//!                    hour_amount_minor, day_amount_minor,   // x 100
//!                    hour_amount_micro, day_amount_micro }  // x 1,000,000 (USDC and other
//! ```                                                       //  six-decimal currencies)
//!
//! Windows are rolling (the last 60 minutes and the last 24 hours). Totals hold what was already
//! allowed *before* this action, so a cap reads `context.totals.day_amount + context.amount > N`.
//! Amounts only add up within one currency: a total in another currency counts as 0.
//!
//! An allowed action is reserved under the same lock as its evaluation, so two concurrent calls
//! cannot both slip under a cap. The lock is per (agent, action): different agents, or different
//! actions of one agent, are decided in parallel. A reservation is released when the action does not go ahead
//! after all (the approval could not be redeemed) or the connector reports it failed.
//! The agent is `actor.agent.id` without a `@version` suffix. A delegated action in `nested`
//! mode (see `delegation.rs`) also counts for every agent up its chain: one entry per agent,
//! reserved and released together, locks taken in key order so chains never deadlock.
//!
//! By default state is per engine process and rebuilt from the audit log at start; with several
//! replicas each keeps its own totals. A [`SharedTotals`] backend (the Enterprise edition's
//! Postgres store) shares them between replicas. See docs/running-totals.md.

use crate::model::ActionRequest;
use crate::{engine::Engine, identity::VerifiedAgent, model::Decision, BoxFut};
use parking_lot::{ArcMutexGuard, Mutex, RawMutex};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};

pub const HOUR_MS: u64 = 3_600_000;
pub const DAY_MS: u64 = 24 * HOUR_MS;

#[derive(Debug, Clone)]
struct Entry {
    ts_ms: u64,
    request_id: String,
    currency: Option<String>,
    minor: i64,
    micro: i64,
}

type Key = (String, String);
type Queue = VecDeque<Entry>;

/// Lock order: a key's queue may be held while taking `keys` or `index` briefly; nothing waits for
/// a queue while holding `keys` or `index`.
pub struct Totals {
    /// One queue per (agent, action), each with its own lock.
    keys: Mutex<HashMap<Key, Arc<Mutex<Queue>>>>,
    /// request_id -> the keys it is counted under, to release a reservation and to make
    /// reserving idempotent.
    index: Mutex<HashMap<String, Vec<Key>>>,
    /// Entries in all queues, against `max_entries`.
    len: AtomicUsize,
    max_entries: usize,
}

/// Held while one write is evaluated; reserving through it is atomic with the totals it read.
/// Holds the lock of this request's (agent, action) only.
pub struct Guard<'a> {
    totals: &'a Totals,
    queue: ArcMutexGuard<RawMutex, Queue>,
    key: Key,
    now_ms: u64,
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn agent_key(id: &str) -> String {
    id.split('@').next().unwrap_or(id).to_owned()
}

/// (agent without `@version`, action name): what totals are counted by.
pub fn key_of(req: &ActionRequest) -> (String, String) {
    (agent_key(&req.actor.agent.id), req.action.name.clone())
}

/// What one action adds to the totals: its currency, amount x 100 and amount x 1,000,000.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Money {
    pub currency: Option<String>,
    pub minor: i64,
    pub micro: i64,
}

pub fn amount_of(req: &ActionRequest) -> Money {
    match &req.amount {
        Some(a) => Money {
            currency: Some(a.currency.clone()),
            minor: a.minor(),
            micro: a.micro(),
        },
        None => Money::default(),
    }
}

/// Counts and sums over one window pair, in the units policies see.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Sums {
    pub hour_count: i64,
    pub day_count: i64,
    pub hour_minor: i64,
    pub day_minor: i64,
    pub hour_micro: i64,
    pub day_micro: i64,
}

/// The `context.totals` record.
pub fn context_value(s: Sums) -> Value {
    json!({
        "hour_count": s.hour_count, "day_count": s.day_count,
        "hour_amount": s.hour_minor / 100, "day_amount": s.day_minor / 100,
        "hour_amount_minor": s.hour_minor, "day_amount_minor": s.day_minor,
        "hour_amount_micro": s.hour_micro, "day_amount_micro": s.day_micro,
    })
}

pub fn tracked(req: &ActionRequest) -> bool {
    req.action.verb != "read"
}

impl Totals {
    pub fn new(max_entries: usize) -> Self {
        Self {
            keys: Mutex::new(HashMap::new()),
            index: Mutex::new(HashMap::new()),
            len: AtomicUsize::new(0),
            max_entries,
        }
    }

    pub fn from_env() -> anyhow::Result<Self> {
        let max = std::env::var("PDP_TOTALS_MAX_ENTRIES")
            .ok()
            .map(|v| v.parse())
            .transpose()?
            .unwrap_or(200_000);
        Ok(Self::new(max))
    }

    pub fn len(&self) -> usize {
        self.len.load(Ordering::Relaxed)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Lock the totals for one write at `now_ms`.
    pub fn lock(&self, req: &ActionRequest, now_ms: u64) -> Guard<'_> {
        self.lock_key(key_of(req), now_ms)
    }

    /// Lock this action's totals for each agent (ids without `@version`), returned in the same
    /// order. Locks are taken in key order, so two chains sharing agents never deadlock.
    pub fn lock_agents(&self, req: &ActionRequest, agents: &[String], now_ms: u64) -> Vec<Guard<'_>> {
        let mut order: Vec<usize> = (0..agents.len()).collect();
        order.sort_by(|a, b| agents[*a].cmp(&agents[*b]));
        order.dedup_by(|a, b| agents[*a] == agents[*b]);
        let mut locked: Vec<(usize, Guard<'_>)> = order
            .into_iter()
            .map(|i| (i, self.lock_key((agents[i].clone(), req.action.name.clone()), now_ms)))
            .collect();
        locked.sort_by_key(|(i, _)| *i);
        locked.into_iter().map(|(_, g)| g).collect()
    }

    fn lock_key(&self, key: Key, now_ms: u64) -> Guard<'_> {
        let queue = self.keys.lock().entry(key.clone()).or_default().clone();
        let mut g = Guard {
            totals: self,
            queue: queue.lock_arc(),
            key,
            now_ms,
        };
        g.prune();
        g
    }

    /// Record an action that went ahead without a reservation (e.g. in shadow mode), for the
    /// acting agent and `also` (delegation). Idempotent.
    pub fn ensure(&self, req: &ActionRequest, also: &[String], ts_ms: u64) {
        if !tracked(req) {
            return;
        }
        for mut g in self.lock_agents(req, &agents_for(req, also), now_ms()) {
            g.now_ms = ts_ms;
            let _ = g.reserve(req);
        }
    }

    /// Undo a reservation: the action did not happen after all. Idempotent.
    pub fn release(&self, request_id: &str) {
        let Some(keys) = self.index.lock().remove(request_id) else {
            return;
        };
        for key in keys {
            let Some(queue) = self.keys.lock().get(&key).cloned() else {
                continue;
            };
            let mut q = queue.lock();
            let before = q.len();
            q.retain(|e| e.request_id != request_id);
            self.len.fetch_sub(before - q.len(), Ordering::Relaxed);
        }
    }

    /// Rebuild from an audit log (JSON lines): writes allowed or let through in the last 24 hours,
    /// minus those whose outcome was reported as failed.
    pub fn restore_from_audit(&self, path: &std::path::Path, now: u64) -> anyhow::Result<usize> {
        use std::io::BufRead;
        if !path.exists() {
            return Ok(0);
        }
        let mut failed = Vec::new();
        let mut n = 0;
        for line in std::io::BufReader::new(std::fs::File::open(path)?).lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            let rec: Value = serde_json::from_str(&line)?;
            let ts = rec["ts_ms"].as_u64().unwrap_or(0);
            if ts + DAY_MS < now {
                continue;
            }
            let body = &rec["body"];
            match rec["kind"].as_str() {
                Some("decision") => {
                    let went_ahead = body["decision"]["outcome"] == "allow" || body["mode"] == "shadow";
                    if !went_ahead {
                        continue;
                    }
                    let Ok(req) = serde_json::from_value::<ActionRequest>(body["request"].clone()) else {
                        continue;
                    };
                    if tracked(&req) {
                        let also: Vec<String> =
                            serde_json::from_value(body["decision"]["delegated"]["counts_for"].clone())
                                .unwrap_or_default();
                        let mut ok = false;
                        for mut g in self.lock_agents(&req, &agents_for(&req, &also), now) {
                            g.now_ms = ts;
                            ok |= g.reserve(&req).is_ok();
                        }
                        if ok {
                            n += 1;
                        }
                    }
                }
                Some("outcome") if is_failure(body["status"].as_str().unwrap_or("")) => {
                    if let Some(id) = body["request_id"].as_str() {
                        failed.push(id.to_owned());
                    }
                }
                _ => {}
            }
        }
        for id in failed {
            self.release(&id);
        }
        Ok(n)
    }
}

/// The acting agent, then `also` (without duplicates).
pub fn agents_for(req: &ActionRequest, also: &[String]) -> Vec<String> {
    let mut v = vec![key_of(req).0];
    for a in also {
        if !v.contains(a) {
            v.push(a.clone());
        }
    }
    v
}

/// Outcome statuses that mean the action did not change the system.
pub fn is_failure(status: &str) -> bool {
    matches!(status, "failed" | "error" | "rejected_by_system" | "not_applied")
}

impl Guard<'_> {
    /// Drop this key's entries older than 24 hours.
    fn prune(&mut self) {
        let mut expired = Vec::new();
        while self.queue.front().is_some_and(|e| e.ts_ms + DAY_MS <= self.now_ms) {
            expired.push(self.queue.pop_front().expect("front exists").request_id);
        }
        if expired.is_empty() {
            return;
        }
        self.totals.len.fetch_sub(expired.len(), Ordering::Relaxed);
        let mut index = self.totals.index.lock();
        for id in expired {
            if let Some(keys) = index.get_mut(&id) {
                keys.retain(|k| *k != self.key);
                if keys.is_empty() {
                    index.remove(&id);
                }
            }
        }
    }

    /// The `context.totals` record for this request: what was allowed before it.
    pub fn context(&self, req: &ActionRequest) -> Value {
        let currency = amount_of(req).currency;
        let mut s = Sums::default();
        for e in self.queue.iter() {
            if e.request_id == req.request_id {
                continue;
            }
            let in_hour = e.ts_ms + HOUR_MS > self.now_ms;
            let same = currency.is_some() && e.currency == currency;
            s.day_count += 1;
            if same {
                // Saturating: a sum past i64 stays at the top and meets every cap.
                s.day_minor = s.day_minor.saturating_add(e.minor);
                s.day_micro = s.day_micro.saturating_add(e.micro);
            }
            if in_hour {
                s.hour_count += 1;
                if same {
                    s.hour_minor = s.hour_minor.saturating_add(e.minor);
                    s.hour_micro = s.hour_micro.saturating_add(e.micro);
                }
            }
        }
        context_value(s)
    }

    /// Count this allowed action. Err when the store is full (the caller denies: fail closed).
    pub fn reserve(&mut self, req: &ActionRequest) -> Result<(), String> {
        let max = self.totals.max_entries;
        {
            let mut index = self.totals.index.lock();
            if index.get(&req.request_id).is_some_and(|k| k.contains(&self.key)) {
                return Ok(());
            }
            // Every increment happens under `index`, so check-then-add cannot overshoot; decrements
            // (prune, release) only make room.
            if self.totals.len.load(Ordering::Relaxed) >= max {
                return Err(format!("running totals hold {max} entries (PDP_TOTALS_MAX_ENTRIES)"));
            }
            self.totals.len.fetch_add(1, Ordering::Relaxed);
            index.entry(req.request_id.clone()).or_default().push(self.key.clone());
        }
        let Money { currency, minor, micro } = amount_of(req);
        let entry = Entry {
            ts_ms: self.now_ms,
            request_id: req.request_id.clone(),
            currency,
            minor,
            micro,
        };
        // Keep the queue ordered by time (restored entries arrive in log order anyway).
        let pos = self
            .queue
            .iter()
            .rposition(|e| e.ts_ms <= entry.ts_ms)
            .map_or(0, |p| p + 1);
        self.queue.insert(pos, entry);
        Ok(())
    }
}

impl Drop for Guard<'_> {
    /// Forget an empty queue nobody else is waiting for, so idle keys don't pile up.
    fn drop(&mut self) {
        if !self.queue.is_empty() {
            return;
        }
        let mut keys = self.totals.keys.lock();
        let mine = ArcMutexGuard::mutex(&self.queue);
        // The map and this guard: no other caller holds or waits for this queue. Clones are only
        // taken under `keys`, which is held here, so the count can't rise meanwhile.
        if Arc::strong_count(mine) == 2 && keys.get(&self.key).is_some_and(|q| Arc::ptr_eq(q, mine)) {
            keys.remove(&self.key);
        }
    }
}

/// Running totals shared by every engine replica (Enterprise: Postgres).
///
/// `decide` must evaluate and reserve under one lock, like [`Engine::decide_with`] does in
/// process, so concurrent calls on different replicas cannot both slip under a cap.
#[allow(clippy::len_without_is_empty)] // a count for /healthz, not a collection
pub trait SharedTotals: Send + Sync {
    /// Evaluate a tracked write with shared totals and reserve it if allowed.
    fn decide<'a>(
        &'a self,
        engine: &'a Engine,
        req: &'a ActionRequest,
        identity: Option<&'a VerifiedAgent>,
    ) -> BoxFut<'a, Decision>;
    /// Count an action that went ahead without a reservation (shadow mode), for the acting
    /// agent and `also` (delegation, see [`agents_for`]). Idempotent.
    fn ensure<'a>(&'a self, req: &'a ActionRequest, also: &'a [String]) -> BoxFut<'a, anyhow::Result<()>>;
    /// Drop a reservation or count.
    fn release<'a>(&'a self, request_id: &'a str) -> BoxFut<'a, anyhow::Result<()>>;
    /// Name for `/healthz`, e.g. `postgres`.
    fn backend(&self) -> &'static str;
    /// Entries in the last 24 hours, for `/healthz`.
    fn len(&self) -> BoxFut<'_, anyhow::Result<i64>>;
}
