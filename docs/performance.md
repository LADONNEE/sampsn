# Performance: decision engine under load

How many decisions per second one engine replica answers over HTTP, and how fast, with the
signed audit log on and off. Measured on a laptop with `scripts/loadtest.sh`; every number below
comes from the run of 2026-12-15 (raw output in `target/loadtest/20261215-091940/`, not committed),
with running totals locked per agent and action.

## Summary

| | Audit log on | Audit log off |
|---|---:|---:|
| Many agents (64), maximum decisions per second | 17,345 | 33,574 |
| One agent, one action, maximum decisions per second | 10,244 | 10,058 |
| Many agents at 10,000 decisions per second: p50 / p99 | 0.75 / 2.49 ms | 0.45 / 3.84 ms |
| One agent at 2,500 decisions per second: p50 / p99 | 0.66 / 2.11 ms | 0.63 / 3.12 ms |
| Two replicas side by side (many agents, audit on), combined | 29,611 | |
| Engine CPU and memory at full load (many agents) | about 4.3 cores, 19 MB | |
| Errors | 0 | 0 |
| Audit records vs answers | equal in every log, all verified | |

## Method

- **Engine:** `cargo build --release -p action-firewall-pdp` (`lto = "thin"`, `codegen-units = 1`),
  the Community `pdp` binary, one process: starter policies (`policies/starter`, 26 policies),
  mapping `examples/agentgateway/mapping.json`, `RUST_LOG=info` (one JSON log line per decision,
  written to a file), running totals in memory.
- **Audit on:** `PDP_AUDIT_LOG` on the local SSD, `PDP_AUDIT_KEY` from `pdp keygen` (new keys per
  run). Every decision is appended, hash-chained and Ed25519-signed before the answer goes out.
  After each engine stops, `pdp audit-verify` checks the chain and every signature, and the record
  count is compared with the number of answers received.
- **Audit off:** the same engine without `PDP_AUDIT_LOG`, to show what the audit log costs.
- **Requests** (`POST /v0/decide`):
  - `approval`: `spec/examples/credit-release.request.json`, EUR 184,000 -> `require_approval`.
  - `allow`: the same with amount 12,850 -> `allow`.
  - `approval-many`: the `approval` request from 64 agents (`agent-0` ... `agent-63`), 2,048 lines
    with unique request ids, sent in turn (`oha -Z`). This is the realistic case: many agents.
  - `read`: the same sales order with verb `read` (reads skip running totals).
  `approval` and `allow` are sent unchanged, so every request has the same agent and the same
  `request_id`: running totals hold one entry and the allow path stays `allow`.
- **Load generator:** [oha](https://github.com/hatoo/oha) 1.17.0, native, on the **same machine**
  (it shares the CPU with the engine), loopback, HTTP/1.1 keep-alive.
  - *Closed loop* (maximum throughput): N connections, each sends the next request as soon as the
    answer arrives, 20 s per run, N = 16, 64, 256.
  - *Open loop* (latency at a fixed rate): `-q <rate> --latency-correction`, 30 s per run.
    Latency is measured from the moment a request was due, so queueing is not hidden.
  - `-w`: requests in flight at the deadline are waited for, so every request sent is counted.
- **Warm-up:** 3 s at 64 connections after each engine start (counted in the audit check).

## Machine

| | |
|---|---|
| CPU | Apple M3 Max, 14 cores (10 performance + 4 efficiency) |
| Memory | 36 GiB |
| OS | macOS 26.7.3 |
| Rust | 1.96.0, release profile above |
| Network | loopback 127.0.0.1; generator on the same host |
| Audit log | APFS on the internal SSD |

## Results

### Maximum throughput (closed loop, 20 s each)

| Request | Connections | Audit on: req/s | p50 / p99 ms | Audit off: req/s | p50 / p99 ms |
|---|---:|---:|---|---:|---|
| approval-many (64 agents) | 16 | 16,868 | 0.92 / 1.99 | 33,480 | 0.43 / 0.99 |
| approval-many | 64 | 17,162 | 3.56 / 9.75 | 33,574 | 1.82 / 4.42 |
| approval-many | 256 | 17,345 | 12.11 / 47.95 | 33,324 | 6.35 / 24.56 |
| approval (1 agent) | 16 | 10,244 | 1.59 / 2.23 | 10,014 | 1.59 / 1.92 |
| approval | 64 | 10,184 | 6.13 / 13.34 | 10,058 | 6.21 / 13.24 |
| approval | 256 | 10,108 | 21.67 / 75.62 | 9,994 | 20.93 / 73.19 |
| allow (1 agent) | 16 | 9,567 | 1.63 / 2.37 | 10,285 | 1.36 / 4.39 |
| allow | 64 | 9,525 | 6.60 / 13.96 | 10,464 | 5.97 / 12.95 |
| allow | 256 | 9,480 | 22.67 / 78.89 | 10,353 | 20.84 / 78.01 |
| read | 64 | 19,217 | 3.22 / 7.78 | 42,318 | 1.42 / 3.47 |

With 256 connections, latency is queueing: the engine is saturated and requests wait their turn.

### Latency at a fixed rate (open loop, 30 s each)

| Request | Rate (req/s) | Audit on: p50 / p95 / p99 ms | Audit off: p50 / p95 / p99 ms |
|---|---:|---|---|
| approval-many | 5,000 | 0.51 / 1.52 / 2.75 | 0.65 / 1.43 / 2.92 |
| approval-many | 10,000 | 0.75 / 1.41 / 2.49 | 0.45 / 1.88 / 3.84 |
| approval-many | 12,000 (70% of max) | 0.84 / 1.70 / 4.18 | |
| approval-many | 20,000 | | 0.72 / 1.63 / 10.49 |
| approval-many | 23,500 (70% of max) | | 0.83 / 3.15 / 42.48 |
| approval | 1,000 | 0.70 / 1.28 / 2.07 | 0.70 / 1.24 / 2.08 |
| approval | 2,500 | 0.66 / 1.24 / 2.11 | 0.63 / 1.27 / 3.12 |
| approval | 5,000 | 0.64 / 1.27 / 2.05 | 0.62 / 1.23 / 1.73 |
| approval | 7,000 (70% of max) | 0.77 / 1.49 / 3.04 | 0.76 / 1.44 / 2.65 |

0 errors in every run. Single-run p99 values vary by about 1 ms between runs on this laptop
(the generator shares the CPU); compare rows, not decimals.

### Two replicas on the same laptop (audit on, approval-many, 64 connections each, 20 s)

| Replica | req/s | p50 / p99 ms |
|---|---:|---|
| A | 15,080 | 4.06 / 10.82 |
| B | 14,531 | 4.22 / 11.36 |
| Together | 29,611 | |

1.7 times one replica, with two engines and two generators sharing 14 cores.

### Engine CPU and memory

A separate run on the same machine and build: one engine, audit on, `approval-many` at 64
connections for 20 s (16,311 req/s), with `ps -o rss=,%cpu=` sampled every 2 s:

| | Idle | Under load |
|---|---:|---:|
| Memory (resident) | 12 MB | 18-19 MB |
| CPU | 0 | 418-434% (about 4.3 of 14 cores) |

The rest of the 14 cores went to the load generator and the operating system. Memory grows with
the running totals (each allowed action of the last 24 hours, per replica, up to
`PDP_TOTALS_MAX_ENTRIES`); in this run they stayed small (see "does not show").

### Audit log verification

| Engine | Records in log | Answers received | `pdp audit-verify` |
|---|---:|---:|---|
| single replica, audit on (all runs + warm-up) | 3,900,972 | 3,900,972 | OK, chain and signatures intact |
| replica A | 331,549 | 331,549 | OK |
| replica B | 320,556 | 320,556 | OK |

No decision was answered without its audit record, and no record is missing or broken.

### In-process decision time (for comparison)

`cargo run --release -p action-firewall-pdp --example latency` on the same machine (one thread,
26 starter policies, no network, no audit): `decide` p50 64.7 us, p99 78.2 us, p99.9 148.2 us.
This is the policy evaluation alone; the tables above are what a caller sees over HTTP.

## Where the limits are

1. **One agent's writes are decided one after the other.** Running totals (`pdp/src/totals.rs`)
   are locked per agent and action while the policies are evaluated and the action is reserved,
   so two concurrent calls of the same agent cannot both slip under a cap (for example EUR 500,000
   a day). With policy evaluation at about 65-100 us, one agent doing one action tops out at about
   10,000 decisions per second per replica. Different agents, and an agent's different actions,
   are decided in parallel. (Before 2026-12-15 the lock was engine-wide, so every write waited for
   every other one: about 9,500 per second per replica whatever the number of agents.)
2. **The audit append.** `AuditLog::try_append` (`pdp/src/audit.rs`) serializes, hashes, signs
   and writes each record under one lock: the chain needs strict order. This caps one replica at
   about 17,000-19,000 audited decisions per second (many agents and reads, audit on, vs 33,000-
   42,000 with it off). Beyond that, add replicas: each has its own audit log.

## What this does and does not show

It shows:
- One engine replica on a laptop sustains over 16,000 audited decisions per second from many
  agents over HTTP with zero errors, and every decision is in a verifiable signed, hash-chained log.
- At 10,000 decisions per second, a caller sees p50 under 1 ms and p99 under 3 ms over loopback
  HTTP, audit log on.
- A second replica on the same machine adds about 70% more throughput.

It does not show:
- **A server or a cluster.** One laptop, macOS, loopback network. No real network hop, TLS,
  load balancer, Envoy or agentgateway in front.
- **An independent client.** The generator runs on the same 14 cores as the engine; a separate
  client machine would likely give higher numbers, not lower.
- **The gRPC ext_authz path (:9000).** Not measured: no gRPC load tool (`ghz`) was installed.
- **`POST /v0/mcp/check`.** Not measured separately (in process it costs about the same as decide).
- **Postgres running totals** (Enterprise, shared between replicas): each decision then does a
  database round trip; not measured. Neither are SPIFFE/mTLS, KMS checkpoints or OpenTelemetry export.
- **Long running totals.** The `allow` request reuses one `request_id` and the many-agents file
  repeats 2,048 ids, so the in-memory totals stay small. Each decision adds up that agent's and
  action's entries of the last 24 hours, so a very busy agent gets slower as its day fills up, and
  a replica holds at most `PDP_TOTALS_MAX_ENTRIES` (default 200,000) allowed actions a day before
  further allowed actions are denied (`running-totals-full`).
- **Fsync durability.** Each audit record is written with one `write` call (handed to the operating
  system before the answer goes out), not `fsync`ed per record.
- **Bigger policy sets or other request shapes.** Starter policies (26) and one sales-order request.
- **Long runs.** Runs of 20-30 s, about 4.5 million audited decisions in total; no hour-long soak.

## Reproduce

```bash
scripts/loadtest.sh            # about 15 minutes; results in target/loadtest/<timestamp>/
scripts/loadtest.sh --quick    # about 3 minutes, 64 connections only, no replica test
scripts/loadtest.sh --help     # ports, rates, durations, number of agents (env vars)
cargo run --release -p action-firewall-pdp --example latency   # in-process decision time
```

The script needs `cargo`, `jq`, `curl` and `lsof`. It uses `oha` from `PATH`, or installs it once
into `target/loadtest-tools` with `cargo install`. It refuses to start if ports 8181, 9000, 8282 or
9001 are taken (set `HTTP_PORT`, `GRPC_PORT`, `HTTP_PORT2`, `GRPC_PORT2`). Audit logs go to a temp
dir that is deleted at the end (`KEEP_AUDIT=1` keeps it; about 1.2 KB per decision).
