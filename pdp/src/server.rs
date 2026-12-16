//! The `pdp` command: CLI and decision service, shared by both editions.
//!
//! The Community edition runs it with [`Community`]. The Enterprise edition passes its own
//! [`Edition`], which adds SPIFFE identity with mutual TLS, KMS-signed audit checkpoints, shared
//! running totals in Postgres, the licence check and extra subcommands. Every hook has a
//! Community default; settings that only the Enterprise edition understands make the Community
//! binary refuse to start, so a hardened configuration never silently runs unprotected.

use crate::{
    approval::ApprovalVerifier,
    audit::{self, AuditLog},
    extauthz::ExtAuthz,
    http,
    identity::IdentityResolver,
    peer::PeerInfo,
    totals::SharedTotals,
    BoxFut, Engine, McpMapping,
};
use envoy_types::ext_authz::v3::pb::AuthorizationServer;
use std::{net::SocketAddr, sync::Arc, sync::OnceLock};

/// What runs at shutdown, after the servers stopped (e.g. the final KMS checkpoint).
pub type ShutdownHook = Box<dyn FnOnce() -> BoxFut<'static, ()> + Send>;

/// The gRPC (ext_authz) server, ready to serve.
pub type GrpcRouter = tonic::transport::server::Router;

/// Settings only the Enterprise edition understands, and what they turn on.
pub const ENTERPRISE_SETTINGS: &[(&str, &str)] = &[
    ("PDP_SPIFFE_TRUST_DOMAIN", "SPIFFE agent identity"),
    ("PDP_TLS_CERT", "mutual TLS"),
    ("PDP_AUDIT_CHECKPOINT_SIGNER", "KMS-signed audit checkpoints"),
    ("PDP_DATABASE_URL", "running totals shared in Postgres"),
];

/// Hooks an edition adds to the decision service. Defaults = Community behaviour.
pub trait Edition: Send + Sync + 'static {
    /// `community` or `enterprise`; shown on `/healthz` and in the start-up log.
    fn name(&self) -> &'static str {
        "community"
    }

    /// Extra lines for the usage text.
    fn usage(&self) -> &'static str {
        ""
    }

    /// Edition subcommands; `None` = not one of ours.
    fn command(&self, _args: &[String]) -> Option<anyhow::Result<()>> {
        None
    }

    /// Called first when serving: check settings, log the licence state.
    fn preflight(&self) -> anyhow::Result<()> {
        for (var, what) in ENTERPRISE_SETTINGS {
            if std::env::var_os(var).is_some() {
                anyhow::bail!("{var} turns on {what}, which needs the Enterprise edition; unset it to run Community");
            }
        }
        if std::env::var_os("PDP_LICENSE").is_some() || std::env::var_os("PDP_LICENSE_FILE").is_some() {
            tracing::info!("PDP_LICENSE is ignored: the Community edition needs no licence");
        }
        Ok(())
    }

    /// Running totals shared by every replica.
    fn shared_totals(&self) -> BoxFut<'_, anyhow::Result<Option<Arc<dyn SharedTotals>>>> {
        Box::pin(async { Ok(None) })
    }

    /// Caller identity rules.
    fn identity(&self) -> anyhow::Result<Option<Arc<dyn IdentityResolver>>> {
        Ok(None)
    }

    /// Background work on the audit log once it is open; returns what to run at shutdown.
    fn start_audit<'a>(
        &'a self,
        _audit: Option<&'a Arc<AuditLog>>,
    ) -> BoxFut<'a, anyhow::Result<Option<ShutdownHook>>> {
        Box::pin(async { Ok(None) })
    }

    /// Extra `/healthz` fields.
    fn health(&self) -> Option<Arc<dyn Fn() -> serde_json::Map<String, serde_json::Value> + Send + Sync>> {
        None
    }

    /// Serve both ports over the edition's own transport (mutual TLS). `None` = plain TCP.
    fn serve(
        &self,
        _http_addr: SocketAddr,
        _grpc_addr: SocketAddr,
        _state: http::AppState,
        _grpc: GrpcRouter,
    ) -> Option<BoxFut<'static, anyhow::Result<()>>> {
        None
    }
}

/// The Community edition: every default.
pub struct Community;
impl Edition for Community {}

static EDITION: OnceLock<&'static str> = OnceLock::new();

/// Edition of the running binary, for `/healthz`.
pub fn edition_label() -> &'static str {
    EDITION.get().copied().unwrap_or("community")
}

const USAGE: &str = "usage:
  pdp                                  run the decision service (configured by PDP_* env vars)
  pdp keygen                           print a new Ed25519 key pair (seed + public key, base64url)
  pdp audit-verify <log>... [pubkey] [--checkpoint-key <pem file or PEM>]
                                       check the hash chain, with a key every record signature,
                                       with --checkpoint-key every KMS checkpoint signature
  pdp audit-report <log>... [--since <RFC 3339 or epoch ms>] [--examples N]
                                       summarise decisions; in shadow mode, what would have
                                       been blocked or sent for approval, by policy/agent/system
  pdp audit-cat <log>                  print a log as is (to copy it out of the container)
  pdp pins [mapping.json]              fetch the upstream MCP server's tools (mapping's upstream,
                                       default $PDP_MAPPING) and print their pins to review  <log>... is one or more files, or folders of *.jsonl files: one per engine replica";

/// `pdp pins`: the upstream's tools now, with their hashes and how they compare with the pins.
fn print_pins(m: &McpMapping) -> anyhow::Result<()> {
    let up = m
        .upstream
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("the mapping has no \"upstream\""))?;
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let tools = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(crate::pins::list_tools(&crate::pins::http_client()?, up))?;
    let mut pins = serde_json::Map::new();
    for t in &tools {
        let Some(name) = t["name"].as_str() else { continue };
        let hash = crate::pins::tool_hash(t);
        let was = match m.pins.get(name) {
            Some(p) if *p == hash => "unchanged",
            Some(_) => "CHANGED",
            None => "new",
        };
        let desc: String = t["description"].as_str().unwrap_or("").chars().take(100).collect();
        eprintln!("{was:>9}  {name}: {desc}");
        pins.insert(name.to_owned(), serde_json::json!(hash));
    }
    for name in m.pins.keys().filter(|k| !pins.contains_key(*k)) {
        eprintln!("  REMOVED  {name}");
    }
    eprintln!("Review each tool (description, inputSchema, _meta) before pasting \"pins\" into the mapping.");
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({ "pins": pins }))?
    );
    Ok(())
}

fn env(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_owned())
}

/// Entry point of the `pdp` binary.
pub fn main(edition: impl Edition) -> anyhow::Result<()> {
    let _ = EDITION.set(edition.name());
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(r) = edition.command(&args) {
        return r;
    }
    let usage = || format!("{USAGE}{}", edition.usage());
    match args.first().map(String::as_str) {
        None | Some("serve") => serve(edition),
        Some("pins") => {
            let path = match args.get(1) {
                Some(p) => p.clone(),
                None => std::env::var("PDP_MAPPING").map_err(|_| anyhow::anyhow!("{}", usage()))?,
            };
            print_pins(&McpMapping::from_json(&std::fs::read_to_string(&path)?)?)
        }
        Some("keygen") => {
            let seed = audit::generate_seed()?;
            let key = audit::signing_key_from_b64(&seed)?;
            println!(
                "seed (keep secret): {seed}\npublic key:         {}",
                audit::public_key_b64(&key)
            );
            Ok(())
        }
        Some("audit-verify") => {
            let mut positional = Vec::new();
            let mut cp_pem = None;
            let mut rest = args[1..].iter();
            while let Some(a) = rest.next() {
                if a == "--checkpoint-key" {
                    let file = rest.next().ok_or_else(|| anyhow::anyhow!("{}", usage()))?;
                    // A path, or the PEM itself (handy with `kubectl exec` into a distroless image).
                    cp_pem = Some(if file.starts_with("-----BEGIN") {
                        file.clone()
                    } else {
                        std::fs::read_to_string(file)?
                    });
                } else {
                    positional.push(a.clone());
                }
            }
            let (logs, other) = crate::report::log_paths(&positional)?;
            if logs.is_empty() || other.len() > 1 {
                anyhow::bail!("{}", usage());
            }
            let pubkey = other.first().map(String::as_str);
            let sigs = if pubkey.is_some() {
                "chain and signatures"
            } else {
                "chain"
            };
            // Check every file, even after a failure, so the output names each broken one.
            let (mut records, mut broken) = (0u64, 0usize);
            for path in &logs {
                let name = path.display();
                match audit::verify_file_with(path, pubkey, cp_pem.as_deref()) {
                    Ok(r) => {
                        records += r.records;
                        if logs.len() > 1 {
                            println!("ok {name}: {} records", r.records);
                        }
                        if cp_pem.is_some() {
                            let tail = r.unanchored;
                            let prefix = if logs.len() > 1 {
                                format!("   {name}: ")
                            } else {
                                String::new()
                            };
                            println!(
                                "{prefix}KMS checkpoints: {} verified, records 1..{} anchored, {tail} newer records not yet anchored",
                                r.checkpoints, r.anchored_upto
                            );
                        }
                    }
                    Err(e) => {
                        broken += 1;
                        eprintln!("TAMPERED: {name}: {e}");
                    }
                }
            }
            if broken > 0 {
                eprintln!("{broken} of {} logs failed verification", logs.len());
                std::process::exit(2)
            }
            if logs.len() > 1 {
                println!("OK: {} logs, {records} records, {sigs} intact", logs.len());
            } else {
                println!("OK: {records} records, {sigs} intact");
            }
            Ok(())
        }
        Some("audit-report") => {
            let (mut positional, mut since, mut examples) = (Vec::new(), None, 20usize);
            let mut rest = args[1..].iter();
            while let Some(a) = rest.next() {
                match a.as_str() {
                    "--since" | "--examples" => {
                        let v = rest.next().ok_or_else(|| anyhow::anyhow!("{}", usage()))?;
                        if a == "--since" {
                            since = Some(parse_since(v)?);
                        } else {
                            examples = v.parse()?;
                        }
                    }
                    s if s.starts_with("--") => anyhow::bail!("{}", usage()),
                    _ => positional.push(a.clone()),
                }
            }
            let (logs, other) = crate::report::log_paths(&positional)?;
            if logs.is_empty() || !other.is_empty() {
                anyhow::bail!("{}", usage());
            }
            let r = crate::report::report_files(&logs, since, examples)?;
            println!("{}", serde_json::to_string_pretty(&r)?);
            Ok(())
        }
        Some("audit-cat") => {
            let path = args.get(1).ok_or_else(|| anyhow::anyhow!("{}", usage()))?;
            std::io::copy(&mut std::fs::File::open(path)?, &mut std::io::stdout().lock())?;
            Ok(())
        }
        Some(_) => {
            eprintln!("{}", usage());
            std::process::exit(64)
        }
    }
}

/// Epoch milliseconds, or a UTC date/time: 2026-12-01 or 2026-12-01T08:30:00Z.
pub fn parse_since(v: &str) -> anyhow::Result<u64> {
    if let Ok(ms) = v.parse::<u64>() {
        return Ok(ms);
    }
    let bad = || anyhow::anyhow!("--since {v:?}: use epoch ms, YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ (UTC)");
    let (date, clock) = match v.split_once('T') {
        Some((d, c)) => (d, c.strip_suffix('Z').ok_or_else(bad)?),
        None => (v, "00:00:00"),
    };
    let d: Vec<i64> = date
        .split('-')
        .map(|x| x.parse())
        .collect::<Result<_, _>>()
        .map_err(|_| bad())?;
    let c: Vec<i64> = clock
        .split(':')
        .map(|x| x.parse())
        .collect::<Result<_, _>>()
        .map_err(|_| bad())?;
    let (&[y, m, day], &[hh, mm, ss]) = (d.as_slice(), c.as_slice()) else {
        return Err(bad());
    };
    anyhow::ensure!((1..=12).contains(&m) && (1..=31).contains(&day), bad());
    // Days from civil (Howard Hinnant's algorithm).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + hh * 3600 + mm * 60 + ss;
    anyhow::ensure!(secs >= 0, bad());
    Ok(secs as u64 * 1000)
}

#[tokio::main]
async fn serve(edition: impl Edition) -> anyhow::Result<()> {
    use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, Layer};
    // Several dependencies bring rustls; pin one process-wide crypto provider.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let filter = || tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    let otel = crate::otel::init()?;
    let (otel, otel_layer) = match otel {
        // Spans only: log events (which carry the acting person and amounts) stay in stdout logs.
        Some((o, l)) => (
            Some(o),
            Some(
                l.with_filter(filter())
                    .with_filter(tracing_subscriber::filter::filter_fn(|m| m.is_span())),
            ),
        ),
        None => (None, None),
    };
    tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer().json().with_filter(filter()))
        .with(otel_layer)
        .init();
    if otel.is_some() {
        tracing::info!("OpenTelemetry export on (OTLP over HTTP)");
    }
    edition.preflight()?;

    let policy_dir = env("PDP_POLICY_DIR", "policies/starter");
    let approvals = ApprovalVerifier::from_b64_list(&env("PDP_APPROVAL_PUBKEYS", ""))?;
    let approvals_on = approvals.is_configured();
    let totals = Arc::new(crate::totals::Totals::from_env()?);
    let shared_totals = edition.shared_totals().await?;
    if let Some(s) = &shared_totals {
        tracing::info!(backend = s.backend(), "running totals shared by every replica");
    }
    let mut engine = Engine::from_dir(&policy_dir)?
        .with_approvals(approvals)
        .with_totals(totals.clone());
    if let Some(s) = &shared_totals {
        engine = engine.with_shared_totals(s.clone());
    }
    if let Some(d) = crate::delegation::Delegation::from_env()? {
        tracing::info!(
            mode = d.mode.label(),
            max_depth = d.max_depth,
            ttl_secs = d.ttl_secs,
            "agents may hire agents (delegation grants)"
        );
        engine = engine.with_delegation(Arc::new(d));
    }
    let mapping = Arc::new(match std::env::var("PDP_MAPPING") {
        Ok(path) => McpMapping::from_json(&std::fs::read_to_string(&path)?)?,
        Err(_) => McpMapping::from_json(r#"{"system":"default"}"#)?,
    });
    let pins = mapping.pins().map(Arc::new);
    if let Some(p) = &pins {
        tracing::info!(system = %p.system, pinned = mapping.pins.len(), "MCP tools are checked against their pins");
        engine = engine.with_pins(p.clone());
        p.spawn();
    }
    let engine = Arc::new(engine);
    let audit = match std::env::var("PDP_AUDIT_LOG") {
        Ok(path) => {
            let key = std::env::var("PDP_AUDIT_KEY")
                .ok()
                .map(|s| audit::signing_key_from_b64(&s))
                .transpose()?;
            if let Some(k) = &key {
                tracing::info!(audit_public_key = %audit::public_key_b64(k), "audit records are signed");
            }
            // Running totals survive a restart: rebuild the last 24 hours from the audit log.
            if shared_totals.is_none() {
                let restored = totals.restore_from_audit(std::path::Path::new(&path), crate::totals::now_ms())?;
                tracing::info!(restored, "running totals rebuilt from the audit log");
            }
            Some(Arc::new(AuditLog::open(&path, key)?))
        }
        Err(_) => None,
    };
    let on_shutdown = edition.start_audit(audit.as_ref()).await?;
    let http_addr: SocketAddr = env("PDP_HTTP_ADDR", "0.0.0.0:8181").parse()?;
    let grpc_addr: SocketAddr = env("PDP_GRPC_ADDR", "0.0.0.0:9000").parse()?;

    tracing::info!(
        edition = edition.name(),
        policy_dir,
        policy_version = engine.policy_version(),
        policies = engine.policy_count(),
        approvals = approvals_on,
        audit = audit.is_some(),
        %http_addr,
        %grpc_addr,
        "action-firewall PDP starting"
    );

    let identity = edition.identity()?;

    let mode = Arc::new(crate::shadow::Mode::from_env()?);
    if mode.label() != "enforce" {
        tracing::warn!(mode = mode.label(), shadow_systems = ?mode.systems, "SHADOW MODE: policy decisions are recorded but not enforced");
    }

    let redeemer = crate::redeem::Redeemer::from_env()?.map(Arc::new);
    if redeemer.is_none() && approvals_on {
        tracing::warn!("PDP_APPROVALS_URL not set: approval tokens can be reused until they expire");
    }

    let state = http::AppState {
        engine: engine.clone(),
        mapping: mapping.clone(),
        audit: audit.clone(),
        extra_health: edition.health(),
        identity: identity.clone(),
        redeemer: redeemer.clone(),
        mode: mode.clone(),
    };
    let ext_authz = AuthorizationServer::new(ExtAuthz {
        engine,
        mapping,
        audit: audit.clone(),
        identity,
        redeemer,
        mode,
    });
    let grpc = tonic::transport::Server::builder().add_service(ext_authz);

    match edition.serve(http_addr, grpc_addr, state.clone(), grpc.clone()) {
        Some(served) => served.await?,
        None => {
            let listener = tokio::net::TcpListener::bind(http_addr).await?;
            let app = http::router(state).into_make_service_with_connect_info::<PeerInfo>();
            let http_srv = axum::serve(listener, app).with_graceful_shutdown(shutdown());
            let grpc_srv = grpc.serve_with_shutdown(grpc_addr, shutdown());
            tokio::try_join!(async { http_srv.await.map_err(anyhow::Error::from) }, async {
                grpc_srv.await.map_err(anyhow::Error::from)
            })?;
        }
    }
    // E.g. anchor whatever was written since the last checkpoint before exiting.
    if let Some(hook) = on_shutdown {
        hook().await;
    }
    if let Some(o) = otel {
        // Blocking flush: off the async runtime.
        let _ = tokio::task::spawn_blocking(move || o.shutdown()).await;
    }
    Ok(())
}

/// Ctrl-C, or SIGTERM from Kubernetes / Docker when the pod stops.
pub async fn shutdown() {
    #[cfg(unix)]
    {
        let mut term =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(test)]
mod tests {
    #[test]
    fn since_dates() {
        assert_eq!(super::parse_since("1970-01-01").unwrap(), 0);
        assert_eq!(super::parse_since("2026-12-01T00:00:00Z").unwrap(), 1_796_083_200_000);
        assert_eq!(super::parse_since("1796083200000").unwrap(), 1_796_083_200_000);
        assert!(super::parse_since("yesterday").is_err());
    }
}
