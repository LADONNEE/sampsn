//! action-firewall decision service (PDP).
//!
//! Turns an agent tool call into a vendor-neutral [`model::ActionRequest`],
//! evaluates it against Cedar policies and returns a [`model::Decision`]:
//! `allow`, `deny` or `require_approval`.

pub mod approval;
pub mod audit;
pub mod checkpoint;
pub mod cli;
pub mod delegation;
pub mod engine;
pub mod extauthz;
pub mod http;
pub mod identity;
pub mod mapping;
pub mod model;
pub mod otel;
pub mod peer;
pub mod pins;
pub mod redeem;
pub mod report;
pub mod server;
pub mod shadow;
pub mod totals;

pub use engine::Engine;
pub use mapping::McpMapping;

/// A boxed future, for the extension traits the Enterprise edition implements.
pub type BoxFut<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;
