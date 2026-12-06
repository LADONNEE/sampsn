//! `pdp`, Community edition. See `server.rs`.

fn main() -> anyhow::Result<()> {
    pdp::server::main(pdp::server::Community)
}
