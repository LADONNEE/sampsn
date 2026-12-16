# CLAUDE.md: sampsn (Community edition)

SAMPSN ("Some Agents May Pass, Some Not") is an agent action firewall: Rust decision engine with
Cedar policies (`pdp/`), TypeScript approvals service (`approvals/`), Python connector SDK and
connectors (`sdk/`, `connectors/`), signed hash-chained audit log, Helm and Compose packaging
(`deploy/`). Apache 2.0.

## This repository is generated

- Every file here is produced by an export from LADONNEE's main repository and replaced on each
  sync ("Sync from ..." commits). Maintainers make changes in the main repository and re-export;
  never edit this repository by hand.
- Pull requests from contributors are welcome; maintainers port accepted changes to the main
  repository so the next sync keeps them.
- Only Community (Apache 2.0) code belongs here. Never add code or docs from the Enterprise
  edition; `docs/enterprise.md` describes what it adds.
- Images and the Helm chart are named `sampsn`; crates, env vars and paths keep the technical name `action-firewall`.

## Contributing

- Every commit needs a DCO sign-off (`git commit -s`); the `dco` check on every pull request looks for it.
- Checks before a pull request (see CONTRIBUTING.md):
  - Rust: `cargo fmt --all --check && cargo clippy --all-targets -- -D warnings && cargo test --all`
  - Approvals: `cd approvals && npm ci && npm run typecheck && npm test`
  - Connectors: `pip install -e sdk/connector-py -e "connectors/sap-o2c[dev]" -e connectors/salesforce -e connectors/bunny -e connectors/x402-relay && pytest -q connectors`
  - Demos: `examples/o2c-demo/run.sh --all`, `examples/cdn-deploy/run.sh`
- Never commit keys, tokens or passwords.
