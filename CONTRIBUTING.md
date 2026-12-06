# Contributing

Thanks for helping. Bug reports, fixes, connectors, rule examples and docs are all welcome.

## Before you start

- **Bugs:** open an issue with the version, your configuration (without secrets) and the
  decision you expected. Questions go to Discussions.
- **Security issues:** never in a public issue; see [SECURITY.md](SECURITY.md).
- **Larger changes** (new endpoints, changes to the action format in `spec/`): open an issue
  first so we can agree on the design.

## Contributor Licence Agreement

Every contributor signs the [CLA](CLA.md) once; a bot asks on your first pull request and you
sign by replying with a comment. Companies can sign a corporate CLA for their employees.

Why a CLA and not only a sign-off: this project is maintained by LADONNEE Consulting, which also
sells an Enterprise edition built on it. The CLA lets us ship your contribution in both editions
and keep the licence of future versions flexible. In return we promise that **every
contribution will always stay available under an OSI-approved open source licence**.

## Making a change

1. Fork, branch from `main`, keep pull requests small and focused.
2. Run the checks for the parts you touched:
   - Rust: `cargo fmt --all --check && cargo clippy --all-targets -- -D warnings && cargo test --all`
   - Approvals: `cd approvals && npm ci && npm run typecheck && npm test`
   - Connectors and SDK: `pip install -e sdk/connector-py -e "connectors/sap-o2c[dev]" -e connectors/salesforce && pytest -q connectors`
3. Add a test for every fix or feature. Decisions are security-relevant: say in the pull request
   how a change could let an action through that should be denied, and why it does not.
4. Describe the change in plain words; link the issue.

## Licence

By contributing you agree that your contribution is licensed under the Apache License 2.0 and
under the terms of the CLA.

## Governance

LADONNEE Consulting maintains the project and decides what is merged. We review pull requests
as time allows; there is no response-time promise outside a support contract.
