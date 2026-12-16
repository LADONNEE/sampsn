# Contributing

Thanks for helping. Bug reports, fixes, connectors, rule examples and docs are all welcome.

## Before you start

- **Bugs:** open an issue with the version, your configuration (without secrets) and the
  decision you expected. Questions go to Discussions.
- **Security issues:** never in a public issue; see [SECURITY.md](SECURITY.md).
- **Larger changes** (new endpoints, changes to the action format in `spec/`): open an issue
  first so we can agree on the design.

## Sign-off (Developer Certificate of Origin)

Every commit needs a sign-off line, which you add with `git commit -s`:

```
Signed-off-by: Jane Doe <jane@example.com>
```

By signing off you certify the [Developer Certificate of Origin 1.1](https://developercertificate.org/):
you wrote the change, or have the right to submit it under the project's open source licence.
A check on every pull request looks for the line. Forgot it? `git rebase --signoff main` and
push again.

## Making a change

1. Fork, branch from `main`, keep pull requests small and focused.
2. Run the checks for the parts you touched:
   - Rust: `cargo fmt --all --check && cargo clippy --all-targets -- -D warnings && cargo test --all`
   - Approvals: `cd approvals && npm ci && npm run typecheck && npm test`
   - Connectors and SDK: `pip install -e sdk/connector-py -e "connectors/sap-o2c[dev]" -e connectors/salesforce -e connectors/bunny -e connectors/x402-relay && pytest -q connectors`
3. Add a test for every fix or feature. Decisions are security-relevant: say in the pull request
   how a change could let an action through that should be denied, and why it does not.
4. Describe the change in plain words; link the issue.

## Licence

Contributions are accepted under the Apache License 2.0 ("inbound = outbound", section 5 of the
licence). LADONNEE Consulting, which maintains this project, also sells an Enterprise edition
built on it; the Apache licence allows that for everyone, including us.

## Governance

LADONNEE Consulting maintains the project and decides what is merged. We review pull requests
as time allows; there is no response-time promise outside a support contract.
