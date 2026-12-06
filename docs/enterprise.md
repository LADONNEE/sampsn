# SAMPSN Enterprise edition

The Enterprise edition is built on this Community engine and sold by LADONNEE Consulting as a
subscription, directly or through the AWS, Azure and Google Cloud marketplaces. It runs in your
own account like the Community edition.

What it adds:

- **Agent identity:** agents and gateways prove who they are with SPIFFE/SPIRE certificates over
  mutual TLS; a request that names another agent is denied.
- **Audit anchored in your key service:** the audit chain head is signed by AWS KMS, Azure Key
  Vault / Managed HSM or Google Cloud KMS, so the log cannot be rewritten without the HSM.
  Anyone can verify those checkpoints with the Community `pdp audit-verify --checkpoint-key`.
- **High availability:** approvals and per-agent running totals in Postgres, shared by every replica.
- **Company sign-in for approvers:** OpenID Connect with Entra ID, Okta or Google.
- **Rule packs and connectors:** finance, credit, procurement and industry packs; production
  connectors for SAP S/4HANA, ECC and Salesforce.
- **Support** with a service level, and compliance evidence exports.

The Helm chart in this repository installs both editions: point `image.pdp` and
`image.approvals` at the Enterprise images and set the options marked `[Enterprise]` in
`values.yaml`. The Community images refuse to start with those options, so a hardened
configuration never runs silently without its protection.
