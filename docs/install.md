# Install

Everything runs in the customer's own account. No data leaves it; the engine makes no outbound calls
(the approvals service calls only the webhook you configure).

Two key pairs are needed. Generate them with the engine image:

```
docker run --rm ghcr.io/ladonnee/action-firewall-pdp:<version> keygen   # pair 1: approvals
docker run --rm ghcr.io/ladonnee/action-firewall-pdp:<version> keygen   # pair 2: audit
```

## Kubernetes (EKS, AKS, GKE): Helm

```
kubectl create namespace action-firewall
kubectl -n action-firewall create secret generic action-firewall-keys \
  --from-literal=approval-signing-seed=<pair 1 seed> \
  --from-literal=approval-public-key=<pair 1 public key> \
  --from-literal=audit-signing-seed=<pair 2 seed> \
  --from-literal=approvers='{"<token>":{"id":"u-3001","groups":["credit-management"]}}' \
  --from-literal=license=<licence token, optional>

helm install af oci://ghcr.io/ladonnee/charts/action-firewall --version <version> \
  -n action-firewall --set secrets.existingSecret=action-firewall-keys
```

What you get:

| Component | Kind | Port | Notes |
|---|---|---|---|
| Decision engine (`pdp`) | StatefulSet, 2 replicas, PDB | 8181 HTTP, 9000 ext_authz gRPC | one audit volume per replica |
| Approvals service | Deployment, 1 replica (more with Postgres) | 8282 HTTP | JSON store on a volume, or Postgres ([enterprise.md](enterprise.md)) |
| Policies | ConfigMap | | starter packs; replace with `policies.files` |

Check it:

```
kubectl -n action-firewall port-forward svc/af-action-firewall-pdp 8181 &
curl -s localhost:8181/healthz
kubectl -n action-firewall exec af-action-firewall-pdp-0 -- /usr/local/bin/pdp audit-verify /var/lib/action-firewall/audit.jsonl
```

Point the gateway's ext_authz filter at `af-action-firewall-pdp:9000` (see `examples/agentgateway`).
Images are signed with Sigstore cosign (keyless, GitHub OIDC); verify with
`cosign verify ghcr.io/ladonnee/action-firewall-pdp:<version> --certificate-identity-regexp 'https://github.com/LADONNEE/action-firewall-core/' --certificate-oidc-issuer https://token.actions.githubusercontent.com`.

## Single VM: Docker Compose

```
cd deploy/compose
cp .env.example .env    # fill in the keys
docker compose up -d
```

Ports bind to 127.0.0.1 only; put your gateway or reverse proxy in front.


## Upgrades and backups

- Policies are files: keep them in git and roll them out with `helm upgrade`.
- Back up the audit volumes (append-only, verifiable with `audit-verify`) and the approvals volume.
- Rotate the approval key pair by deploying the new public key first, then the new seed.
