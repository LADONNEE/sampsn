// Configuration (env):
//   APPROVALS_PORT          default 8282
//   APPROVALS_STORE         JSON file for records (default: in memory); one replica only
//   OTEL_EXPORTER_OTLP_ENDPOINT  OpenTelemetry traces and metrics (OTLP/HTTP JSON); see telemetry.ts
//   APPROVALS_DATABASE_URL  Enterprise: Postgres instead (postgres://user:pass@host:5432/db?sslmode=require);
//                           any number of replicas. APPROVALS_DATABASE_CA_FILE: the server's CA (PEM)
//   APPROVAL_SIGNING_SEED   base64url Ed25519 seed (`pdp keygen`); its public key goes in PDP_APPROVAL_PUBKEYS
//   APPROVERS               JSON: {"<bearer token>": {"id": "u-3001", "groups": ["credit-management"]}}
//   APPROVAL_WEBHOOK_URL    optional Slack / Teams incoming webhook
//   APPROVALS_PUBLIC_URL    link used in notifications (default http://localhost:<port>)
//   APPROVAL_TOKEN_TTL_HOURS default 24
//   APPROVALS_REDEEM_TOKEN  shared secret the engine uses to redeem approvals (single use);
//                           give the engine the same value as PDP_APPROVALS_REDEEM_TOKEN
//
// Enterprise: company sign-in (OpenID Connect; see ee/oidc.ts and docs/approvals.md): OIDC_ISSUER, OIDC_CLIENT_ID,
// OIDC_CLIENT_SECRET, APPROVALS_SESSION_SECRET, OIDC_GROUP_MAP / OIDC_APPROVERS, OIDC_USER_CLAIM,
// OIDC_GROUPS_CLAIM. With sign-in on, APPROVERS bearer tokens are refused unless
// APPROVERS_ALLOW_TOKENS=true (e.g. for automation).
//
// Enterprise: mutual TLS (hardened option): with APPROVALS_TLS_CERT, APPROVALS_TLS_KEY and APPROVALS_TLS_BUNDLE
// (SPIFFE SVID files from spiffe-helper), connectors use APPROVALS_MTLS_PORT (default 8283) and must
// be listed in APPROVALS_SPIFFE_CALLERS (comma-separated SPIFFE IDs). APPROVALS_PORT then serves
// only people: the inbox, approve and reject. Approval tokens go only to the connector that asked.

import { createServer } from "node:http";
import { createHandler, type Approver } from "./app.ts";
import { webhookNotifier } from "./notify.ts";
import { signerFromSeed } from "./signing.ts";
import { edition, requireEnterprise } from "./edition.ts";
import { storeFromEnv } from "./store.ts";
import { telemetryFromEnv } from "./telemetry.ts";

const port = Number(process.env.APPROVALS_PORT ?? 8282);
const seed = process.env.APPROVAL_SIGNING_SEED;
if (!seed) {
  console.error("APPROVAL_SIGNING_SEED is required (generate one with `pdp keygen`)");
  process.exit(64);
}
const signer = signerFromSeed(seed);
const approvers = new Map<string, Approver>(Object.entries(JSON.parse(process.env.APPROVERS ?? "{}")));
const publicUrl = process.env.APPROVALS_PUBLIC_URL ?? `http://localhost:${port}`;

async function fail(e: unknown): Promise<never> {
  console.error(String(e instanceof Error ? e.message : e));
  process.exit(64);
}
const oidc = process.env.OIDC_ISSUER
  ? (await requireEnterprise("OIDC_ISSUER (company sign-in)").catch(fail)).oidcFromEnv(publicUrl)
  : null;
const telemetry = telemetryFromEnv();
const cfg = {
  store: await storeFromEnv().catch(fail),
  signer,
  notify: webhookNotifier(process.env.APPROVAL_WEBHOOK_URL, publicUrl),
  approvers,
  tokenTtlSeconds: Number(process.env.APPROVAL_TOKEN_TTL_HOURS ?? 24) * 3600,
  workloadCallers: (process.env.APPROVALS_SPIFFE_CALLERS ?? "").split(",").map((s) => s.trim()).filter(Boolean),
  redeemToken: process.env.APPROVALS_REDEEM_TOKEN || undefined,
  auth: oidc ?? undefined,
  sessionApprover: oidc?.sessionApprover,
  allowBearerApprovers: !oidc || process.env.APPROVERS_ALLOW_TOKENS === "true",
  publicOrigin: new URL(publicUrl).origin,
  telemetry,
};
// Kubernetes stops pods with SIGTERM: send what is buffered, then exit.
for (const sig of ["SIGTERM", "SIGINT"] as const) {
  process.once(sig, () => {
    void telemetry.flush().finally(() => process.exit(0));
  });
}
if (!cfg.redeemToken) {
  console.warn(JSON.stringify({ msg: "APPROVALS_REDEEM_TOKEN not set: approvals cannot be made single-use" }));
}
if (oidc) console.log(JSON.stringify({ msg: "company sign-in on", issuer: process.env.OIDC_ISSUER, bearer_tokens: cfg.allowBearerApprovers }));

const tlsCert = process.env.APPROVALS_TLS_CERT;
if (!tlsCert) {
  createServer(createHandler(cfg, "all")).listen(port, async () => {
    console.log(JSON.stringify({ msg: "approvals service listening", edition: await edition(), port, public_key: signer.publicKey, approvers: approvers.size }));
  });
} else {
  const { mtlsServer, waitForFiles } = await requireEnterprise("APPROVALS_TLS_CERT (mutual TLS)").catch(fail);
  const files = {
    cert: tlsCert,
    key: process.env.APPROVALS_TLS_KEY ?? "",
    bundle: process.env.APPROVALS_TLS_BUNDLE ?? "",
  };
  if (!files.key || !files.bundle) {
    console.error("APPROVALS_TLS_CERT needs APPROVALS_TLS_KEY and APPROVALS_TLS_BUNDLE");
    process.exit(64);
  }
  if (cfg.workloadCallers.length === 0) {
    console.error("mutual TLS needs APPROVALS_SPIFFE_CALLERS (SPIFFE IDs of the connectors allowed to open approvals)");
    process.exit(64);
  }
  const mtlsPort = Number(process.env.APPROVALS_MTLS_PORT ?? 8283);
  await waitForFiles(files, Number(process.env.APPROVALS_TLS_WAIT_SECS ?? 60));
  mtlsServer(files, createHandler(cfg, "workloads")).listen(mtlsPort, () => {
    console.log(JSON.stringify({ msg: "approvals workload port (mutual TLS)", port: mtlsPort, callers: cfg.workloadCallers }));
  });
  createServer(createHandler(cfg, "people")).listen(port, () => {
    console.log(JSON.stringify({ msg: "approvals inbox port", port, public_key: signer.publicKey, approvers: approvers.size }));
  });
}
