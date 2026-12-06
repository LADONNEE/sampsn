// Approvals service HTTP API.
//
//   POST /v0/approvals                {request, decision}  -> open (or reuse) a pending approval
//   GET  /v0/approvals?status=pending                       -> list
//   GET  /v0/approvals/:id                                  -> one record; carries `token` once approved
//   POST /v0/approvals/:id/approve    {comment?}           -> approver only (Bearer token)
//   POST /v0/approvals/:id/reject     {comment}            -> approver only
//   POST /v0/approvals/:id/redeem     {fingerprint, request_id} -> engine only (Bearer redeem token):
//        marks an approved request as used; a second redeem fails, so each approval works once
//   GET  /                                                  -> approval inbox page
//
// Surfaces. Without TLS one server serves everything ("all"). With mutual TLS (see main.ts):
//   - "workloads" (SPIFFE mTLS port): connectors open approvals and poll the ones they opened;
//     only callers in `workloadCallers` get in, and each sees only its own approvals and tokens.
//   - "people" (inbox port): approvers list, approve and reject; opening is not possible there and
//     approval tokens are never shown, so a token only ever reaches the connector that asked.
//
// Approvers are configured with a bearer token each and the groups they may approve for.
// The four-eyes rule is enforced twice: here (no self-approval) and again in the engine's policies.

import { randomUUID, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { TLSSocket } from "node:tls";
import { INBOX_HTML } from "./inbox.ts";
import type { Notifier } from "./notify.ts";
import type { Signer } from "./signing.ts";
import type { Store } from "./store.ts";
import { noTelemetry, type Telemetry } from "./telemetry.ts";
import type { ActionRequest, ApprovalRecord, Decision } from "./types.ts";

export interface Approver {
  id: string;
  groups: string[];
}

export interface AppConfig {
  store: Store;
  signer: Signer;
  notify: Notifier;
  approvers: Map<string, Approver>; // bearer token -> approver
  tokenTtlSeconds: number;
  now?: () => Date;
  /** SPIFFE IDs allowed on the workloads surface (connectors). */
  workloadCallers?: string[];
  /** Shared secret the engine presents to redeem approvals (single use). */
  redeemToken?: string;
  /** /auth/* routes of company sign-in (oidc.ts). */
  auth?: { handle(req: IncomingMessage, res: ServerResponse, url: URL): Promise<boolean> };
  /** Approver from a signed-in session (OIDC), if any; see oidc.ts. */
  sessionApprover?: (req: IncomingMessage) => Approver | null;
  /** Accept approver bearer tokens (APPROVERS). Default true; false once company sign-in is on. */
  allowBearerApprovers?: boolean;
  /** OpenTelemetry export (telemetry.ts); off by default. */
  telemetry?: Telemetry;
  /** Origin of the inbox (e.g. https://approvals.acme.com): cookie-authenticated POSTs must come from it. */
  publicOrigin?: string;
}

export type Surface = "all" | "people" | "workloads";

/** SPIFFE ID (URI SAN) of the verified client certificate, if any. */
export function peerSpiffeId(req: IncomingMessage): string | null {
  const sock = req.socket as TLSSocket;
  if (typeof sock.getPeerCertificate !== "function" || !sock.authorized) return null;
  const san = sock.getPeerCertificate()?.subjectaltname ?? "";
  const uri = san.split(",").map((s) => s.trim()).find((s) => s.startsWith("URI:spiffe://"));
  return uri ? uri.slice(4) : null;
}

function safeEqual(a: string, b: string): boolean {
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

class HttpError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function readJson(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const c of req) {
    size += (c as Buffer).length;
    if (size > 256 * 1024) throw new HttpError(413, "body too large");
    chunks.push(c as Buffer);
  }
  if (chunks.length === 0) return {};
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new HttpError(400, "body is not JSON");
  }
}

function send(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
}

export function createApp(cfg: AppConfig): Server {
  return createServer(createHandler(cfg, "all"));
}

export function createHandler(
  cfg: AppConfig,
  surface: Surface,
  peerOf: (req: IncomingMessage) => string | null = peerSpiffeId,
): (req: IncomingMessage, res: ServerResponse) => Promise<void> {
  const now = cfg.now ?? (() => new Date());

  function approverFrom(req: IncomingMessage): Approver {
    const fromSession = cfg.sessionApprover?.(req) ?? null;
    if (fromSession) {
      // Cookie-authenticated: refuse cross-site requests (CSRF) on top of SameSite=Lax.
      const origin = req.headers.origin;
      if (cfg.publicOrigin && origin && origin !== cfg.publicOrigin) throw new HttpError(403, "cross-site request refused");
      if (req.headers["x-requested-with"] !== "approvals-inbox") throw new HttpError(403, "missing x-requested-with");
      return fromSession;
    }
    const auth = req.headers.authorization ?? "";
    const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
    if (token && cfg.allowBearerApprovers !== false) {
      const a = cfg.approvers.get(token);
      if (a) return a;
    }
    throw new HttpError(401, cfg.sessionApprover ? "sign in first (/auth/login)" : "unknown approver");
  }

  async function redeem(id: string, req: IncomingMessage, body: unknown): Promise<ApprovalRecord> {
    const auth = req.headers.authorization ?? "";
    const given = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
    const fail = (status: number, result: string, msg: string): never => {
      tel.redeemed(result);
      tel.annotate(req, { "approval.id": id, "approval.redeem": result });
      throw new HttpError(status, msg);
    };
    if (!cfg.redeemToken || !safeEqual(given, cfg.redeemToken)) fail(401, "unauthorized", "engine only");
    const { fingerprint, request_id } = (body ?? {}) as { fingerprint?: string; request_id?: string };
    const r = await cfg.store.get(id);
    if (!r) return fail(404, "not-found", "no such approval");
    if (!fingerprint || r.fingerprint !== fingerprint) fail(409, "wrong-action", "approval is for a different action");
    if (r.status === "used") fail(409, "already-used", `approval already used by ${r.used_by_request ?? "an earlier request"}`);
    if (r.status !== "approved") fail(409, `not-approved`, `approval is ${r.status}`);
    const next: ApprovalRecord = { ...r, status: "used", used_at: now().toISOString(), used_by_request: request_id ?? null };
    // Atomic: of two engines redeeming at once, exactly one gets it.
    const done = await cfg.store.transition(id, "approved", next);
    if (!done) return fail(409, "already-used", "approval already used");
    tel.redeemed("used");
    tel.annotate(req, { "approval.id": id, "approval.group": r.group, "approval.redeem": "used" });
    return done;
  }

  // People never see tokens in mutual-TLS mode; workloads only see their own records.
  function view(r: ApprovalRecord): ApprovalRecord {
    return surface === "people" ? { ...r, token: null } : r;
  }

  function caller(req: IncomingMessage): string | null {
    if (surface !== "workloads") return null;
    const id = peerOf(req);
    if (!id || !(cfg.workloadCallers ?? []).includes(id)) {
      throw new HttpError(403, `caller ${id ?? "(no SPIFFE certificate)"} may not use the approvals API`);
    }
    return id;
  }

  function visible(r: ApprovalRecord | undefined, who: string | null): ApprovalRecord | undefined {
    if (!r) return undefined;
    if (surface === "workloads" && r.opened_by !== who) return undefined;
    return r;
  }

  async function open(body: unknown, openedBy: string | null): Promise<{ record: ApprovalRecord; created: boolean }> {
    const { request, decision } = (body ?? {}) as { request?: ActionRequest; decision?: Decision };
    if (!request || !decision) throw new HttpError(400, "expected {request, decision}");
    if (decision.outcome !== "require_approval" || !decision.approval?.fingerprint) {
      throw new HttpError(422, "decision does not require approval");
    }
    const created = now();
    const sla = decision.approval.sla_minutes;
    const record: ApprovalRecord = {
      id: `apr-${randomUUID().slice(0, 8)}`,
      status: "pending",
      fingerprint: decision.approval.fingerprint,
      group: decision.approval.approver_group,
      requester: request.actor.on_behalf_of?.id ?? null,
      agent: request.actor.agent.id,
      action: request.action.name,
      system: request.resource.system,
      resource: `${request.resource.type} ${request.resource.id ?? ""}`.trim(),
      amount: request.amount ?? null,
      justification: request.justification ?? null,
      reasons: decision.reasons ?? [],
      message: decision.approval.message ?? null,
      request_id: request.request_id,
      policy_version: decision.policy_version,
      created_at: created.toISOString(),
      due_at: sla ? new Date(created.getTime() + sla * 60_000).toISOString() : null,
      decided_at: null,
      decided_by: null,
      comment: null,
      token: null,
      token_expires_at: null,
      opened_by: openedBy,
    };
    const res = await cfg.store.openPending(record);
    if (!res.created && (res.record.opened_by ?? null) !== openedBy) {
      throw new HttpError(409, "already pending, opened by another caller");
    }
    return res;
  }

  async function decide(id: string, approver: Approver, approve: boolean, body: unknown): Promise<ApprovalRecord> {
    const r = await cfg.store.get(id);
    if (!r) throw new HttpError(404, "no such approval");
    if (r.status !== "pending") throw new HttpError(409, `approval is already ${r.status}`);
    if (!approver.groups.includes(r.group)) throw new HttpError(403, `${approver.id} is not in ${r.group}`);
    if (r.requester && approver.id === r.requester) {
      throw new HttpError(403, "four-eyes rule: you cannot approve your own request");
    }
    const comment = typeof (body as { comment?: unknown })?.comment === "string" ? (body as { comment: string }).comment : null;
    if (!approve && !comment) throw new HttpError(400, "a rejection needs a comment");
    const at = now();
    const next: ApprovalRecord = { ...r, status: approve ? "approved" : "rejected", decided_at: at.toISOString(), decided_by: approver.id, comment };
    if (approve) {
      const exp = Math.floor(at.getTime() / 1000) + cfg.tokenTtlSeconds;
      next.token = cfg.signer.token({ approval_id: r.id, approver: approver.id, group: r.group, fingerprint: r.fingerprint, exp });
      next.token_expires_at = new Date(exp * 1000).toISOString();
    }
    const done = await cfg.store.transition(id, "pending", next);
    if (!done) throw new HttpError(409, "approval was decided meanwhile");
    return done;
  }

  const tel = cfg.telemetry ?? noTelemetry;
  return tel.wrap(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://localhost");
    const parts = url.pathname.split("/").filter(Boolean);
    try {
      if (req.method === "GET" && url.pathname === "/healthz") {
        return send(res, 200, { status: "ok", public_key: cfg.signer.publicKey, surface, store: cfg.store.backend });
      }
      if (cfg.auth && surface !== "workloads" && parts[0] === "auth" && (await cfg.auth.handle(req, res, url))) return;
      if (req.method === "GET" && url.pathname === "/" && surface !== "workloads") {
        res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
        res.end(INBOX_HTML);
        return;
      }
      if (parts[0] !== "v0" || parts[1] !== "approvals") throw new HttpError(404, "not found");
      const who = caller(req);
      if (req.method === "POST" && parts.length === 2) {
        if (surface === "people") throw new HttpError(404, "approvals are opened over mutual TLS on the workload port");
        const { record, created } = await open(await readJson(req), who);
        tel.annotate(req, { "approval.id": record.id, "approval.group": record.group, "approval.status": record.status, "approval.created": created });
        if (created) {
          tel.opened(record.group);
          void cfg.notify("requested", record);
        }
        return send(res, created ? 201 : 200, view(record));
      }
      if (req.method === "GET" && parts.length === 2) {
        const all = await cfg.store.list(url.searchParams.get("status") ?? undefined);
        const mine = surface === "workloads" ? all.filter((r) => r.opened_by === who) : all;
        return send(res, 200, { approvals: mine.map(view) });
      }
      if (req.method === "GET" && parts.length === 3) {
        const r = visible(await cfg.store.get(parts[2]), who);
        if (!r) throw new HttpError(404, "no such approval");
        return send(res, 200, view(r));
      }
      if (req.method === "POST" && parts.length === 4 && parts[3] === "redeem") {
        const r = await redeem(parts[2], req, await readJson(req));
        return send(res, 200, { id: r.id, status: r.status, used_at: r.used_at });
      }
      if (req.method === "POST" && parts.length === 4 && (parts[3] === "approve" || parts[3] === "reject")) {
        if (surface === "workloads") throw new HttpError(404, "approvers use the inbox, not the workload port");
        const approver = approverFrom(req);
        const r = await decide(parts[2], approver, parts[3] === "approve", await readJson(req));
        tel.annotate(req, { "approval.id": r.id, "approval.group": r.group, "approval.status": r.status });
        if (r.decided_at) {
          const secs = (Date.parse(r.decided_at) - Date.parse(r.created_at)) / 1000;
          tel.decided(r.group, r.status === "approved" ? "approved" : "rejected", Math.max(0, secs));
        }
        void cfg.notify(r.status === "approved" ? "approved" : "rejected", r);
        return send(res, 200, view(r));
      }
      throw new HttpError(404, "not found");
    } catch (e) {
      if (e instanceof HttpError) return send(res, e.status, { error: e.message });
      console.error(JSON.stringify({ msg: "internal error", error: String(e) }));
      return send(res, 500, { error: "internal error" });
    }
  });
}
