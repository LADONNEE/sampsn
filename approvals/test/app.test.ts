import assert from "node:assert/strict";
import { verify, createPublicKey } from "node:crypto";
import { test } from "node:test";
import type { AddressInfo } from "node:net";
import { createApp } from "../src/app.ts";
import { signerFromSeed } from "../src/signing.ts";
import { MemoryStore } from "../src/store.ts";

const SEED = Buffer.alloc(32, 9).toString("base64url");

function setup() {
  const sent: string[] = [];
  const server = createApp({
    store: new MemoryStore(null),
    signer: signerFromSeed(SEED),
    notify: async (event, r) => { sent.push(`${event}:${r.id}`); },
    approvers: new Map([
      ["tok-credit", { id: "u-3001", groups: ["credit-management"] }],
      ["tok-self", { id: "u-1007", groups: ["credit-management"] }],
      ["tok-sales", { id: "u-4001", groups: ["sales-management"] }],
    ]),
    tokenTtlSeconds: 3600,
  });
  server.listen(0);
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const call = async (method: string, path: string, body?: unknown, token?: string) => {
    const res = await fetch(base + path, {
      method,
      headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: res.status, body: (await res.json()) as any };
  };
  return { server, call, sent };
}

const request = {
  spec_version: "0.1", request_id: "req-1",
  actor: { agent: { id: "o2c-assistant" }, on_behalf_of: { id: "u-1007", roles: ["ar_clerk"] } },
  action: { verb: "release", name: "sales_order.release_credit_block" },
  resource: { system: "sap-s4", type: "sales_order", id: "4500012345" },
  amount: { value: 184000, currency: "EUR" }, justification: "Invoice paid",
};
const decision = {
  request_id: "req-1", outcome: "require_approval", policy_version: "sha256:x", reasons: ["credit-release-over-50k"],
  approval: { approver_group: "credit-management", fingerprint: "ab".repeat(32), sla_minutes: 240 },
};

test("open, approve, and get a token the engine can verify", async () => {
  const { server, call, sent } = setup();
  try {
    const opened = await call("POST", "/v0/approvals", { request, decision });
    assert.equal(opened.status, 201);
    const again = await call("POST", "/v0/approvals", { request, decision });
    assert.equal(again.body.id, opened.body.id, "same fingerprint reuses the pending approval");

    const ok = await call("POST", `/v0/approvals/${opened.body.id}/approve`, {}, "tok-credit");
    assert.equal(ok.status, 200);
    assert.equal(ok.body.status, "approved");
    const [v, payload, sig] = ok.body.token.split(".");
    assert.equal(v, "v1");
    const p = JSON.parse(Buffer.from(payload, "base64url").toString());
    assert.deepEqual([p.approver, p.group, p.fingerprint], ["u-3001", "credit-management", "ab".repeat(32)]);
    const pub = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: signerFromSeed(SEED).publicKey }, format: "jwk" });
    assert.ok(verify(null, Buffer.from(`v1.${payload}`), pub, Buffer.from(sig, "base64url")));
    assert.deepEqual(sent, [`requested:${opened.body.id}`, `approved:${opened.body.id}`]);

    const twice = await call("POST", `/v0/approvals/${opened.body.id}/approve`, {}, "tok-credit");
    assert.equal(twice.status, 409);
  } finally {
    server.close();
  }
});

test("four eyes, group membership, authentication and rejection rules", async () => {
  const { server, call } = setup();
  try {
    const { body } = await call("POST", "/v0/approvals", { request, decision });
    assert.equal((await call("POST", `/v0/approvals/${body.id}/approve`, {}, "tok-self")).status, 403);
    assert.equal((await call("POST", `/v0/approvals/${body.id}/approve`, {}, "tok-sales")).status, 403);
    assert.equal((await call("POST", `/v0/approvals/${body.id}/approve`, {}, "nope")).status, 401);
    assert.equal((await call("POST", `/v0/approvals/${body.id}/reject`, {}, "tok-credit")).status, 400);
    const rej = await call("POST", `/v0/approvals/${body.id}/reject`, { comment: "Customer still on hold" }, "tok-credit");
    assert.equal(rej.body.status, "rejected");
    assert.equal(rej.body.token, null);
    assert.equal((await call("GET", "/v0/approvals?status=pending")).body.approvals.length, 0);
  } finally {
    server.close();
  }
});

test("refuses decisions that do not need approval", async () => {
  const { server, call } = setup();
  try {
    const r = await call("POST", "/v0/approvals", { request, decision: { ...decision, outcome: "allow" } });
    assert.equal(r.status, 422);
  } finally {
    server.close();
  }
});
