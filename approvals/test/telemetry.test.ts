// OTLP/HTTP JSON export against a fake collector.
import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";
import { createApp } from "../src/app.ts";
import { signerFromSeed } from "../src/signing.ts";
import { MemoryStore } from "../src/store.ts";
import { telemetryFromEnv } from "../src/telemetry.ts";

test("spans join the caller's trace, metrics count approvals, people stay out", async () => {
  const got: { path: string; body: any }[] = [];
  const collector = createServer((req, res) => {
    let b = "";
    req.on("data", (c) => (b += c));
    req.on("end", () => {
      got.push({ path: req.url ?? "", body: JSON.parse(b) });
      res.end("{}");
    });
  }).listen(0);
  const otlp = `http://127.0.0.1:${(collector.address() as AddressInfo).port}`;
  const telemetry = telemetryFromEnv({ OTEL_EXPORTER_OTLP_ENDPOINT: otlp, OTEL_SERVICE_NAME: "approvals-test" });
  const app = createApp({
    store: new MemoryStore(null), signer: signerFromSeed(Buffer.alloc(32, 9).toString("base64url")),
    notify: async () => {}, approvers: new Map([["tok", { id: "u-3001", groups: ["credit-management"] }]]),
    tokenTtlSeconds: 3600, redeemToken: "rt", telemetry,
  }).listen(0);
  const base = `http://127.0.0.1:${(app.address() as AddressInfo).port}`;
  const call = async (method: string, path: string, body?: unknown, headers: Record<string, string> = {}) => {
    const r = await fetch(base + path, { method, headers: { "content-type": "application/json", ...headers }, body: body === undefined ? undefined : JSON.stringify(body) });
    return (await r.json()) as any;
  };
  try {
    const fingerprint = "cd".repeat(32);
    const request = {
      spec_version: "0.1", request_id: "r1", actor: { agent: { id: "a" }, on_behalf_of: { id: "u-1007" } },
      action: { verb: "release", name: "x" }, resource: { system: "s", type: "t" }, justification: "secret reason",
    };
    const opened = await call("POST", "/v0/approvals", {
      request, decision: { request_id: "r1", outcome: "require_approval", policy_version: "p", approval: { approver_group: "credit-management", fingerprint } },
    });
    await call("POST", `/v0/approvals/${opened.id}/approve`, {}, { authorization: "Bearer tok" });
    const trace = "4bf92f3577b34da6a3ce929d0e0e4736";
    await call("POST", `/v0/approvals/${opened.id}/redeem`, { fingerprint, request_id: "r2" },
      { authorization: "Bearer rt", traceparent: `00-${trace}-00f067aa0ba902b7-01` });
    await call("POST", `/v0/approvals/${opened.id}/redeem`, { fingerprint, request_id: "r3" }, { authorization: "Bearer rt" });
    await telemetry.flush();

    const spans = got.filter((g) => g.path === "/v1/traces").flatMap((g) => g.body.resourceSpans[0].scopeSpans[0].spans);
    assert.deepEqual(spans.map((s: any) => s.name), ["approvals.open", "approvals.approve", "approvals.redeem", "approvals.redeem"]);
    const redeem = spans[2];
    assert.equal(redeem.traceId, trace);
    assert.equal(redeem.parentSpanId, "00f067aa0ba902b7");
    const attr = (s: any, k: string) => s.attributes.find((a: any) => a.key === k)?.value;
    assert.deepEqual(attr(redeem, "approval.redeem"), { stringValue: "used" });
    assert.deepEqual(attr(spans[3], "http.response.status_code"), { intValue: "409" });
    assert.deepEqual(attr(spans[3], "http.route"), { stringValue: "/v0/approvals/:id/redeem" });

    const metrics = got.filter((g) => g.path === "/v1/metrics").flatMap((g) => g.body.resourceMetrics[0].scopeMetrics[0].metrics);
    const names = metrics.map((m: any) => m.name).sort();
    assert.deepEqual(names, ["approvals.decided", "approvals.opened", "approvals.redeemed", "approvals.time_to_decision"]);
    const redeemed = metrics.find((m: any) => m.name === "approvals.redeemed").sum.dataPoints;
    assert.equal(redeemed.length, 2);

    const all = JSON.stringify(got);
    assert.ok(all.includes("approvals-test"));
    for (const secret of ["u-3001", "u-1007", "secret reason", "v1."]) assert.ok(!all.includes(secret), `${secret} leaked`);
  } finally {
    app.close();
    collector.close();
  }
});
