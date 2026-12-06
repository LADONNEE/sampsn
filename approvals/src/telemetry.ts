// OpenTelemetry export for the approvals service: OTLP over HTTP with JSON encoding, no
// dependencies. Off unless OTEL_EXPORTER_OTLP_ENDPOINT (or the _TRACES_ / _METRICS_ variant) is set.
// Standard variables: OTEL_SERVICE_NAME (default action-firewall-approvals), OTEL_RESOURCE_ATTRIBUTES,
// OTEL_EXPORTER_OTLP_HEADERS, OTEL_BSP_SCHEDULE_DELAY (ms, default 5000),
// OTEL_METRIC_EXPORT_INTERVAL (ms, default 60000).
//
// Spans: one per API call (`approvals.open`, `approvals.approve`, `approvals.reject`,
// `approvals.redeem`, `approvals.get`, `approvals.list`), a child of the caller's trace when the
// request carries `traceparent` (the engine sends it when it redeems). Attributes: route, status
// code, approval id, group and status. Never the approver, the requester, amounts or tokens.
//
// Metrics (cumulative): approvals.opened {group}, approvals.decided {group, decision},
// approvals.redeemed {result}, approvals.time_to_decision (s) {group, decision}.

import { randomBytes } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";

type Attrs = Record<string, string | number | boolean>;

export interface Telemetry {
  /** Wrap a request handler: one server span per API call. */
  wrap(handler: (req: IncomingMessage, res: ServerResponse) => Promise<void>): (req: IncomingMessage, res: ServerResponse) => Promise<void>;
  /** Add attributes to the current request's span. */
  annotate(req: IncomingMessage, attrs: Attrs): void;
  opened(group: string): void;
  decided(group: string, decision: "approved" | "rejected", seconds: number): void;
  redeemed(result: string): void;
  flush(): Promise<void>;
}

export const noTelemetry: Telemetry = {
  wrap: (h) => h,
  annotate: () => {},
  opened: () => {},
  decided: () => {},
  redeemed: () => {},
  flush: async () => {},
};

const nanos = (ms: number) => `${BigInt(Math.round(ms * 1000)) * 1000n}`;

function anyValue(v: string | number | boolean) {
  if (typeof v === "boolean") return { boolValue: v };
  if (typeof v === "number") return Number.isInteger(v) ? { intValue: String(v) } : { doubleValue: v };
  return { stringValue: v };
}

const kv = (a: Attrs) => Object.entries(a).map(([key, v]) => ({ key, value: anyValue(v) }));

function parseList(s: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of (s ?? "").split(",")) {
    const i = part.indexOf("=");
    if (i > 0) out[decodeURIComponent(part.slice(0, i).trim())] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

/** W3C traceparent: version-traceid-spanid-flags. */
function parseTraceparent(h: string | string[] | undefined): { traceId: string; spanId: string } | null {
  const m = typeof h === "string" ? /^00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$/.exec(h.trim()) : null;
  if (!m || /^0+$/.test(m[1]) || /^0+$/.test(m[2])) return null;
  return { traceId: m[1], spanId: m[2] };
}

const ROUTES: [RegExp, string, string][] = [
  [/^\/v0\/approvals$/, "POST", "approvals.open"],
  [/^\/v0\/approvals$/, "GET", "approvals.list"],
  [/^\/v0\/approvals\/[^/]+$/, "GET", "approvals.get"],
  [/^\/v0\/approvals\/[^/]+\/approve$/, "POST", "approvals.approve"],
  [/^\/v0\/approvals\/[^/]+\/reject$/, "POST", "approvals.reject"],
  [/^\/v0\/approvals\/[^/]+\/redeem$/, "POST", "approvals.redeem"],
];

function route(method: string, path: string): string | null {
  for (const [re, m, name] of ROUTES) if (m === method && re.test(path)) return name;
  return null;
}

const BOUNDS = [60, 300, 900, 1800, 3600, 7200, 14400, 28800, 86400, 172800];

interface Span {
  traceId: string;
  spanId: string;
  parentSpanId?: string;
  name: string;
  start: number;
  attrs: Attrs;
}

export function telemetryFromEnv(env: NodeJS.ProcessEnv = process.env, version = "0.1.0"): Telemetry {
  const base = env.OTEL_EXPORTER_OTLP_ENDPOINT?.replace(/\/$/, "");
  const tracesUrl = env.OTEL_EXPORTER_OTLP_TRACES_ENDPOINT || (base ? `${base}/v1/traces` : "");
  const metricsUrl = env.OTEL_EXPORTER_OTLP_METRICS_ENDPOINT || (base ? `${base}/v1/metrics` : "");
  if (!tracesUrl && !metricsUrl) return noTelemetry;

  const headers = { "content-type": "application/json", ...parseList(env.OTEL_EXPORTER_OTLP_HEADERS) };
  const resourceAttrs: Attrs = {
    "service.name": env.OTEL_SERVICE_NAME || "action-firewall-approvals",
    "service.version": version,
    ...parseList(env.OTEL_RESOURCE_ATTRIBUTES),
  };
  const resource = { attributes: kv(resourceAttrs) };
  const scope = { name: "action-firewall-approvals" };
  const started = Date.now();

  const spans = new Map<IncomingMessage, Span>();
  let done: object[] = [];
  const counters = new Map<string, { name: string; attrs: Attrs; value: number }>();
  const histos = new Map<string, { attrs: Attrs; count: number; sum: number; buckets: number[] }>();

  const add = (name: string, attrs: Attrs, n = 1) => {
    const key = `${name}|${JSON.stringify(attrs)}`;
    const c = counters.get(key) ?? { name, attrs, value: 0 };
    c.value += n;
    counters.set(key, c);
  };

  const post = async (url: string, body: object) => {
    try {
      const r = await fetch(url, { method: "POST", headers, body: JSON.stringify(body), signal: AbortSignal.timeout(5000) });
      if (!r.ok) console.warn(JSON.stringify({ msg: "otlp export refused", url, status: r.status }));
    } catch (e) {
      console.warn(JSON.stringify({ msg: "otlp export failed", url, error: String(e) }));
    }
  };

  const flushSpans = async () => {
    if (!tracesUrl || done.length === 0) return;
    const batch = done;
    done = [];
    await post(tracesUrl, { resourceSpans: [{ resource, scopeSpans: [{ scope, spans: batch }] }] });
  };

  const flushMetrics = async () => {
    if (!metricsUrl || (counters.size === 0 && histos.size === 0)) return;
    const now = nanos(Date.now());
    const start = nanos(started);
    const byName = new Map<string, object[]>();
    for (const c of counters.values()) {
      const pts = byName.get(c.name) ?? [];
      pts.push({ attributes: kv(c.attrs), startTimeUnixNano: start, timeUnixNano: now, asInt: String(c.value) });
      byName.set(c.name, pts);
    }
    const metrics: object[] = [...byName].map(([name, dataPoints]) => ({
      name,
      unit: "1",
      sum: { aggregationTemporality: 2, isMonotonic: true, dataPoints },
    }));
    if (histos.size) {
      metrics.push({
        name: "approvals.time_to_decision",
        unit: "s",
        description: "Time from opening an approval to the approver's decision",
        histogram: {
          aggregationTemporality: 2,
          dataPoints: [...histos.values()].map((h) => ({
            attributes: kv(h.attrs), startTimeUnixNano: start, timeUnixNano: now,
            count: String(h.count), sum: h.sum, bucketCounts: h.buckets.map(String), explicitBounds: BOUNDS,
          })),
        },
      });
    }
    await post(metricsUrl, { resourceMetrics: [{ resource, scopeMetrics: [{ scope, metrics }] }] });
  };

  const spanTimer = setInterval(() => void flushSpans(), Number(env.OTEL_BSP_SCHEDULE_DELAY ?? 5000));
  const metricTimer = setInterval(() => void flushMetrics(), Number(env.OTEL_METRIC_EXPORT_INTERVAL ?? 60000));
  spanTimer.unref();
  metricTimer.unref();

  return {
    wrap(handler) {
      return async (req, res) => {
        const url = new URL(req.url ?? "/", "http://localhost");
        const name = route(req.method ?? "GET", url.pathname);
        if (!name) return handler(req, res);
        const parent = parseTraceparent(req.headers.traceparent);
        const span: Span = {
          traceId: parent?.traceId ?? randomBytes(16).toString("hex"),
          spanId: randomBytes(8).toString("hex"),
          parentSpanId: parent?.spanId,
          name,
          start: Date.now(),
          attrs: { "http.request.method": req.method ?? "", "http.route": url.pathname.replace(/\/v0\/approvals\/[^/]+/, "/v0/approvals/:id") },
        };
        spans.set(req, span);
        res.on("finish", () => {
          spans.delete(req);
          const status = res.statusCode;
          done.push({
            traceId: span.traceId,
            spanId: span.spanId,
            ...(span.parentSpanId ? { parentSpanId: span.parentSpanId } : {}),
            name: span.name,
            kind: 2,
            startTimeUnixNano: nanos(span.start),
            endTimeUnixNano: nanos(Date.now()),
            attributes: kv({ ...span.attrs, "http.response.status_code": status }),
            status: status >= 500 ? { code: 2 } : {},
          });
          if (done.length >= 512) void flushSpans();
        });
        return handler(req, res);
      };
    },
    annotate(req, attrs) {
      const s = spans.get(req);
      if (s) Object.assign(s.attrs, attrs);
    },
    opened(group) {
      add("approvals.opened", { group });
    },
    decided(group, decision, seconds) {
      add("approvals.decided", { group, decision });
      const attrs = { group, decision };
      const key = JSON.stringify(attrs);
      const h = histos.get(key) ?? { attrs, count: 0, sum: 0, buckets: new Array(BOUNDS.length + 1).fill(0) };
      h.count++;
      h.sum += seconds;
      const i = BOUNDS.findIndex((b) => seconds <= b);
      h.buckets[i === -1 ? BOUNDS.length : i]++;
      histos.set(key, h);
    },
    redeemed(result) {
      add("approvals.redeemed", { result });
    },
    async flush() {
      await Promise.all([flushSpans(), flushMetrics()]);
    },
  };
}
