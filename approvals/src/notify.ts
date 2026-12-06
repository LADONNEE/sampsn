// Notifications through an incoming webhook. The payload `{ text }` is accepted by Slack incoming
// webhooks and by Microsoft Teams workflows built from the "post to a channel when a webhook
// request is received" template. Failures are logged, never block the approval itself.

import type { ApprovalRecord } from "./types.ts";

export type Notifier = (event: "requested" | "approved" | "rejected", r: ApprovalRecord) => Promise<void>;

export function webhookNotifier(url: string | undefined, publicUrl: string): Notifier {
  return async (event, r) => {
    if (!url) return;
    const amount = r.amount ? `${r.amount.currency} ${r.amount.value.toLocaleString("en-US")}` : "no amount";
    const text =
      event === "requested"
        ? `SAMPSN: approval needed from ${r.group}: ${r.action} on ${r.resource} (${amount}) for ${r.requester ?? r.agent}. ` +
          `Reason: ${r.justification ?? "none"}. Review: ${publicUrl}/#${r.id}`
        : `SAMPSN: ${r.action} on ${r.resource} was ${event} by ${r.decided_by}.`;
    try {
      const res = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ text }),
        signal: AbortSignal.timeout(3000),
      });
      if (!res.ok) console.error(JSON.stringify({ msg: "webhook failed", status: res.status, approval: r.id }));
    } catch (e) {
      console.error(JSON.stringify({ msg: "webhook failed", error: String(e), approval: r.id }));
    }
  };
}
