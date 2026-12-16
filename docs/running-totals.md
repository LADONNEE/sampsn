# Per-agent running totals

A single action can be fine while a hundred of them in an hour are not. Running totals let a
policy cap what one agent does with one action over time, for example "an agent releases at most
EUR 500,000 of credit blocks per day; above that, a credit manager confirms".

## What policies see

For every write (any `verb` except `read`) the engine adds `context.totals`, counted for the same
agent and the same action, over what was already allowed before this request:

| Field | Meaning |
|---|---|
| `hour_count`, `day_count` | actions in the last 60 minutes / 24 hours (rolling) |
| `hour_amount`, `day_amount` | sum of their amounts, whole units, same currency as this request |
| `hour_amount_minor`, `day_amount_minor` | same, x 100 |
| `hour_amount_micro`, `day_amount_micro` | same, x 1,000,000 |

The agent is `actor.agent.id` without its `@version` suffix, so a new agent version does not get
a fresh allowance. Amounts in another currency count in `*_count` but not in `*_amount`.

The starter pack ships one cap (`policies/starter/credit-release.cedar`):

```cedar
@id("credit-release-daily-limit")
@approval("credit-management")
forbid (principal, action == Action::"sales_order.release_credit_block", resource)
when {
  context has amount && context has currency && context has totals &&
  context.currency == "EUR" && context.totals.day_amount + context.amount > 500000 &&
  !(context.approved && context has approval_group && context.approval_group == "credit-management")
};
```

A burst limit on any write looks like this (not in the starter pack):

```cedar
@id("write-burst")
forbid (principal, action, resource)
when { context has totals && context.totals.hour_count >= 100 };
```

Always test `context has totals` first: reads have no totals.

### Amounts smaller than a cent

Agents that pay per call spend fractions of a cent: an MCP tool at 0.015 USDC. Write those limits
in millionths with `amount_micro` and `*_amount_micro`; cents would round 0.015 up to 0.02 and
add up wrong. At most 0.02 USDC a call and 1 USDC a day:

```cedar
@id("usdc-per-call-max")
forbid (principal, action, resource)
when { context has amount_micro && context has currency && context.currency == "USDC" &&
       context.amount_micro > 20000 };

@id("usdc-daily-budget")
forbid (principal, action, resource)
when { context has amount_micro && context has currency && context.currency == "USDC" &&
       context has totals && context.totals.day_amount_micro + context.amount_micro > 1000000 };
```

Amounts are exact to the millionth up to about 9 billion units. Currencies are ISO codes (`EUR`)
or token symbols (`USDC`); a sum that no longer fits in a 64-bit number makes the cap fire.

## What counts

- An action counts when the caller is told `allow`, including in [shadow mode](shadow-mode.md),
  where every action goes ahead.
- It is reserved under the same lock as its evaluation, so concurrent calls cannot both slip under
  a cap. The lock is per agent and action: one agent's releases are decided one after the other,
  while other agents, and the same agent's other actions, are decided in parallel.
- It stops counting when the approval behind it cannot be redeemed, or when the connector reports
  that the system refused the change (`POST /v0/audit/outcome` with `status` `failed`, `error`,
  `rejected_by_system` or `not_applied`; the Python SDK `Guard` does this for you).
- Entries older than 24 hours drop out. At start the engine rebuilds the last 24 hours from its
  audit log, so a restart does not reset anyone's allowance.

## Delegated actions

An action done by a hired agent in `nested` delegation mode also counts in the totals of every
agent up its chain, for the same action ([delegation.md](delegation.md)). Releasing it
releases it everywhere, and a restart restores it everywhere from the audit log.

## Limits

- The store holds at most `PDP_TOTALS_MAX_ENTRIES` writes (default 200,000, Helm
  `pdp.totals.maxEntries`), about 70 MB (measured); raise `pdp.resources.limits.memory` with it. When full, further writes are denied with
  `running-totals-full` (fail closed). `/healthz` reports `running_totals`, the current count.
- **Without a database, each engine replica keeps its own totals.** With 2 replicas behind a load
  balancer an agent can, in the worst case, use up to twice a cap. Turn on Postgres
  ([enterprise.md](enterprise.md)) to share totals across replicas; caps are then exact. Without it,
  run `pdp.replicas: 1` where a cap must be exact, or set caps at limit / replicas.
- With Postgres the store limit does not apply, and if the database cannot be reached writes are
  denied (`running-totals-unavailable`).
