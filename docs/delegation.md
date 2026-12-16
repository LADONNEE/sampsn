# Delegation: agents hiring agents

Agent A can hand part of its work to agent B, and B to C. Two questions follow: who may hire
whom, and whose limits apply to what a hired agent does. SAMPSN answers both with the same
policies and running totals as everything else.

## How it works

1. **The hire is an action.** A asks to hire B with verb `delegate`, resource type `agent` and
   resource id `B` (action name of your choice, for example `agent.delegate`). Policies decide
   it like any other action, so the allow-list of who may hire whom is an ordinary rule.
2. **An allowed hire comes with a grant.** The decision carries `delegation_grant`
   (`token`, `to`, `expires_at`), signed by the engine. Over the MCP gateway, the token is added
   to the forwarded request as the `x-action-firewall-delegation` header, for the server that
   runs the hire tool.
3. **The hired agent shows the grant with every call:** `delegation_token` in the request
   (Python SDK: `Identity(delegation_token=…)` or `AF_DELEGATION_TOKEN`), or the
   `x-delegation-token` header through the gateway. The engine checks that it was signed by an
   engine, has not expired and was granted to this agent. Policies then see
   `context.delegation = {origin, chain, depth}`, and the decision records `delegated`
   (`origin`, `chain`, `grant_id`, `counts_for`) in the audit log.
4. **B can hire C the same way** if the rules allow it. C's grant carries the chain A, B.

A token that does not verify is refused (`invalid-delegation-token`). It is never ignored:
an agent cannot drop out of its chain by presenting a broken token. An engine without a
delegation key refuses every token (`delegation-not-configured`).

## Own or nested limits

`PDP_DELEGATION_MODE` decides what limits a hired agent:

| Mode | B, working for A, is checked against | B's spending counts in |
|---|---|---|
| `nested` (default) | B's rules and totals, **and** A's rules and totals | B's totals and A's |
| `own` | B's rules and totals only | B's totals only |

In `nested` mode, each of B's actions is also evaluated as if A had done it: with
`principal == Agent::"A"` and A's running totals. The strictest answer wins (deny, then
approval, then allow). A's daily budget therefore covers what A spent itself plus what B and C
spent for it. A hired agent also cannot do what A may not do: if A may never run payroll, B
cannot run it for A.

Write each rule to say which of the two you mean:

- **On `principal`:** the rule follows the work up the chain in `nested` mode. Use it for
  budgets and for things an agent may never do, directly or through others.
- **On `context.agent.id`:** the rule concerns only the agent actually acting. Use it for the
  hire allow-list, so that A's list does not decide whom B may hire.

```cedar
// Who may hire whom: about the agent actually hiring.
@id("hire-allow-list")
forbid (principal, action, resource)
when { context.verb == "delegate" }
unless {
  context has resource_id &&
  ((context.agent.id == "research-agent" && ["pricing-agent", "chess-coach"].contains(context.resource_id)) ||
   (context.agent.id == "pricing-agent" && context.resource_id == "chess-coach"))
};

// research-agent spends at most 1 USDC a day, itself or through anyone it hired.
@id("research-agent-daily-budget")
forbid (principal == Agent::"research-agent", action, resource)
when { context has amount_micro && context has currency && context.currency == "USDC" &&
       context has totals && context.totals.day_amount_micro + context.amount_micro > 1000000 };

// No hired agent moves money, whoever hired it.
@id("delegates-never-pay-vendors")
forbid (principal, action == Action::"vendor.pay", resource)
when { context has delegation };
```

Hires are writes, so they count in running totals too: `context.totals.hour_count` on a
`delegate` action caps how many agents one agent hires per hour.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `PDP_DELEGATION_KEY` | none (delegation off) | Ed25519 seed from `pdp keygen` that signs grants. Every replica needs the same seed. |
| `PDP_DELEGATION_PUBLIC_KEYS` | none | Comma-separated public keys whose grants are still accepted (key rotation). |
| `PDP_DELEGATION_MODE` | `nested` | `nested` or `own`, see above. |
| `PDP_DELEGATION_MAX_DEPTH` | 3 | Longest chain: with 3, A hires B hires C hires D, and D cannot hire. 1 to 10. |
| `PDP_DELEGATION_TTL_SECS` | 3600 | How long a grant is valid. 60 to 86,400. |

With Helm: `pdp.delegation.enabled: true` (plus `mode`, `maxDepth`, `ttlSecs`) and
`secrets.delegationSigningSeed`, or key `delegation-signing-seed` in your own Secret.

Keep the seed in a secret store, like the audit key. Anyone holding it can sign grants.
`/healthz` shows `delegation` (`mode`, `max_depth`) when it is on.

## What is refused

| Reason | When |
|---|---|
| `invalid-delegation-token` | bad signature, changed payload, expired, or granted to another agent |
| `delegation-not-configured` | a token was presented to an engine without `PDP_DELEGATION_KEY` |
| `delegation-loop` | the hired agent is already in the chain (A → B → A) |
| `delegation-too-deep` | the new chain would be longer than `PDP_DELEGATION_MAX_DEPTH` |

## Limits

- **Agents must reach each other only through SAMPSN.** If B can call C directly, no rule is
  checked. Enforce it with the network: agents have no route except through the gateway.
- **A grant names an agent id.** Without verified agent identity, an agent that steals another
  agent's grant could claim that agent's id. With the hardened option (SPIFFE agent identity),
  the id is proven by the agent's certificate and a stolen grant is useless.
- **Totals are per action.** A's budget on `plymove.explain_position` counts B's calls to
  that same action. A budget across several actions needs one rule per action for now.
- In `nested` mode a decision is evaluated once per agent in the chain: a chain of 3 costs 3
  evaluations (in process, one evaluation has a p99 of about 0.08 ms; see
  [performance.md](performance.md)).
