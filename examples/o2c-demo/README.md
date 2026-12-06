# O2C demo

```
examples/o2c-demo/run.sh            # scripted walkthrough, no API key needed
examples/o2c-demo/run.sh --agent    # Claude works the blocked-order queue
```

For `--agent`: `ant auth login` (or set `ANTHROPIC_API_KEY`). The agent uses Claude Opus 5.5 with
server-side refusal fallback enabled.

Scripted walkthrough output:

| Who | Action | Outcome | Why |
|---|---|---|---|
| AR clerk | Release credit, EUR 12,850 | allow, SAP change CHG-000001 | `credit-release-allowed` |
| AR clerk | Release credit, EUR 184,000 | needs approval by credit-management | `credit-release-over-50k` |
| AR clerk | Release credit, no reason | deny | `writes-need-reason` |
| Sales rep | Release credit on own deal | deny | `sod-sales-cannot-release-credit` |
| AR clerk | Remove delivery block | allow, SAP change CHG-000002 | `delivery-unblock-allowed` |
| AR clerk | Approve own EUR 184,000 request | refused, four-eyes rule | approvals service |
| Credit manager | Approve it | approved, signed token issued | |
| Agent | Retry with the approval | allow, SAP change CHG-000003 | `credit-release-allowed` |

Only allowed actions reach the SAP change log. At the end the script verifies the signed,
hash-chained audit log (`OK: 9 records, chain and signatures intact`).

Needs cargo, Python 3.11+ and Node 22.18+. With `--agent`, the approvals inbox runs at
http://localhost:8282 (token `demo-credit-manager`): approve there while the agent waits, then tell
the agent to retry.
