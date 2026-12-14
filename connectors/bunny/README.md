# bunny.net connector

Let an AI agent deploy a website to bunny.net without giving it the account. The agent gets MCP tools,
never a key: the storage zone password and a scoped API key stay inside this connector, and every change
goes through the SAMPSN engine first. Built on the connector SDK (`sdk/connector-py`), like the SAP and
Salesforce connectors.

Try it without an account: `examples/cdn-deploy/run.sh` (engine, approvals, signed audit log and a local
stand-in for bunny.net's API with the same paths, headers and status codes).

| Tool | Policy ([`policies/starter/bunny.cedar`](../../policies/starter/bunny.cedar)) |
|---|---|
| `list_files`, `list_dns_records` | reads, always allowed |
| `deploy_site(local_dir, reason, zone?, prune?)` | allowed zones only (`sampsn`); never with `.env`, keys, `.git` or other dotfiles; deleting more than 3 files waits for `site-owner` |
| `upload_file(path, content, reason)` | same zone and secret-file rules |
| `delete_file(path, reason)` | waits for `site-owner` |
| `purge_cache(pull_zone_id, reason)` | allowed pull zones only (`sampsn`) |
| `set_dns_record(zone_id, name, record_type, value, reason)` | waits for `domain-owner`; NS/SOA denied |
| `delete_dns_record(zone_id, record_id, reason)` | waits for `domain-owner`; NS/SOA denied |
| `delete_storage_zone`, `delete_pull_zone`, `delete_dns_zone` | always denied |
| `reveal_storage_zone_password` | always denied (`secrets-never-revealed` in `universal.cedar`) |

Every change needs a reason (`writes-need-reason`). Approvals are bound to the exact action: approving
`sampsn CNAME sampsn.b-cdn.net` does not cover any other value, and approving a deploy covers that exact set
of files (`plan_sha256`). The facts behind each decision (what a deploy would upload and delete, which
pull zone a purge hits, a DNS record's current value) are read by the connector, not taken from the agent.

The account-level tools exist on purpose: an agent that tries them is denied and the attempt is in the
signed audit log. They are not implemented either, so even a policy mistake could not carry them out.

## Three layers

1. **bunny.net** decides what is possible: a storage zone password opens one zone; a scoped API key is
   limited to chosen permissions and resources. Never give the connector the account API key.
2. **SAMPSN** decides what is acceptable right now: zone allow-lists, secret files, holding DNS changes
   for a person, a reason on every change, a signed log of every attempt.
3. **The connector** only implements what it should ever do, and only reads files under its deploy root.

## Run it against your own bunny.net account

You need: the SAMPSN engine and approvals service (`deploy/compose`, or `examples/cdn-deploy/run.sh` as a
template), and this connector registered as an MCP server in your agent.

1. **Storage zone password.** bunny.net dashboard > Storage > your zone (here `sampsn`) > FTP & API Access >
   Password. It only opens that zone. Note the region hostname (`storage.bunnycdn.com` for Falkenstein,
   `ny.`, `la.`, `sg.`, `syd.` and so on).
2. **Scoped API key** (only if the agent should purge the cache or manage DNS). Account > Scoped API keys >
   Create API Key: Pull Zone with `PullZone.Purge` on the `sampsn` pull zone only ("Selected"), DNS Zone
   with read and update on `ladonnee.com` only, an expiry (90 days) and, if you have a fixed IP, an IP
   restriction. Check the exact permission names in the dashboard's list. Skip this key and the agent can
   only deploy files.
3. **Approvers.** In the approvals service's `APPROVERS`, give yourself `domain-owner` and `site-owner`,
   for example `{"<long random token>":{"id":"nad","groups":["domain-owner","site-owner"]}}`. Set
   `APPROVAL_WEBHOOK_URL` to a Slack or Teams incoming webhook to get each request on your phone.
4. **Run the agent as itself**: leave `BUNNY_ON_BEHALF_OF` unset. The four-eyes rule refuses approvals by the
   person a request is made for, so if the agent acted on your behalf you could not approve it yourself.
5. **Register the MCP server**, for example in Claude Code's `.mcp.json`:

```json
{
  "mcpServers": {
    "bunny": {
      "command": "bunny-mcp",
      "env": {
        "PDP_URL": "http://127.0.0.1:8181",
        "APPROVALS_URL": "http://127.0.0.1:8282",
        "BUNNY_AGENT_ID": "site-deployer",
        "BUNNY_DEPLOY_ROOT": "/path/to/your/checkout",
        "BUNNY_STORAGE_ZONE": "sampsn",
        "BUNNY_STORAGE_HOST": "storage.bunnycdn.com",
        "BUNNY_STORAGE_KEY": "${BUNNY_STORAGE_KEY}",
        "BUNNY_API_KEY": "${BUNNY_SCOPED_API_KEY}",
        "BUNNY_PULL_ZONES": "<pull zone id>=sampsn"
      }
    }
  }
}
```

Then ask the agent: "deploy site/ to the sampsn zone and point sampsn.ladonnee.com at the CDN". The deploy
runs; the DNS change waits for you; approve it in the inbox (`http://127.0.0.1:8282`), and the agent retries
with the approval id.

**Keep the keys out of the agent's reach.** An agent that also has a shell on the same machine could read
`.mcp.json` or your environment. For the real guarantee run the connector somewhere the agent cannot read:
another user account, a container, or a small VM next to the engine; or don't give the agent a shell.

| Variable | Meaning |
|---|---|
| `BUNNY_STORAGE_ZONE`, `BUNNY_STORAGE_KEY` | the one storage zone this connector can write, and its password |
| `BUNNY_STORAGE_HOST` | the zone's region host, default `storage.bunnycdn.com` |
| `BUNNY_S3_ENDPOINT`, `BUNNY_S3_REGION` | for a zone created with S3 compatibility: use its S3 API instead, e.g. `https://de-s3.storage.bunnycdn.com` (access key id = zone name, secret = `BUNNY_STORAGE_KEY`; region from the host unless set) |
| `BUNNY_API_KEY` | scoped API key for purge and DNS (optional) |
| `BUNNY_API_BASE` | default `https://api.bunny.net` |
| `BUNNY_PULL_ZONES` | `id=name,...` (e.g. `7196594=sampsn`), so a purge-only key need not read pull zones; anything else stops the connector at startup |
| `BUNNY_DEPLOY_ROOT` | `deploy_site` only reads folders under it (default: working directory) |
| `BUNNY_SYSTEM`, `BUNNY_AGENT_ID`, `BUNNY_AGENT_MODEL`, `BUNNY_ON_BEHALF_OF`, `BUNNY_USER_ROLES` | identity in the action request |
| `PDP_URL`, `APPROVALS_URL` | the engine and the approvals service |

Change the allow-lists (`["sampsn"]`) in `bunny.cedar` for your own zones. API shapes follow bunny.net's
public API reference as of 2026-12; this connector has been tested against the local stand-in
(`bunny_connector/fake_api.py`) and, for S3 storage, against MinIO; not yet against a live account.
