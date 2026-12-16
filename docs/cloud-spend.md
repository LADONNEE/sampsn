# Cloud spend: what an agent starts in AWS and Google Cloud

An agent with a cloud CLI can start capacity faster than anyone reads the bill. It might launch
forty GPU machines in a loop, resize a box to the biggest type to fix a slow job, or create a
cluster in a region your data may not leave. SAMPSN reads each command before the cloud runs it,
works out what it starts per hour, and stops it or asks a person.

Cloud MCP servers don't have one tool per action. They run CLI commands: `call_aws` takes
`aws ec2 run-instances ...` as text, `run_gcloud_command` takes gcloud's words as a list. So
the mapping's `command` option reads the command itself.

## What the starter rules do

| Rule | When | Result |
|---|---|---|
| `cloud-one-command-per-call` | several commands in one call, or one that can't be read | deny |
| `cloud-secrets-denied` | commands that hand out secrets or tokens (`secretsmanager get-secret-value`, `ssm get-parameter`, `sts assume-role`, `gcloud secrets versions access`, `gcloud auth print-access-token`...) | deny |
| `cloud-region-not-allowed` | a change in a region that isn't on your list | deny |
| `cloud-region-unstated-needs-platform` | new capacity, and the command doesn't name a region or zone | approval by `platform` |
| `cloud-cost-unknown-needs-platform` | new capacity whose cost can't be worked out (see below) | approval by `platform` |
| `cloud-over-50-per-hour` | one command starts more than 50 USD an hour | deny, even with an approval |
| `cloud-over-5-per-hour-needs-platform` | one command starts more than 5 USD an hour | approval by `platform` |
| `cloud-daily-capacity-needs-platform` | one agent starts more than 20 USD an hour of capacity in a day | approval by `platform` |
| `cloud-change-needs-platform` | any other change: deletes, stops, scaling, networking, IAM | approval by `platform` |
| `cloud-calls-per-hour` | more than 600 commands an hour from one agent, reads included | deny |

Reads (`describe-*`, `list-*`, `get-*` in AWS; `list`, `describe` in gcloud) are allowed in any
region, except the secret ones above. An approval covers exactly one command: the same type, the
same count, the same names. Approving six machines doesn't approve seven.

Edit the lists marked `EDIT` in `cloud.cedar`:

```cedar
!["us-east-1", "eu-west-1", "us-central1", "europe-west1"].contains(context.attributes.region)
!["ec2 create-tags", "compute instances add-labels"].contains(context.attributes.command)
```

The second list holds changes an agent may make alone. Change the thresholds (5 and 50 USD an
hour per command, 20 a day) in the rules themselves; they are in millionths (`5000000`).

## How a command is read

```json
"call_aws": {
  "action": "cloud.command", "verb": "call", "resource_type": "aws_cli",
  "justification": "{/cli_command}",
  "command": {
    "field": "/cli_command",
    "program": "aws",
    "flags": { "region": ["--region"], "profile": ["--profile"] },
    "priced": {
      "ec2 run-instances": { "size": ["--instance-type"], "count": ["--count"] },
      "ec2 modify-instance-attribute": { "size": ["--instance-type"] }
    },
    "prices_per_hour": { "t3.micro": 0.0104, "g5.xlarge": 1.006 },
    "price_currency": "USD"
  }
}
```

The engine adds:

| Attribute | Value |
|---|---|
| `command` | what runs, without names or options: `ec2 run-instances`, `compute instances create` |
| `operation` | `run-instances`, `create` |
| `read_only` | the command only reads |
| `command_count` | commands in the call |
| `targets`, `target_count` | the names after a gcloud command (instances, clusters) |
| one per `flags` entry | the option's value (`region`, `zone`, `project`, `profile`); `""` if given twice |
| `priced`, `cost_known` | the command is in `priced`; its cost could be worked out |
| `size`, `count` | for a priced command |

For a priced command, the amount is `count x prices_per_hour[size]` in the unit
`USD_PER_HOUR`. A resize counts the new size's full price, not the difference. Running totals
add these up per agent, so `context.totals.day_amount_micro` is how much hourly cost the agent
has started in the last 24 hours (see [running-totals.md](running-totals.md)). The count:

- AWS: `--count 3`; `--count 2:5` (at least 2, at most 5) counts 5.
- gcloud: one per name (`compute instances create a b c` is 3), or `--count` for
  `bulk create`. For GKE, `--num-nodes` or `--max-nodes`, whichever is larger (default 3). That
  is per zone, so it's multiplied by the zones in `--node-locations`.

The command, as written, is the reason the audit log records (`writes-need-reason`).

### When the cost is unknown

SAMPSN would rather ask than undercount. The cost is unknown, and the command needs approval,
when:

- the size has no price in the mapping, or no size is given (a launch template, gcloud's
  default machine type);
- a size or count option is given twice, or with no value;
- an option is an abbreviation of one SAMPSN reads. The AWS CLI accepts `--cou 100` for
  `--count 100`.
- parameters come from a file (`--cli-input-json`, `--cli-input-yaml`, `--flags-file`);
- the count isn't a number;
- a GKE cluster or node pool is regional (`--region`) without `--node-locations`.

In gcloud, a word after an option SAMPSN doesn't know could be that option's value or another
name. SAMPSN counts it as a name, so the count can come out too high, never too low.

### Prices

`aws.json` ships six EC2 prices: on-demand Linux prices for us-east-1 (t3.micro 0.0104,
t3.medium 0.0416, m7i.large 0.1008, m7i.xlarge 0.2016, g5.xlarge 1.006, p5.48xlarge 55.04 USD an
hour). They are as shown by instances.vantage.sh, a third-party site, on 2026-12-16, not from
AWS's own price list. `gcloud.json` ships none. Put in what you pay, for every size agents may
use. The table is by size only, so use your most expensive allowed region's prices.

## The mappings

The examples in [`examples/cloud/`](../examples/cloud/) are for:

- **AWS:** `call_aws` of the AWS API MCP server (github.com/awslabs/mcp,
  `src/aws-api-mcp-server`). It takes one command or a list; a list of more than one is refused.
  AWS calls this server superseded by its managed AWS MCP Server. That server runs Python
  scripts (`aws___run_script`), which no rule can read: leave it unmapped, and it is refused.
- **Google Cloud:** `run_gcloud_command` of Google's gcloud MCP server
  (github.com/googleapis/gcloud-mcp).

Azure's MCP server (github.com/microsoft/mcp, `servers/Azure.Mcp.Server`) has one tool per
service with sub-commands, such as `compute vm create --vm-size`. Its tool schema isn't published
where it could be checked, so there is no example. A tool the mapping doesn't name becomes
`mcp.<tool>` and is refused.

## Limits

- **Only what the command says.** A launch template, an Auto Scaling group or a Terraform plan
  starts capacity the command doesn't show. Raising an Auto Scaling group to 40 is a change that
  needs approval, but its cost isn't worked out.
- **Compute by the hour only.** Storage, traffic, licences and managed services aren't priced.
  `rds create-db-instance`, `sql instances create` and the like need approval as changes; add
  them to `priced` with their own prices if you want them judged by cost instead.
- **Started, not running.** The daily total counts what was started, not what is still running.
  Stopping or deleting doesn't give the allowance back.
- **The profile decides the account.** `--profile` is passed to rules as `profile`, but which
  account and region a profile points to is in the agent's AWS config, not in the command.
  Without `--region`, new capacity needs approval for that reason.
- **Only calls through SAMPSN are checked.** An agent with its own cloud credentials, a shell or
  an SDK gets around it. Only the MCP server behind the gateway should hold the credentials.
