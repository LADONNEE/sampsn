// Cloud spend pack: commands an agent runs against AWS or Google Cloud through a CLI tool.
// The MCP mappings (examples/cloud/) read each command (see docs/cloud-spend.md) and give:
//   cloud.command  context.attributes: command ("ec2 run-instances"), operation, read_only,
//                  command_count, targets, region (and zone, project, profile when given),
//                  priced (a command that starts paid capacity), cost_known, size, count
//                  context.amount = hourly cost of what the command starts, unit "USD_PER_HOUR",
//                  so context.totals.day_amount_micro = hourly cost already started today
// The command itself is the reason an auditor reads (writes-need-reason).
// Edit the lists marked EDIT. Prices are in the mapping, not here.

// One command per call, and one SAMPSN can read: a batch or an unreadable command is refused.
@id("cloud-one-command-per-call")
forbid (principal, action == Action::"cloud.command", resource)
unless {
  context.attributes has command_count && context.attributes.command_count == 1 &&
  context.attributes has command && context.attributes.command != ""
};

// Commands that hand out secrets or tokens, even though they look like reads.
@id("cloud-secrets-denied")
forbid (principal, action == Action::"cloud.command", resource)
when {
  context.attributes has command &&
  [
    "secretsmanager get-secret-value", "secretsmanager batch-get-secret-value",
    "ssm get-parameter", "ssm get-parameters", "ssm get-parameters-by-path",
    "ec2 get-password-data", "ecr get-login-password", "eks get-token",
    "sts get-session-token", "sts get-federation-token", "sts assume-role",
    "codeartifact get-authorization-token", "kms decrypt",
    "secrets versions access", "auth print-access-token", "auth print-identity-token",
    "auth application-default print-access-token"
  ].contains(context.attributes.command)
};

// Changes only in your regions. Reads anywhere are fine.
@id("cloud-region-not-allowed")
forbid (principal, action == Action::"cloud.command", resource)
when {
  context.attributes has read_only && !context.attributes.read_only &&
  context.attributes has region &&
  !["us-east-1", "eu-west-1", "us-central1", "europe-west1"].contains(context.attributes.region)  // EDIT: your regions
};

// Without --region (or --zone) the command runs in whatever region the profile says: a person
// checks where it lands.
@id("cloud-region-unstated-needs-platform")
@approval("platform")
@approval_sla_minutes("120")
@approval_message("New capacity, and the command doesn't say in which region.")
forbid (principal, action == Action::"cloud.command", resource)
when {
  context.attributes has priced && context.attributes.priced &&
  !(context.attributes has region) &&
  !(context.approved && context has approval_group && context.approval_group == "platform")
};

// New capacity whose cost SAMPSN can't work out: a size with no price in the mapping, a launch
// template, parameters from a file, an abbreviated flag, a regional cluster without its zones.
@id("cloud-cost-unknown-needs-platform")
@approval("platform")
@approval_sla_minutes("120")
@approval_message("New capacity of unknown cost.")
forbid (principal, action == Action::"cloud.command", resource)
when {
  context.attributes has priced && context.attributes.priced &&
  !(context.attributes has cost_known && context.attributes.cost_known) &&
  !(context.approved && context has approval_group && context.approval_group == "platform")
};

// Over 50 an hour in one command (a GPU training box) is never the agent's call.
@id("cloud-over-50-per-hour")
forbid (principal, action == Action::"cloud.command", resource)
when {
  context has amount_micro && context has currency && context.currency == "USD_PER_HOUR" &&
  context.amount_micro > 50000000
};

@id("cloud-over-5-per-hour-needs-platform")
@approval("platform")
@approval_sla_minutes("120")
@approval_message("This command starts more than 5 USD an hour of capacity.")
forbid (principal, action == Action::"cloud.command", resource)
when {
  context has amount_micro && context has currency && context.currency == "USD_PER_HOUR" &&
  context.amount_micro > 5000000 &&
  !(context.approved && context has approval_group && context.approval_group == "platform")
};

// More than 20 an hour of new capacity from one agent in a day: a person looks first.
@id("cloud-daily-capacity-needs-platform")
@approval("platform")
@approval_sla_minutes("120")
@approval_message("This agent has started more than 20 USD an hour of capacity today.")
forbid (principal, action == Action::"cloud.command", resource)
when {
  context has amount_micro && context has currency && context.currency == "USD_PER_HOUR" &&
  context has totals && context.totals.day_amount_micro + context.amount_micro > 20000000 &&
  !(context.approved && context has approval_group && context.approval_group == "platform")
};

// Every other change (deletes, stops, scaling, IAM, networking...) a person reads first, except
// the few you list.
@id("cloud-change-needs-platform")
@approval("platform")
@approval_sla_minutes("120")
@approval_message("A change in the cloud account.")
forbid (principal, action == Action::"cloud.command", resource)
when {
  context.attributes has read_only && !context.attributes.read_only &&
  context.attributes has priced && !context.attributes.priced &&
  context.attributes has command &&
  !["ec2 create-tags", "compute instances add-labels"].contains(context.attributes.command) &&  // EDIT: changes the agent may make alone
  !(context.approved && context has approval_group && context.approval_group == "platform")
};

@id("cloud-calls-per-hour")
forbid (principal, action == Action::"cloud.command", resource)
when { context has totals && context.totals.hour_count >= 600 };

@id("cloud-allowed")
permit (principal, action == Action::"cloud.command", resource);
