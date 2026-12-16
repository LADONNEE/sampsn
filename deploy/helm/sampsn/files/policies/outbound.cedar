// Outbound messages pack: email and chat messages that leave the agent's hands.
// The MCP mapping (examples/outbound/) turns the mail or chat server's tool calls into:
//   email.send   context.attributes: recipients, recipient_domains, recipient_count (unique
//                addresses), attachments (if mapped); context.amount = recipient count, unit
//                "RECIPIENTS", so context.totals.hour_amount = recipients this hour
//   email.draft  same attributes; nothing leaves until a person sends it
//   chat.post    context.attributes: channel (and thread when replying)
// The subject (email) or the text (chat) is the reason an auditor reads (writes-need-reason).
// Edit the two lists marked EDIT for your own domains and channels.
// See docs/outbound-messages.md.

// ---- Email -------------------------------------------------------------------------------------

// No recipients, or one that is not an address (domain ""): nothing to judge, so no send.
@id("email-recipients-unreadable")
forbid (principal, action in [Action::"email.send", Action::"email.draft"], resource)
unless {
  context.attributes has recipient_count && context.attributes.recipient_count > 0 &&
  context.attributes has recipient_domains && !context.attributes.recipient_domains.contains("")
};

// A mass mailing is a campaign, not an agent's job.
@id("email-over-500-recipients")
forbid (principal, action == Action::"email.send", resource)
when { context.attributes has recipient_count && context.attributes.recipient_count > 500 };

// A runaway agent stops after 200 recipients an hour, approval or not.
@id("email-recipients-per-hour")
forbid (principal, action == Action::"email.send", resource)
when {
  context has amount && context has currency && context has totals &&
  context.currency == "RECIPIENTS" && context.totals.hour_amount + context.amount > 200
};

// Anyone outside your own domains: a person reads it first. The approval covers exactly these
// recipients, this subject and these attachments.
@id("email-external-needs-comms")
@approval("comms")
@approval_sla_minutes("60")
@approval_message("This email goes outside the company.")
forbid (principal, action == Action::"email.send", resource)
when {
  context.attributes has recipient_domains &&
  !["example.com"].containsAll(context.attributes.recipient_domains) &&  // EDIT: your domains
  !(context.approved && context has approval_group && context.approval_group == "comms")
};

@id("email-over-50-recipients-needs-comms")
@approval("comms")
@approval_sla_minutes("60")
@approval_message("This email goes to more than 50 people.")
forbid (principal, action == Action::"email.send", resource)
when {
  context.attributes has recipient_count && context.attributes.recipient_count > 50 &&
  !(context.approved && context has approval_group && context.approval_group == "comms")
};

@id("email-allowed")
permit (principal, action in [Action::"email.send", Action::"email.draft"], resource);

// ---- Chat --------------------------------------------------------------------------------------

// Channels the agent may post in on its own; anywhere else (other channels, direct messages,
// shared channels with other companies) a person reads it first.
@id("chat-channel-needs-comms")
@approval("comms")
@approval_sla_minutes("60")
@approval_message("This message goes to a channel the agent does not normally post in.")
forbid (principal, action == Action::"chat.post", resource)
unless {
  (context.attributes has channel && ["C0000000000"].contains(context.attributes.channel)) ||  // EDIT: channel ids
  (context.approved && context has approval_group && context.approval_group == "comms")
};

@id("chat-posts-per-hour")
forbid (principal, action == Action::"chat.post", resource)
when { context has totals && context.totals.hour_count >= 60 };

@id("chat-allowed")
permit (principal, action == Action::"chat.post", resource);
