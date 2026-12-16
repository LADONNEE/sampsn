# Outbound messages: email and chat

An agent that can send email or post in chat can also send the wrong thing to the wrong people:
a price list to a competitor, a customer file to a personal address, or a thousand messages in a
loop. SAMPSN checks each send before the mail or chat server runs it. There's no new connector:
an MCP mapping file and the starter rules in `policies/starter/outbound.cedar` are enough.

## What the starter rules do

| Rule | When | Result |
|---|---|---|
| `email-recipients-unreadable` | no recipients, or one that is not an address | deny |
| `email-over-500-recipients` | more than 500 recipients in one email | deny |
| `email-recipients-per-hour` | more than 200 recipients an hour from one agent | deny |
| `email-external-needs-comms` | any recipient outside your own domains | approval by `comms` |
| `email-over-50-recipients-needs-comms` | more than 50 recipients | approval by `comms` |
| `chat-channel-needs-comms` | a channel that isn't on your list (other channels, direct messages) | approval by `comms` |
| `chat-posts-per-hour` | more than 60 posts an hour from one agent | deny |

Drafts (`email.draft`) are allowed, even to outsiders, because nothing leaves until a person
sends them. An approval covers exactly one send: the same recipients, subject and attachments.
Adding a recipient needs a new approval.

Edit the two lists marked `EDIT` in `outbound.cedar`:

```cedar
!["example.com"].containsAll(context.attributes.recipient_domains)    // your domains
["C0000000000"].contains(context.attributes.channel)                   // channel ids
```

A domain matches exactly: `mail.example.com` and `example.com.evil.io` are not `example.com`. List
each domain you send from.

## The mapping

Put the mail or chat MCP server behind the gateway with a mapping file (`PDP_MAPPING`). The
examples in [`examples/outbound/`](../examples/outbound/) are for:

- **Gmail:** `send_email` and `draft_email` of the Gmail MCP server by GongRzhe
  (github.com/GongRzhe/Gmail-MCP-Server). Its repository was archived in March 2026, but the
  argument shape (`to`, `cc` and `bcc` as lists of addresses) is common.
- **Slack:** `slack_post_message` and `slack_reply_to_thread` of the reference Slack MCP server
  (modelcontextprotocol/servers-archived), and `conversations_add_message` of
  korotovsky/slack-mcp-server.

Slack's own hosted MCP server doesn't publish its tool names, so there is no example for it.
To use another server, copy the closest example and change the tool names and the JSON pointers.

A tool that the mapping doesn't name becomes `mcp.<tool>` and is refused unless a rule allows it.
Add the server's read tools with `"verb": "read"` if agents should use them.

### Recipients

```json
"send_email": {
  "action": "email.send", "verb": "send", "resource_type": "email",
  "justification": "/subject",
  "recipients": { "fields": ["/to", "/cc", "/bcc"], "as_amount": true },
  "attributes": { "subject": "/subject", "attachments": "/attachments" }
}
```

`recipients.fields` are JSON pointers into the tool arguments. A field may hold:

- one address;
- several, separated by commas or semicolons (`"Doe, John" <j@x.com>` counts as one address);
- a list of those;
- a list of objects with `email` or `address`.

The engine then adds:

| Attribute | Value |
|---|---|
| `recipients` | the unique addresses, in lower case (a Cedar set) |
| `recipient_domains` | their domains (a Cedar set); `""` for anything that is not an address |
| `recipient_count` | how many unique addresses |

Only the address counts: the display name in `"Boss" <x@gmail.com>` is ignored. With
`"as_amount": true` the recipient count is also the action's amount, in the unit `RECIPIENTS`, so
`context.totals.hour_amount` is the number of recipients this agent has already sent to in the
last hour (see [running-totals.md](running-totals.md)).

Any list of strings in the arguments, such as `attachments`, reaches Cedar as a set:
`context.attributes.attachments.isEmpty()`.

### A reason for every send

The universal rule `writes-need-reason` refuses a write without a reason an auditor can read. Mail
and chat servers have no "reason" argument, so the examples use the subject of an email and the
text of a chat message as the reason. The audit log records it with the decision.

## Limits

- **Recipients and channels only.** SAMPSN doesn't read the message body or open the
  attachments, so it can't tell whether they contain personal data. Rules can test
  `attributes.subject`, the attachment paths, and any other argument the mapping passes on.
- **One server per engine.** `PDP_MAPPING` holds one mapping, so mail and chat in one
  deployment means two engines, one behind each gateway route.
- **Only calls through SAMPSN are checked.** An agent that can reach the mail server directly, or
  that has an SMTP password, gets around it. Give agents no route to the mail and chat servers
  except through the gateway.
- **Chat channels are checked by id.** Whether a channel is shared with another company is not
  in the tool call. List only channels you know, and leave the others to approval.
