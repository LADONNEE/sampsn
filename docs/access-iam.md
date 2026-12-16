# Access and IAM: users, groups, roles and keys

An agent that can change who has access is an agent that can give itself more. It might add the
person it works for to an admin group, attach `AdministratorAccess` because a task failed,
create an access key that outlives the agent, or open an account for an outside address.
SAMPSN checks each change before the identity server runs it. There's no new connector: an MCP
mapping file and the starter rules in `policies/starter/access.cedar` are enough.

## What the starter rules do

| Rule | When | Result |
|---|---|---|
| `access-admin-denied` | granting an admin policy or group (`AdministratorAccess`, `IAMFullAccess`, `PowerUserAccess`, your admin groups) | deny, even with an approval |
| `access-grant-to-requester-needs-security` | the agent grants access to itself or to the person it works for | approval by `security` |
| `access-grant-needs-security` | a group or policy that isn't on your self-service list | approval by `security` |
| `access-grants-per-hour` | more than 20 grants an hour from one agent | deny |
| `access-policy-needs-security` | an inline policy document, or a new role with its trust policy | approval by `security` |
| `access-revokes-per-hour` | more than 50 revokes an hour from one agent | deny |
| `credential-create-needs-security` | a new long-lived access key | approval by `security` |
| `identity-outside-email-needs-security` | a new or changed account with an address outside your domain | approval by `security` |
| `identity-update-needs-security` | any changed user or group profile | approval by `security` |
| `identity-creates-per-day` | more than 20 new users or groups a day from one agent | deny |
| `identity-delete-needs-security` | deleting or deactivating a user or group | approval by `security` |
| `identity-export-needs-security` | exporting every user to a file | approval by `security` |
| `app-change-needs-security` | creating, changing, switching on or off an application integration | approval by `security` |
| `graph-privileged-denied` | a Microsoft Graph or Azure write to role assignments, directory roles, app role assignments, permission grants, owners, sign-in methods or app secrets | deny, even with an approval |
| `graph-write-needs-security` | any other Graph or Azure write (post, put, patch, delete) | approval by `security` |
| `graph-requests-per-hour` | more than 300 Graph or Azure calls an hour from one agent, reads included | deny |

Revoking access, creating an AWS user (who has no rights until something is granted) and all
reads are allowed. An approval covers exactly one change: the same grantee and group or policy,
the same policy document, the same Graph path and body. Changing one word of a policy document
needs a new approval. Nobody approves their own request (`four-eyes-no-self-approval`), so the
person an agent works for can't approve access for themselves.

Edit the lists marked `EDIT` in `access.cedar`:

```cedar
"Administrators"                                  // EDIT: your admin groups (names or ids)
["dev-readonly"].contains(context.attributes.entitlement)   // EDIT: self-service groups, policy ARNs
context.attributes.email like "*@example.com"     // EDIT: your domain
```

Entries are matched exactly. In Okta, groups are given by id (`00g...`), so list group ids, not
names. An AWS managed policy is its full ARN.

## The mappings

Put the identity MCP server behind the gateway with a mapping file (`PDP_MAPPING`). The examples
in [`examples/access/`](../examples/access/) are for:

- **AWS IAM:** every tool of the AWS IAM MCP server (github.com/awslabs/mcp, `src/iam-mcp-server`).
  AWS has marked this server deprecated in favour of its general AWS MCP server, but the tools
  are the plainest example of IAM changes, one tool per change.
- **Okta:** the user, group and application tools of Okta's MCP server
  (github.com/okta/okta-mcp-server). It has no tool that assigns users or groups to an
  application.
- **Microsoft Entra ID:** Lokka (github.com/merill/lokka), which has one generic tool for any
  Microsoft Graph or Azure call. The rules judge its method and path.

Microsoft's own server for IT admins (github.com/microsoft/EnterpriseMCP) also works with
generic tools, one per method (`microsoft_graph_post`, `microsoft_graph_patch`...). It doesn't
publish their input schema, so there is no example for it. To write one, map each of those tools
to `graph.request` with a literal method in the justification template and the path as an
attribute. Check the argument names against the tool list your client shows.

A tool the mapping doesn't name becomes `mcp.<tool>` and is refused unless a rule allows it.
That includes Lokka's `set-access-token` and `add-graph-permission`.

What each mapping gives the rules:

| Attribute | Value |
|---|---|
| `grantee` | the user, group or role that gets or loses access, as the server names it (AWS user name, Okta user id) |
| `entitlement` | the group (name or id) or the policy ARN |
| `policy_document`, `trust_policy` | the policy as sent (string or object). Rules can't read inside it, but the approval covers it. |
| `email`, `login` | for Okta user profiles |
| `method`, `path`, `body` | for Graph and Azure calls through Lokka |

`resource_type` tells a user from a group or a role (`iam_user`, `iam_group`, `iam_role`,
`okta_user`, `okta_group`, `okta_app`, `graph_path`).

### A reason for every change

The universal rule `writes-need-reason` refuses a write without a reason an auditor can read.
Identity servers have no reason argument, so the mappings describe the change instead, with a
justification template:

```json
"add_user_to_group": {
  "action": "access.grant", "verb": "grant", "resource_type": "iam_user", "resource_id": "/user_name",
  "justification": "add IAM user {/user_name} to group {/group_name}",
  "attributes": { "grantee": "/user_name", "entitlement": "/group_name" }
}
```

A template needs at least one `{/pointer}`, or the engine won't start. If a value is missing or
blank there is no justification at all, so the call is refused. The audit log records the
description; for anything that needs approval, the approver adds the why.

## Limits

- **Names, not meanings.** The engine compares group names, ids and ARNs. A custom group with
  admin rights under another name isn't refused unless you list it. Leaving it off the
  self-service list still sends it to approval.
- **Policy documents aren't read.** No rule looks inside a policy for `"Action": "*"`: every
  inline policy and every new role needs a person. The AWS server refuses some broad policies
  itself.
- **Graph paths are matched as written.** Graph doesn't care about capitals; Cedar does. A path
  in other capitals isn't refused by `graph-privileged-denied`, but it still needs an approval
  like any other write. Nested batch calls (`/$batch`) are writes too, so they also need an
  approval, and the approver should read the body.
- **"Itself" means the same id.** `access-grant-to-requester-needs-security` compares the grantee
  with the agent id and the user id SAMPSN receives. If the identity server names that person
  differently (an Okta id against an email address), the rule can't see that they're the same,
  and only the self-service list stands in the way.
- **One server per engine.** `PDP_MAPPING` holds one mapping, so AWS and Okta in one deployment
  means two engines, one behind each gateway route.
- **Only calls through SAMPSN are checked.** An agent with its own AWS keys or an Okta API token
  gets around it. Give agents no credentials for the identity systems; only the MCP server behind
  the gateway holds them.
