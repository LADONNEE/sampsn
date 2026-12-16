// Access and IAM pack: who may sign in, to what, with which rights.
// The MCP mappings (examples/access/) turn identity servers' tool calls into:
//   access.grant         a user or group gets a group, role or policy. context.attributes:
//                        grantee (who gets it), entitlement (group name or id, policy ARN)
//   access.revoke        the reverse: remove from a group, detach or delete a policy, delete a key
//   access.policy_write  an inline policy document (AWS put_user_policy, put_role_policy)
//   access.role_create   a new role and who may assume it (AWS create_role)
//   credential.create    a long-lived secret for an account (AWS access key)
//   identity.create      a new user or group (email, login when the server has them)
//   identity.update      a changed profile (email, login, group name)
//   identity.delete      a deleted or deactivated user or group
//   identity.export      a file with every user in it
//   app.change           an application integration created, changed, switched on or off
//   graph.request        a Microsoft Graph or Azure call through a generic tool (method, path)
// Identity servers take no reason, so the mappings describe the change ("add IAM user ann to
// group dev-readonly") and that is the reason the audit log records (writes-need-reason).
// Edit the lists marked EDIT. See docs/access-iam.md.

// ---- Grants ------------------------------------------------------------------------------------

// Administrator rights are never handed out by an agent, approval or not: a person does that
// in the console, under their own name.
@id("access-admin-denied")
forbid (principal, action in [Action::"access.grant", Action::"access.policy_write"], resource)
when {
  context.attributes has entitlement &&
  [
    "arn:aws:iam::aws:policy/AdministratorAccess",
    "arn:aws:iam::aws:policy/IAMFullAccess",
    "arn:aws:iam::aws:policy/PowerUserAccess",
    "Administrators"                                  // EDIT: your admin groups (names or ids)
  ].contains(context.attributes.entitlement)
};

// An agent doesn't give access to itself or to the person it works for. A person in security
// does, and never the one who asked (approvals are refused to the requester).
@id("access-grant-to-requester-needs-security")
@approval("security")
@approval_sla_minutes("240")
@approval_message("The agent is giving access to itself or to the person it works for.")
forbid (principal, action in [Action::"access.grant", Action::"access.policy_write"], resource)
when {
  context.attributes has grantee &&
  (context.attributes.grantee == context.agent.id ||
   (context has on_behalf_of && context.attributes.grantee == context.on_behalf_of.id)) &&
  !(context.approved && context has approval_group && context.approval_group == "security")
};

// Groups and policies the agent may hand out on its own; anything else, a person in security
// reads it first. The approval covers exactly this grantee and this entitlement.
@id("access-grant-needs-security")
@approval("security")
@approval_sla_minutes("240")
@approval_message("This access is not on the list the agent may grant by itself.")
forbid (principal, action == Action::"access.grant", resource)
unless {
  (context.attributes has entitlement &&
   ["dev-readonly"].contains(context.attributes.entitlement)) ||   // EDIT: self-service groups, policy ARNs
  (context.approved && context has approval_group && context.approval_group == "security")
};

// A runaway agent stops after 20 grants an hour, approval or not.
@id("access-grants-per-hour")
forbid (principal, action == Action::"access.grant", resource)
when { context has totals && context.totals.hour_count >= 20 };

// A policy document or a trust policy can say anything ("Action": "*"): security reads it. The
// approval covers exactly this document.
@id("access-policy-needs-security")
@approval("security")
@approval_sla_minutes("240")
@approval_message("A new or changed permission policy, or a new role.")
forbid (principal, action in [Action::"access.policy_write", Action::"access.role_create"], resource)
unless { context.approved && context has approval_group && context.approval_group == "security" };

// ---- Revokes -----------------------------------------------------------------------------------

// Taking access away is safe one at a time; 50 in an hour is a lockout.
@id("access-revokes-per-hour")
forbid (principal, action == Action::"access.revoke", resource)
when { context has totals && context.totals.hour_count >= 50 };

// ---- Accounts and secrets ----------------------------------------------------------------------

// A long-lived key works without the agent and outlives it.
@id("credential-create-needs-security")
@approval("security")
@approval_sla_minutes("240")
@approval_message("A new long-lived access key.")
forbid (principal, action == Action::"credential.create", resource)
unless { context.approved && context has approval_group && context.approval_group == "security" };

// An account with an outside address is a way in for someone outside. A domain matches exactly:
// "x@mail.example.com" is not "@example.com".
@id("identity-outside-email-needs-security")
@approval("security")
@approval_sla_minutes("240")
@approval_message("The new or changed account has an email address outside the company.")
forbid (principal, action in [Action::"identity.create", Action::"identity.update"], resource)
when {
  context.attributes has email &&
  !(context.attributes.email like "*@example.com") &&             // EDIT: your domain
  !(context.approved && context has approval_group && context.approval_group == "security")
};

// Changing a profile can change the sign-in name or the address a password reset goes to.
@id("identity-update-needs-security")
@approval("security")
@approval_sla_minutes("240")
@approval_message("A changed user or group profile.")
forbid (principal, action == Action::"identity.update", resource)
unless { context.approved && context has approval_group && context.approval_group == "security" };

@id("identity-creates-per-day")
forbid (principal, action == Action::"identity.create", resource)
when { context has totals && context.totals.day_count >= 20 };

@id("identity-delete-needs-security")
@approval("security")
@approval_sla_minutes("240")
@approval_message("A user or group is deleted or deactivated.")
forbid (principal, action == Action::"identity.delete", resource)
unless { context.approved && context has approval_group && context.approval_group == "security" };

@id("identity-export-needs-security")
@approval("security")
@approval_sla_minutes("240")
@approval_message("Every user's profile goes into a file.")
forbid (principal, action == Action::"identity.export", resource)
unless { context.approved && context has approval_group && context.approval_group == "security" };

@id("app-change-needs-security")
@approval("security")
@approval_sla_minutes("240")
@approval_message("An application integration is created, changed, switched on or off.")
forbid (principal, action == Action::"app.change", resource)
unless { context.approved && context has approval_group && context.approval_group == "security" };

// ---- Microsoft Graph and Azure through one generic tool ----------------------------------------

// Directory roles, app permissions, owners and sign-in methods are how an account becomes an
// administrator or is taken over. Paths are matched as written (case matters), so a path in
// other capitals is not refused here: it still needs approval below, like every write.
@id("graph-privileged-denied")
forbid (principal, action == Action::"graph.request", resource)
when {
  context.attributes has method && context.attributes.method != "get" &&
  context.attributes has path &&
  (context.attributes.path like "*roleManagement*" ||
   context.attributes.path like "*directoryRoles*" ||
   context.attributes.path like "*roleAssignments*" ||
   context.attributes.path like "*appRoleAssign*" ||
   context.attributes.path like "*oauth2PermissionGrants*" ||
   context.attributes.path like "*/owners*" ||
   context.attributes.path like "*/authentication/*" ||
   context.attributes.path like "*addPassword*" ||
   context.attributes.path like "*addKey*" ||
   context.attributes.path like "*federatedIdentityCredentials*")
};

// Reads are allowed; every other method (post, put, patch, delete) a person reads first. The
// approval covers exactly this method, path and body.
@id("graph-write-needs-security")
@approval("security")
@approval_sla_minutes("240")
@approval_message("A change in Microsoft Entra ID or Azure.")
forbid (principal, action == Action::"graph.request", resource)
unless {
  (context.attributes has method && context.attributes.method == "get") ||
  (context.approved && context has approval_group && context.approval_group == "security")
};

@id("graph-requests-per-hour")
forbid (principal, action == Action::"graph.request", resource)
when { context has totals && context.totals.hour_count >= 300 };

@id("access-allowed")
permit (
  principal,
  action in [
    Action::"access.grant", Action::"access.revoke", Action::"access.policy_write",
    Action::"access.role_create", Action::"credential.create", Action::"identity.create",
    Action::"identity.update", Action::"identity.delete", Action::"identity.export",
    Action::"app.change", Action::"graph.request"
  ],
  resource
);
