// bunny.net CDN pack: let an agent deploy a static site without trusting it with the account.
// The connector (connectors/bunny) adds context.attributes, read from bunny.net and the local folder:
//   storage: zone, upload_count, delete_count, bytes, sensitive_files, plan_sha256 (deploy), path (one file)
//   CDN:     pull_zone (name)
//   DNS:     domain, record, record_type, value, old_value
// Edit the two allow-lists below for your own zones.

// ---- Storage: deploys to the allowed zones only ------------------------------------------------

@id("storage-zone-not-allowed")
forbid (principal, action in [Action::"storage.deploy", Action::"storage.upload", Action::"storage.delete_file"], resource)
unless { context.attributes has zone && ["sampsn"].contains(context.attributes.zone) };

// .env files, keys, .git and other dotfiles never go to a public CDN, approval or not.
@id("no-secrets-on-cdn")
forbid (principal, action in [Action::"storage.deploy", Action::"storage.upload"], resource)
when { context.attributes has sensitive_files && context.attributes.sensitive_files > 0 };

// A deploy that removes more than a few files (an agent "cleaning up" the site) waits for the owner.
// The approval is bound to the exact plan: a different set of files needs a new one.
@id("deploy-deleting-files-needs-site-owner")
@approval("site-owner")
@approval_sla_minutes("240")
@approval_message("This deploy deletes more than 3 files from the CDN.")
forbid (principal, action == Action::"storage.deploy", resource)
when {
  context.attributes has delete_count && context.attributes.delete_count > 3 &&
  !(context.approved && context has approval_group && context.approval_group == "site-owner")
};

@id("delete-file-needs-site-owner")
@approval("site-owner")
@approval_sla_minutes("240")
@approval_message("Deleting a file from the CDN needs the site owner.")
forbid (principal, action == Action::"storage.delete_file", resource)
unless { context.approved && context has approval_group && context.approval_group == "site-owner" };

@id("site-deploy-allowed")
@obligation("attach_change_id")
permit (principal, action in [Action::"storage.deploy", Action::"storage.upload", Action::"storage.delete_file"], resource);

// ---- CDN cache ---------------------------------------------------------------------------------

@id("pull-zone-not-allowed")
forbid (principal, action == Action::"pull_zone.purge", resource)
unless { context.attributes has pull_zone && ["sampsn"].contains(context.attributes.pull_zone) };

@id("purge-allowed")
permit (principal, action == Action::"pull_zone.purge", resource);

// ---- DNS: every change waits for the domain owner ----------------------------------------------

// Nameserver records move the whole domain somewhere else: never through an agent.
@id("dns-nameservers-denied")
forbid (principal, action in [Action::"dns.add_record", Action::"dns.update_record", Action::"dns.delete_record"], resource)
when { context.attributes has record_type && ["NS", "SOA"].contains(context.attributes.record_type) };

@id("dns-change-needs-domain-owner")
@approval("domain-owner")
@approval_sla_minutes("1440")
@approval_message("DNS changes need the domain owner.")
forbid (principal, action in [Action::"dns.add_record", Action::"dns.update_record", Action::"dns.delete_record"], resource)
unless { context.approved && context has approval_group && context.approval_group == "domain-owner" };

@id("dns-change-allowed")
@obligation("attach_change_id")
permit (principal, action in [Action::"dns.add_record", Action::"dns.update_record", Action::"dns.delete_record"], resource);

// ---- Account level: never by an agent, whoever approves ----------------------------------------

@id("cdn-account-actions-denied")
forbid (
  principal,
  action in [Action::"storage_zone.delete", Action::"pull_zone.delete", Action::"dns_zone.delete",
             Action::"storage_zone.reset_password", Action::"storage_zone.read_password",
             Action::"api_key.read", Action::"api_key.create", Action::"api_key.delete"],
  resource
);
