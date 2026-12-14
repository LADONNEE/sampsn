// Rules that apply to every connected system (SAP, Salesforce, ...), written only against the
// generic action model. No system-specific action names here.

// Every change needs a reason an auditor can read.
@id("writes-need-reason")
forbid (principal, action, resource)
when { context.verb != "read" }
unless { context has justification };

// Secrets (passwords, API keys) are never handed to an agent, even as a "read".
@id("secrets-never-revealed")
forbid (principal, action, resource)
when { context.attributes has reveals_secret && context.attributes.reveals_secret == true };
