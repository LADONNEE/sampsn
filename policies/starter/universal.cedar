// Rules that apply to every connected system (SAP, Salesforce, ...), written only against the
// generic action model. No system-specific action names here.

// Every change needs a reason an auditor can read.
@id("writes-need-reason")
forbid (principal, action, resource)
when { context.verb != "read" }
unless { context has justification };
