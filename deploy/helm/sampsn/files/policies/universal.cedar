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

// A pinned MCP tool is called only while it is exactly what a person reviewed: same description,
// input schema and _meta (price). context.tool_pin exists only for systems whose mapping names an
// upstream (see docs/tool-pinning.md); anything but "ok" is refused, including "unverified".
@id("tool-pin-mismatch")
forbid (principal, action, resource)
when { context has tool_pin && context.tool_pin != "ok" };
