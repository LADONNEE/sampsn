// Reads are allowed for every agent. Anything not permitted elsewhere is denied by default.

@id("reads-allowed")
permit (principal, action, resource)
when { context.verb == "read" };
