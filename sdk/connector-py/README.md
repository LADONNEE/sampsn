# Connector SDK (Python)

Standard library only. `Guard.write(...)` runs the shared flow: resolve an approval, build the
ActionRequest from facts the connector read from its system, ask the engine, apply only on
`allow`, open an approval on `require_approval`, and report the change id to the audit log.
Both connectors (`connectors/sap-o2c`, `connectors/salesforce`) are built on it.
