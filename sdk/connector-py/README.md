# Connector SDK (Python)

Standard library only. `Guard.write(...)` runs the shared flow: resolve an approval, build the
ActionRequest from facts the connector read from its system, ask the engine, apply only on
`allow`, open an approval on `require_approval`, and report the change id to the audit log.
Both connectors (`connectors/sap-o2c`, `connectors/salesforce`) are built on it.

## Serving over HTTP

`action_firewall.serve.serve(server)` runs a connector's MCP server over stdio by default, or over
Streamable HTTP with `--http` (or `MCP_TRANSPORT=http`) for agents that call remote MCP servers,
such as Microsoft Copilot Studio or ChatGPT. Uses the `mcp` package, which the connectors already need.

| Setting | Default | |
|---|---|---|
| `MCP_HTTP_TOKEN` | required | at least 32 characters (`openssl rand -hex 32`); every request sends it as `Authorization: Bearer <token>` or `X-API-Key: <token>`, otherwise 401 |
| `MCP_HTTP_HOST`, `MCP_HTTP_PORT` | `127.0.0.1`, `8401` | the endpoint is `/mcp` |
| `MCP_HTTP_TLS_CERT`, `MCP_HTTP_TLS_KEY` | none | needed on any non-loopback address |
| `MCP_HTTP_BEHIND_TLS_PROXY=1` | off | non-loopback without TLS, when a proxy on the same network terminates TLS |
| `MCP_HTTP_ALLOWED_HOSTS` | none | public host names a proxy or tunnel uses (Host header check against DNS rebinding) |

Reach it from outside only through HTTPS: a TLS certificate here, or a TLS-terminating proxy or
tunnel in front of 127.0.0.1. The agent's identity still comes from the connector's environment, so
run one connector process per agent.

To try it with Copilot Studio through an ngrok tunnel, see
[examples/copilot-studio](../../examples/copilot-studio/README.md).
