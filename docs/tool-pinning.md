# Tool pinning

An MCP server can change a tool after you approved it. The new description might tell the agent
to do something else, the input schema might accept more, or the price in `_meta` might go up.
The agent reads the new version and acts on it. Tool pinning refuses calls to a tool until a
person has reviewed its current definition.

## How it works

1. You run `pdp pins` once. It fetches the MCP server's `tools/list` and prints one hash per
   tool. You review the tools and paste the hashes into the mapping file.
2. The engine fetches the list again every 5 minutes (`check_every_secs`) and compares each tool
   with its pin.
3. For calls to that system, policies see `context.tool_pin`:

| Value | Meaning |
|---|---|
| `ok` | the tool is exactly what was pinned |
| `changed` | its description, input schema, annotations or `_meta` (such as a price) differ |
| `removed` | it was pinned, but the server no longer lists it |
| `unpinned` | the server lists it, or the agent calls it, but nobody pinned it |
| `unverified` | no successful check for `max_age_secs` (15 minutes by default) |

The starter rule `tool-pin-mismatch` (in `universal.cedar`) refuses everything but `ok`,
including `unverified`. If the server cannot be reached, its tools are refused once the last
good check is too old.

The engine fetches the tool list itself because the gateway only sees the agent's requests,
never the server's answers.

## Setup

In the mapping file (`PDP_MAPPING`):

```json
{
  "system": "plymove",
  "upstream": {
    "url": "https://mcp.example.com/mcp",
    "token_env": "UPSTREAM_MCP_TOKEN",
    "token_header": "authorization",
    "check_every_secs": 300,
    "max_age_secs": 900
  },
  "pins": {
    "explain_position": "sha256:3f0c…",
    "compare_moves": "sha256:9a41…"
  }
}
```

- `url` is the server's Streamable HTTP endpoint and must use `https` (plain `http` is
  accepted for localhost only).
- `token_env` names the environment variable that holds the server's token. The token itself
  never goes in the file. With `token_header` `authorization` it is sent as `Bearer <token>`;
  any other header name gets the token as is (for example `x-api-key`).
- `check_every_secs` and `max_age_secs` are optional.

Then print the current hashes:

```sh
UPSTREAM_MCP_TOKEN=… pdp pins mapping.json
```

The command lists each tool as `new`, `unchanged`, `CHANGED` or `REMOVED`, with the start of
its description, on stderr. It prints the `pins` object to paste on stdout. Read what changed
before you paste it: the point is that a person looked.

With Helm, put the same object in `pdp.mapping` and keep the token in a Secret of your own:

```yaml
pdp:
  mapping: { system: plymove, upstream: { url: "https://mcp.example.com/mcp", token_env: UPSTREAM_MCP_TOKEN }, pins: { … } }
  upstreamTokenSecret: { name: plymove-mcp-token, key: token }
```

`GET /healthz` shows `tool_pins`: when the last check succeeded, how many tools are pinned,
every tool that is not `ok`, and the last error. The engine also logs a warning when a pinned
tool changes.

## What a hash covers

A hash is SHA-256 over the whole tool object (name, description, `inputSchema`,
`outputSchema`, `annotations`, `_meta`). Keys are sorted at every level and spacing is
ignored, so reformatting the JSON does not count as a change. Any change to the content does.

## Limits

- The engine checks the list it fetches itself. A server that deliberately shows the agent a
  different list from the one it shows the engine is not caught: the gateway does not see
  responses. Run agents only against servers you have a contract with, and use pinning to catch
  changes, not hostile servers.
- A tool can change and be called in the time between two checks (5 minutes by default). Lower
  `check_every_secs` for tools that move money.
- Only calls that name a tool are checked: every call through the MCP gateway does.
  `POST /v0/decide` calls to a pinned system that leave out `action.tool` get `unpinned` and
  are refused by the starter rule.
- One upstream per mapping file, as with the rest of the mapping.
