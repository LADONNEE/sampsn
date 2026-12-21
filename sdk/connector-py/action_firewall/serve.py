"""Run a connector's MCP server over stdio (the default) or Streamable HTTP.

stdio: the agent starts the connector itself (Claude Code, Claude Desktop, Cursor). Nothing listens
on the network.

HTTP (`--http` or `MCP_TRANSPORT=http`): for agents that call remote MCP servers, such as Microsoft
Copilot Studio or ChatGPT. Safe by default:

- `MCP_HTTP_TOKEN` is required (at least 32 characters). Every request must carry it as
  `Authorization: Bearer <token>` or `X-API-Key: <token>`; anything else gets 401.
- It listens on 127.0.0.1 (`MCP_HTTP_HOST`, `MCP_HTTP_PORT`, default 8401). Put a TLS-terminating
  proxy or tunnel in front to reach it from elsewhere.
- On any other address it needs TLS (`MCP_HTTP_TLS_CERT` and `MCP_HTTP_TLS_KEY`), or
  `MCP_HTTP_BEHIND_TLS_PROXY=1` when a proxy on the same network terminates TLS.
- Host headers are checked (DNS rebinding protection): add public names a proxy or tunnel uses
  with `MCP_HTTP_ALLOWED_HOSTS` (comma separated, e.g. `mcp.example.com`).

The MCP endpoint is `/mcp`. The identity of the agent and of the person behind it still comes from
the connector's environment (one connector process per agent), as with stdio.
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import os
import sys
from dataclasses import dataclass, field
from typing import Any

MIN_TOKEN_LENGTH = 32


class ConfigError(SystemExit):
    """Refuses to start; the message says what to set."""


@dataclass(frozen=True)
class HttpConfig:
    token: str
    host: str = "127.0.0.1"
    port: int = 8401
    tls_cert: str | None = None
    tls_key: str | None = None
    allowed_hosts: list[str] = field(default_factory=list)


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def http_config(env: dict[str, str] | None = None) -> HttpConfig:
    env = dict(os.environ if env is None else env)
    token = env.get("MCP_HTTP_TOKEN", "")
    if len(token) < MIN_TOKEN_LENGTH:
        raise ConfigError(f"MCP_HTTP_TOKEN must be set to a secret of at least {MIN_TOKEN_LENGTH} characters "
                          "(for example: openssl rand -hex 32)")
    host = env.get("MCP_HTTP_HOST", "127.0.0.1")
    try:
        port = int(env.get("MCP_HTTP_PORT", "8401"))
    except ValueError:
        raise ConfigError("MCP_HTTP_PORT must be a number") from None
    cert, key = env.get("MCP_HTTP_TLS_CERT") or None, env.get("MCP_HTTP_TLS_KEY") or None
    if bool(cert) != bool(key):
        raise ConfigError("set both MCP_HTTP_TLS_CERT and MCP_HTTP_TLS_KEY, or neither")
    if not _is_loopback(host) and not cert and env.get("MCP_HTTP_BEHIND_TLS_PROXY") != "1":
        raise ConfigError(f"refusing plain HTTP on {host}: set MCP_HTTP_TLS_CERT and MCP_HTTP_TLS_KEY, or "
                          "MCP_HTTP_BEHIND_TLS_PROXY=1 if a proxy terminates TLS")
    extra = [h.strip() for h in env.get("MCP_HTTP_ALLOWED_HOSTS", "").split(",") if h.strip()]
    return HttpConfig(token=token, host=host, port=port, tls_cert=cert, tls_key=key, allowed_hosts=extra)


class RequireToken:
    """ASGI middleware: every HTTP request needs the token, compared in constant time."""

    def __init__(self, app: Any, token: str):
        self.app = app
        self.token = token.encode()

    def _ok(self, headers: list[tuple[bytes, bytes]]) -> bool:
        for name, value in headers:
            name = name.lower()
            if name == b"authorization" and value[:7].lower() == b"bearer ":
                if hmac.compare_digest(value[7:].strip(), self.token):
                    return True
            elif name == b"x-api-key" and hmac.compare_digest(value.strip(), self.token):
                return True
        return False

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "http" and not self._ok(scope.get("headers", [])):
            body = json.dumps({"error": "missing or wrong token"}).encode()
            await send({"type": "http.response.start", "status": 401,
                        "headers": [(b"content-type", b"application/json"),
                                    (b"www-authenticate", b"Bearer")]})
            await send({"type": "http.response.body", "body": body})
            return
        await self.app(scope, receive, send)


def http_app(server: Any, cfg: HttpConfig) -> Any:
    from mcp.server.transport_security import TransportSecuritySettings

    hosts = [f"127.0.0.1:{cfg.port}", f"localhost:{cfg.port}", f"{cfg.host}:{cfg.port}", *cfg.allowed_hosts]
    security = TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=hosts,
                                         allowed_origins=[f"https://{h}" for h in cfg.allowed_hosts])
    return RequireToken(server.streamable_http_app(transport_security=security, host=cfg.host), cfg.token)


def serve(server: Any, argv: list[str] | None = None) -> None:
    """Entry point for connectors: stdio unless `--http` or `MCP_TRANSPORT=http`."""
    argv = sys.argv[1:] if argv is None else argv
    if "--http" not in argv and os.environ.get("MCP_TRANSPORT", "stdio") != "http":
        server.run("stdio")
        return
    cfg = http_config()
    import uvicorn

    scheme = "https" if cfg.tls_cert else "http"
    print(f"MCP over Streamable HTTP on {scheme}://{cfg.host}:{cfg.port}/mcp (token required)", file=sys.stderr)
    uvicorn.run(http_app(server, cfg), host=cfg.host, port=cfg.port, ssl_certfile=cfg.tls_cert,
                ssl_keyfile=cfg.tls_key, log_level="warning")
