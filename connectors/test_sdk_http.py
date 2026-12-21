"""Connectors over Streamable HTTP (action_firewall.serve): token required, safe defaults, same checks."""

import socket
import threading
import time

import anyio
import httpx2 as httpx
import pytest
import uvicorn
from mcp import Client
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client

from action_firewall import Identity
from action_firewall.serve import ConfigError, HttpConfig, http_app, http_config
from o2c_connector.mock_s4 import MockS4
from o2c_connector.server import build_server

TOKEN = "t" * 40
CLERK = Identity(agent_id="o2c-assistant", on_behalf_of="u-1007", roles=["ar_clerk"])


class DenyingDecider:
    def __init__(self):
        self.seen = []

    def decide(self, request):
        self.seen.append(request)
        return {"outcome": "deny", "request_id": request["request_id"], "policy_version": "test",
                "reasons": ["writes-need-reason"]}

    def report_outcome(self, outcome):
        pass


def test_config_refuses_unsafe_settings():
    with pytest.raises(ConfigError, match="MCP_HTTP_TOKEN"):
        http_config({})
    with pytest.raises(ConfigError, match="MCP_HTTP_TOKEN"):
        http_config({"MCP_HTTP_TOKEN": "short"})
    with pytest.raises(ConfigError, match="refusing plain HTTP"):
        http_config({"MCP_HTTP_TOKEN": TOKEN, "MCP_HTTP_HOST": "0.0.0.0"})
    with pytest.raises(ConfigError, match="both"):
        http_config({"MCP_HTTP_TOKEN": TOKEN, "MCP_HTTP_TLS_CERT": "c.pem"})
    ok = http_config({"MCP_HTTP_TOKEN": TOKEN, "MCP_HTTP_HOST": "0.0.0.0", "MCP_HTTP_BEHIND_TLS_PROXY": "1",
                      "MCP_HTTP_ALLOWED_HOSTS": "mcp.example.com, other.example.com"})
    assert ok.allowed_hosts == ["mcp.example.com", "other.example.com"]
    assert http_config({"MCP_HTTP_TOKEN": TOKEN}).host == "127.0.0.1"


@pytest.fixture()
def served():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    decider = DenyingDecider()
    server = build_server(MockS4.with_sample_data(), decider, CLERK, "sap-test")
    cfg = HttpConfig(token=TOKEN, port=port)
    uv = uvicorn.Server(uvicorn.Config(http_app(server, cfg), host="127.0.0.1", port=port, log_level="warning"))
    t = threading.Thread(target=uv.run, daemon=True)
    t.start()
    for _ in range(100):
        if uv.started:
            break
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}/mcp", decider
    uv.should_exit = True
    t.join(timeout=5)


def _client(url, headers):
    return Client(streamable_http_client(url, http_client=create_mcp_http_client(headers=headers)))


def test_without_the_token_nothing_is_reachable(served):
    url, decider = served
    for headers in ({}, {"authorization": "Bearer wrong"}, {"x-api-key": "t" * 39}):
        r = httpx.post(url, headers={**headers, "content-type": "application/json",
                                     "accept": "application/json, text/event-stream"},
                       json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert r.status_code == 401, headers
    assert decider.seen == []


def test_unknown_host_header_is_refused(served):
    url, _ = served
    r = httpx.post(url, headers={"authorization": f"Bearer {TOKEN}", "host": "evil.example.com",
                                 "content-type": "application/json", "accept": "application/json, text/event-stream"},
                   json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert r.status_code in (400, 403, 421)


@pytest.mark.parametrize("headers", [{"authorization": f"Bearer {TOKEN}"}, {"x-api-key": TOKEN}])
def test_with_the_token_tools_work_and_writes_are_still_decided(served, headers):
    url, decider = served

    async def run():
        async with _client(url, headers) as c:
            tools = {t.name for t in (await c.list_tools()).tools}
            read = await c.call_tool("get_sales_order", {"sales_order": "4500012345"})
            write = await c.call_tool("release_credit_block", {"sales_order": "4500012345", "reason": "paid"})
            return tools, read.structured_content, write.structured_content

    tools, read, write = anyio.run(run)
    assert {"get_sales_order", "release_credit_block", "remove_delivery_block"} <= tools
    assert read["sales_order"] == "4500012345"
    assert write["status"] == "deny"
    assert len(decider.seen) == 1
    assert decider.seen[0]["amount"]["value"] == 184000  # read from S/4, not from the agent
