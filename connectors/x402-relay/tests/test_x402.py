import base64
import json
import os
import shutil
import subprocess
import threading
import urllib.error
import urllib.request
from decimal import Decimal

import pytest
from action_firewall import ApprovalsClient, HttpDecider, Identity
from eth_account import Account

from conftest import REPO, start_stack, stop_stack
from x402_relay.fake_server import DEFAULT_PAY_TO, FakePaidServer
from x402_relay.fake_server import serve as serve_fake
from x402_relay.quote import KNOWN_ASSETS, mcp_payment_required, payment_required, quotes
from x402_relay.relay import Relay, serve
from x402_relay.wallet import Wallet, WalletError, payment_header, payment_payload, recover_signer

# What PlyMove's MCP endpoint answered to an unpaid explain_position call (2026-12-16).
PLYMOVE_402 = {
    "error": "X-PAYMENT header is required", "x402Version": 1, "tool": "explain_position",
    "accepts": [{"scheme": "exact", "network": "base", "maxAmountRequired": "15000",
                 "resource": "https://mcp.plymove.com/mcp", "description": "PlyMove MCP explain_position (x402 base)",
                 "mimeType": "application/json", "payTo": "0x9c932F539db74Ba822304f0f7264b638465f6eF8",
                 "maxTimeoutSeconds": 120, "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                 "outputSchema": {"input": {"type": "http", "method": "POST", "discoverable": True}},
                 "extra": {"name": "USD Coin", "version": "2"}}],
}


# ---- Quotes --------------------------------------------------------------------------------------

def test_reads_plymove_quote():
    required = payment_required(402, {"content-type": "application/json"}, json.dumps(PLYMOVE_402).encode())
    (q,), skipped = quotes(required, "http", KNOWN_ASSETS)
    assert skipped == []
    assert q.value == Decimal("0.015") and q.asset.symbol == "USDC" and q.chain_id == 8453
    assert q.pay_to == "0x9c932f539db74ba822304f0f7264b638465f6ef8"
    assert q.amount_atomic == 15000 and q.x402_version == 1
    assert q.description == "PlyMove MCP explain_position (x402 base)"
    assert payment_required(200, {}, json.dumps(PLYMOVE_402).encode()) is None
    assert payment_required(402, {}, b"not json") is None


def test_reads_v2_header_and_mcp_result():
    doc = {"x402Version": 2, "resource": {"url": "https://x/api", "description": "report"},
           "accepts": [{"scheme": "exact", "network": "eip155:84532", "amount": "250000",
                        "asset": KNOWN_ASSETS[1].address, "payTo": DEFAULT_PAY_TO, "maxTimeoutSeconds": 60}]}
    header = base64.b64encode(json.dumps(doc).encode()).decode()
    required = payment_required(402, {"PAYMENT-REQUIRED": header}, b"{}")
    (q,), _ = quotes(required, "http", KNOWN_ASSETS)
    assert (q.value, q.chain_id, q.resource, q.description) == (Decimal("0.25"), 84532, "https://x/api", "report")

    message = {"jsonrpc": "2.0", "id": 1, "result": {"isError": True, "structuredContent": doc,
                                                      "content": [{"type": "text", "text": json.dumps(doc)}]}}
    assert mcp_payment_required(message) == doc
    assert mcp_payment_required({"jsonrpc": "2.0", "id": 1, "result": {"content": []}}) is None


def test_skips_what_it_cannot_pay_and_picks_the_cheapest():
    base = PLYMOVE_402["accepts"][0]
    required = {"x402Version": 1, "accepts": [
        {**base, "maxAmountRequired": "20000"},
        {**base, "scheme": "upto"},
        {**base, "asset": "0x0000000000000000000000000000000000000bad"},
        {**base, "network": "solana"},
        {**base, "maxAmountRequired": "-5"},
        {**base, "maxAmountRequired": "15000"},
    ]}
    options, skipped = quotes(required, "http", KNOWN_ASSETS)
    assert [q.amount_atomic for q in options] == [15000, 20000]
    assert len(skipped) == 4


# ---- Wallet --------------------------------------------------------------------------------------

def test_signature_binds_payer_payee_and_amount():
    wallet = Wallet(Account.create().key.hex())
    (q,), _ = quotes(PLYMOVE_402, "http", KNOWN_ASSETS)
    signed = wallet.sign(q)
    auth = signed["authorization"]
    assert auth["to"] == PLYMOVE_402["accepts"][0]["payTo"] and auth["value"] == "15000"
    assert recover_signer(q, auth, signed["signature"]) == wallet.address
    assert recover_signer(q, {**auth, "value": "16000"}, signed["signature"]) != wallet.address
    assert recover_signer(q, {**auth, "to": DEFAULT_PAY_TO}, signed["signature"]) != wallet.address

    name, value = payment_header(q, payment_payload(q, signed))
    decoded = json.loads(base64.b64decode(value))
    assert name == "X-PAYMENT" and decoded["x402Version"] == 1 and decoded["network"] == "base"
    assert decoded["payload"] == signed


def test_wallet_key_file_must_be_private(tmp_path):
    key = Account.create().key.hex()
    f = tmp_path / "wallet.key"
    f.write_text(key)
    f.chmod(0o644)
    with pytest.raises(WalletError, match="chmod 600"):
        Wallet.from_file(str(f))
    f.chmod(0o600)
    w = Wallet.from_file(str(f))
    assert key not in repr(w) and key.removeprefix("0x") not in repr(w)
    with pytest.raises(WalletError) as e:
        Wallet("not-a-key")
    assert "not-a-key" not in str(e.value)


# ---- End to end: real engine and approvals, the relay, a fake paid server --------------------------

@pytest.fixture(scope="module")
def pay_stack(tmp_path_factory):
    """Starter policies with the fake server's address as the one allowed payee."""
    tmp = tmp_path_factory.mktemp("x402")
    policies = tmp / "policies"
    shutil.copytree(REPO / "policies/starter", policies)
    p = policies / "payments.cedar"
    p.write_text(p.read_text().replace("0x0000000000000000000000000000000000000000", DEFAULT_PAY_TO))
    info, processes = start_stack(tmp, policies)
    yield info
    stop_stack(processes)


@pytest.fixture
def wallet():
    return Wallet(Account.create().key.hex())


class Setup:
    def __init__(self, stack, fake, wallet, agent, decider=None, token=None):
        self.fake, self.stack = fake, stack
        self._fake_srv = serve_fake(fake)
        upstream = f"http://127.0.0.1:{self._fake_srv.server_address[1]}/mcp"
        self.relay = Relay({"paid": upstream}, decider or HttpDecider(stack["pdp"]),
                           ApprovalsClient(stack["approvals"]), Identity(agent_id=agent, model="claude-opus-5-5"),
                           wallet, client_token=token)
        self._srv = serve(self.relay, "127.0.0.1", 0)
        self.url = f"http://127.0.0.1:{self._srv.server_address[1]}/paid"
        for s in (self._fake_srv, self._srv):
            threading.Thread(target=s.serve_forever, daemon=True).start()
        self._id = 0

    def post(self, message, headers=None):
        req = urllib.request.Request(self.url, data=json.dumps(message).encode(), method="POST", headers={
            "content-type": "application/json", "accept": "application/json, text/event-stream", **(headers or {})})
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, dict(r.headers.items()), json.loads(r.read() or b"null")
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers.items()), json.loads(e.read() or b"null")

    def call(self, tool, **arguments):
        self._id += 1
        status, headers, doc = self.post({"jsonrpc": "2.0", "id": self._id, "method": "tools/call",
                                          "params": {"name": tool, "arguments": arguments}})
        assert status == 200 and doc["id"] == self._id, (status, doc)
        return headers, doc["result"]

    def close(self):
        for s in (self._srv, self._fake_srv):
            s.shutdown()
            s.server_close()


@pytest.fixture
def setup(pay_stack, wallet, request):
    made = []

    def make(mode="v1", agent=None, **kw):
        fake_kw = {k: kw.pop(k) for k in ("pay_to", "prices") if k in kw}
        s = Setup(pay_stack, FakePaidServer(mode, **fake_kw), kw.pop("wallet", wallet),
                  agent or f"agent-{request.node.name}-{len(made)}", **kw)
        made.append(s)
        return s

    yield make
    for s in made:
        s.close()


def records(stack):
    return [json.loads(line) for line in stack["audit_log"].read_text().splitlines()]


@pytest.mark.parametrize("mode", ["v1", "v2", "mcp"])
def test_cheap_call_is_paid_exactly_and_audited(setup, wallet, mode):
    s = setup(mode)
    headers, result = s.call("explain_position", fen="8/8/8/8/8/8/8/K6k w - - 0 1")
    assert not result.get("isError"), result
    assert "explain_position result" in result["content"][0]["text"]
    assert s.fake.payments == [{"tool": "explain_position", "from": wallet.address, "to": DEFAULT_PAY_TO,
                                "value": 15000, "transaction": s.fake.payments[0]["transaction"]}]
    tx = s.fake.payments[0]["transaction"]
    if mode == "v1":
        assert "X-Payment-Response" in headers or "x-payment-response" in {k.lower() for k in headers}
    request_id = {k.lower(): v for k, v in headers.items()}["x-sampsn-request-id"]

    recs = records(s.stack)
    decision = next(r["body"] for r in recs if r["kind"] == "decision" and r["body"]["request"]["request_id"] == request_id)
    req = decision["request"]
    assert decision["decision"]["outcome"] == "allow"
    assert req["action"] == {"verb": "pay", "name": "payment.send", "tool": "explain_position"}
    assert req["amount"] == {"value": 0.015, "currency": "USDC"}
    assert req["attributes"]["pay_to"] == DEFAULT_PAY_TO and req["attributes"]["chain_id"] == 84532
    assert {"request_id": request_id, "status": "applied", "change_id": tx, "system": "paid"} in \
        [r["body"] for r in recs if r["kind"] == "outcome"]


def test_free_calls_pass_untouched(setup):
    s = setup()
    status, _, init = s.post({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert status == 200 and init["result"]["serverInfo"]["name"] == "fake-paid"
    _, _, listed = s.post({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert "explain_position" in [t["name"] for t in listed["result"]["tools"]]
    _, result = s.call("ping")
    assert not result.get("isError") and s.fake.payments == []


def test_expensive_call_waits_for_finance_and_the_approval_is_used_once(setup, pay_stack):
    s = setup()
    _, first = s.call("build_game_storyboard", pgn="1. e4 e5")
    assert first["isError"] and first["structuredContent"]["status"] == "require_approval", first
    approval_id = first["structuredContent"]["approval_id"]
    assert "finance" in first["content"][0]["text"] and s.fake.payments == []

    _, waiting = s.call("build_game_storyboard", pgn="1. e4 e5")
    assert waiting["structuredContent"]["status"] == "pending_approval" and s.fake.payments == []

    # A different game is a different call: the approval does not cover it.
    _, other = s.call("build_game_storyboard", pgn="1. d4 d5")
    assert other["structuredContent"]["status"] == "require_approval"
    assert other["structuredContent"]["approval_id"] != approval_id

    req = urllib.request.Request(f"{pay_stack['approvals']}/v0/approvals/{approval_id}/approve", data=b"{}",
                                 method="POST", headers={"content-type": "application/json",
                                                         "authorization": "Bearer tok-finance"})
    urllib.request.urlopen(req).read()

    _, paid = s.call("build_game_storyboard", pgn="1. e4 e5")
    assert not paid.get("isError"), paid
    assert [p["value"] for p in s.fake.payments] == [120000]

    _, again = s.call("build_game_storyboard", pgn="1. e4 e5")
    assert again["structuredContent"]["status"] == "require_approval" and len(s.fake.payments) == 1


def test_unknown_payee_is_refused_before_signing(setup):
    s = setup(pay_to="0x3333333333333333333333333333333333333333")
    _, result = s.call("explain_position", fen="x")
    assert result["isError"] and result["structuredContent"]["reasons"] == ["payment-payee-not-allowed"]
    assert s.fake.payments == [] and s.fake.rejected == []  # nothing was even sent


def test_over_the_per_call_limit_is_refused(setup):
    s = setup()
    _, result = s.call("export_season")
    assert result["structuredContent"]["status"] == "deny"
    assert "payment-over-0.50" in result["structuredContent"]["reasons"] and s.fake.payments == []


def test_daily_budget_stops_the_agent(setup):
    s = setup(prices={"bulk": 90000})  # 0.09 USDC: 11 calls are 0.99, the 12th would make 1.08
    for i in range(11):
        _, r = s.call("bulk", n=i)
        assert not r.get("isError"), (i, r)
    _, r = s.call("bulk", n=11)
    assert r["structuredContent"]["reasons"] == ["payment-daily-budget"] and len(s.fake.payments) == 11
    # Another agent has its own budget.
    other = setup(prices={"bulk": 90000})
    _, r = other.call("bulk", n=0)
    assert not r.get("isError")


def test_engine_down_means_no_payment(setup):
    s = setup(decider=HttpDecider("http://127.0.0.1:9"))
    _, result = s.call("explain_position", fen="x")
    assert result["structuredContent"]["reasons"] == ["engine-unavailable"] and s.fake.payments == []


def test_unsigned_payments_do_not_count_refused_signed_ones_do(setup, pay_stack):
    s = setup(wallet=None)
    _, result = s.call("explain_position", fen="x")
    assert result["isError"] and "no wallet configured" in result["content"][0]["text"]
    request_id = result["structuredContent"]["request_id"]
    outcomes = [r["body"] for r in records(pay_stack) if r["kind"] == "outcome"]
    assert any(o["request_id"] == request_id and o["status"] == "failed" for o in outcomes)

    class Broke(FakePaidServer):
        def verify(self, tool, url, payload):
            return "insufficient funds"

    s2 = setup()
    s2.fake.__class__ = Broke
    _, result = s2.call("explain_position", fen="x")
    assert result["isError"] and "refused the payment" in result["content"][0]["text"]
    # Signed and handed over: it still counts, since the server could submit it until it expires.
    request_id = result["structuredContent"]["request_id"]
    outcomes = [r["body"] for r in records(pay_stack) if r["kind"] == "outcome"]
    assert any(o["request_id"] == request_id and o["status"] == "applied" and
               o["change_id"] == "x402-refused-authorisation-outstanding" for o in outcomes)


def test_client_token_and_routing(setup):
    s = setup(token="relay-test-token")
    status, _, doc = s.post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert status == 401
    status, _, doc = s.post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                            {"authorization": "Bearer relay-test-token"})
    assert status == 200 and doc["result"]["tools"]
    with pytest.raises(ValueError, match="https"):
        Relay({"x": "http://example.com/mcp"}, HttpDecider("http://127.0.0.1:9"), ApprovalsClient(""),
              Identity("a"), None)


def test_audit_log_still_verifies(pay_stack, setup):
    setup().call("explain_position", fen="x")
    out = subprocess.run([pay_stack["binary"], "audit-verify", str(pay_stack["audit_log"]), pay_stack["audit_pub"]],
                         capture_output=True, text=True, env={**os.environ})
    assert out.returncode == 0, out.stderr


def test_works_with_a_real_mcp_client(setup):
    import anyio
    from mcp import Client

    s = setup()

    async def run():
        async with Client(s.url) as c:
            tools = [t.name for t in (await c.list_tools()).tools]
            paid = await c.call_tool("explain_position", {"fen": "x"})
            refused = await c.call_tool("build_game_storyboard", {"pgn": "1. e4"})
            return tools, paid, refused

    tools, paid, refused = anyio.run(run)
    assert "explain_position" in tools
    assert not paid.is_error and len(s.fake.payments) == 1
    assert refused.is_error and refused.structured_content["status"] == "require_approval"
