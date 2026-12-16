"""A paid MCP server for tests and the demo: charges per tool call with x402, settles nothing on chain.

It speaks just enough MCP (initialize, tools/list, tools/call; JSON answers) and checks a payment the
way a facilitator would before settling: the signature recovers to ``from``, the amount and payee are
exactly the quote's, the time window is open and the nonce is new. A valid payment "settles" with a
made-up transaction hash; no chain, no money.

Modes: ``v1`` (HTTP 402, quote in the body, X-PAYMENT), ``v2`` (HTTP 402, PAYMENT-REQUIRED header,
PAYMENT-SIGNATURE) and ``mcp`` (x402 v2 MCP transport: quote in an isError tool result, payment in
params._meta["x402/payment"]).

Run: ``x402-fake-server`` (env FAKE_X402_ADDR, default 127.0.0.1:8403; FAKE_X402_MODE; FAKE_X402_PAY_TO).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .quote import KNOWN_ASSETS, quotes
from .wallet import recover_signer

USDC_BASE_SEPOLIA = KNOWN_ASSETS[1]
DEFAULT_PAY_TO = "0x2222222222222222222222222222222222222222"

# Prices in USDC atomic units (6 decimals): 15000 = 0.015 USDC.
DEFAULT_PRICES = {"explain_position": 15000, "compare_moves": 30000, "build_game_storyboard": 120000,
                  "export_season": 600000}
FREE_TOOLS = {"ping"}


def _b64(doc: dict[str, Any]) -> str:
    return base64.b64encode(json.dumps(doc).encode()).decode()


class FakePaidServer:
    def __init__(self, mode: str = "v1", pay_to: str = DEFAULT_PAY_TO, prices: dict[str, int] | None = None,
                 network: str | None = None):
        assert mode in ("v1", "v2", "mcp")
        self.mode, self.pay_to = mode, pay_to
        self.prices = dict(DEFAULT_PRICES if prices is None else prices)
        self.network = network or ("base-sepolia" if mode == "v1" else "eip155:84532")
        self.payments: list[dict[str, Any]] = []  # settled
        self.rejected: list[str] = []
        self._nonces: set[str] = set()
        self._lock = threading.Lock()

    def requirement(self, tool: str, url: str) -> dict[str, Any]:
        req = {"scheme": "exact", "network": self.network, "asset": USDC_BASE_SEPOLIA.address, "payTo": self.pay_to,
               "maxTimeoutSeconds": 120, "extra": {"name": "USDC", "version": "2"}}
        if self.mode == "v1":
            req.update(maxAmountRequired=str(self.prices[tool]), resource=url, mimeType="application/json",
                       description=f"Fake paid MCP {tool}")
        else:
            req["amount"] = str(self.prices[tool])
        return req

    def payment_required(self, tool: str, url: str) -> dict[str, Any]:
        doc: dict[str, Any] = {"x402Version": 1 if self.mode == "v1" else 2, "error": "payment required",
                               "accepts": [self.requirement(tool, url)]}
        if self.mode != "v1":
            doc["resource"] = {"url": url, "description": f"Fake paid MCP {tool}", "mimeType": "application/json"}
        return doc

    def verify(self, tool: str, url: str, payload: dict[str, Any]) -> str | None:
        """None if the payment is good (and settles it), else why not."""
        expected = self.requirement(tool, url)
        required = self.payment_required(tool, url)
        (q,), _ = quotes(required, "http", KNOWN_ASSETS)
        if payload.get("x402Version") != required["x402Version"]:
            return "wrong x402Version"
        if self.mode == "v1" and (payload.get("scheme"), payload.get("network")) != ("exact", self.network):
            return "wrong scheme or network"
        if self.mode != "v1" and payload.get("accepted") != expected:
            return "accepted requirements differ from the quote"
        p = payload.get("payload") or {}
        auth, sig = p.get("authorization") or {}, p.get("signature", "")
        try:
            signer = recover_signer(q, auth, sig)
        except Exception as e:  # noqa: BLE001 - any malformed payload is a rejection
            return f"bad signature: {e}"
        now = int(time.time())
        if signer.lower() != str(auth.get("from", "")).lower():
            return "signature is not from the payer"
        if str(auth.get("to", "")).lower() != self.pay_to.lower():
            return "wrong payee"
        if auth.get("value") != str(self.prices[tool]):
            return "wrong amount"
        if not int(auth.get("validAfter", 0)) <= now < int(auth.get("validBefore", 0)):
            return "outside the validity window"
        with self._lock:
            if auth.get("nonce") in self._nonces:
                return "nonce already used"
            self._nonces.add(auth["nonce"])
            tx = "0x" + hashlib.sha256(auth["nonce"].encode()).hexdigest()
            self.payments.append({"tool": tool, "from": signer, "to": auth["to"], "value": int(auth["value"]),
                                  "transaction": tx})
        return None

    def settle_doc(self) -> dict[str, Any]:
        last = self.payments[-1]
        return {"success": True, "transaction": last["transaction"], "network": self.network, "payer": last["from"]}

    def handle(self, headers: dict[str, str], body: bytes, url: str) -> tuple[int, dict[str, str], dict[str, Any]]:
        h = {k.lower(): v for k, v in headers.items()}
        msg = json.loads(body or b"{}")
        mid, method, params = msg.get("id"), msg.get("method"), msg.get("params") or {}
        ok = {"content-type": "application/json"}
        if method == "initialize":
            return 200, ok, {"jsonrpc": "2.0", "id": mid, "result": {
                "protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                "serverInfo": {"name": "fake-paid", "version": "1"}}}
        if method == "notifications/initialized":
            return 202, ok, {}
        if method == "tools/list":
            tools = [{"name": t, "description": f"{t} (paid)", "inputSchema": {"type": "object"}}
                     for t in [*self.prices, *FREE_TOOLS]]
            return 200, ok, {"jsonrpc": "2.0", "id": mid, "result": {"tools": tools}}
        if method != "tools/call":
            return 200, ok, {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "unknown method"}}
        tool = params.get("name")
        result = {"content": [{"type": "text", "text": f"{tool} result for {json.dumps(params.get('arguments'))}"}]}
        if tool in FREE_TOOLS:
            return 200, ok, {"jsonrpc": "2.0", "id": mid, "result": result}
        if tool not in self.prices:
            return 200, ok, {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": "unknown tool"}}
        required = self.payment_required(tool, url)

        if self.mode == "mcp":
            payment = (params.get("_meta") or {}).get("x402/payment")
            why = self.verify(tool, url, payment) if payment else "payment required"
            if why:
                if payment:
                    self.rejected.append(why)
                return 200, ok, {"jsonrpc": "2.0", "id": mid, "result": {
                    "content": [{"type": "text", "text": json.dumps({**required, "error": why})}],
                    "structuredContent": {**required, "error": why}, "isError": True}}
            return 200, ok, {"jsonrpc": "2.0", "id": mid,
                             "result": {**result, "_meta": {"x402/payment-response": self.settle_doc()}}}

        header = "x-payment" if self.mode == "v1" else "payment-signature"
        if header not in h:
            return self._402(required, "payment required")
        try:
            payment = json.loads(base64.b64decode(h[header]))
        except ValueError:
            payment = {}
        why = self.verify(tool, url, payment)
        if why:
            self.rejected.append(why)
            return self._402(required, why)
        name = "x-payment-response" if self.mode == "v1" else "payment-response"
        return 200, {**ok, name: _b64(self.settle_doc())}, {"jsonrpc": "2.0", "id": mid, "result": result}

    def _402(self, required: dict[str, Any], why: str) -> tuple[int, dict[str, str], dict[str, Any]]:
        if self.mode == "v1":
            return 402, {"content-type": "application/json"}, {**required, "error": why}
        return 402, {"content-type": "application/json", "payment-required": _b64({**required, "error": why})}, {}


def serve(fake: FakePaidServer, host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self) -> None:  # noqa: N802
            body = self.rfile.read(int(self.headers.get("content-length") or 0))
            url = f"http://{self.headers.get('host')}{self.path}"
            status, headers, doc = fake.handle(dict(self.headers.items()), body, url)
            data = json.dumps(doc).encode() if doc else b""
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, fmt: str, *args: Any) -> None:
            pass

    return ThreadingHTTPServer((host, port), Handler)


def main() -> None:
    host, _, port = os.environ.get("FAKE_X402_ADDR", "127.0.0.1:8403").rpartition(":")
    fake = FakePaidServer(os.environ.get("FAKE_X402_MODE", "v1"), os.environ.get("FAKE_X402_PAY_TO", DEFAULT_PAY_TO))
    server = serve(fake, host, int(port))
    print(f"fake paid MCP server ({fake.mode}) on {host}:{port}, pays to {fake.pay_to}", file=sys.stderr, flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
