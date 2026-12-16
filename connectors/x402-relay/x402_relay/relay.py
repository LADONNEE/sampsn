"""x402 payment relay, guarded by SAMPSN.

The agent gets paid tools, not a wallet. It talks to this relay as it would to the paid server (an
MCP server over Streamable HTTP, or any HTTP API that charges with x402); the relay passes every call
on unchanged. When the server answers with a payment quote (HTTP 402, or an MCP tool result carrying
one), the relay:

1. reads the quote and picks the cheapest option it can pay (exact USDC on a known chain);
2. asks the engine: action ``payment.send``, verb ``pay``, the quoted amount and token, the payee,
   the chain and the resource as attributes;
3. only on ``allow`` signs a transfer authorisation for exactly that amount to exactly that payee,
   and sends the call again with the payment;
4. reports the transaction hash to the audit log (or, if the server refused the payment, that it
   failed, so it does not count towards the agent's daily budget).

On ``require_approval`` the relay opens an approval request and tells the agent; when the agent
repeats the same call after the approval, the relay picks the approval up by itself. The agent
never sees the key, and a quote the policy refuses is never signed.

Run: ``x402-relay``. Environment: X402_UPSTREAMS (JSON: {"name": "https://server/mcp"}, served at
/name), X402_WALLET_KEY_FILE, X402_RELAY_ADDR (default 127.0.0.1:8402), X402_RELAY_CLIENT_TOKEN
(optional bearer token callers must send), X402_AGENT_ID, X402_AGENT_MODEL, X402_ON_BEHALF_OF,
X402_USER_ROLES, X402_ASSETS, PDP_URL, APPROVALS_URL.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from action_firewall import ApprovalsClient, Decider, Guard, HttpDecider, Identity

from .quote import Asset, Quote, QuoteError, assets_from_env, mcp_payment_required, payment_required, quotes
from .wallet import Wallet, WalletError, payment_header, payment_payload, settlement

MAX_BODY = 4 * 1024 * 1024
MAX_RESPONSE = 16 * 1024 * 1024
HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer",
              "transfer-encoding", "upgrade", "host", "content-length", "accept-encoding", "authorization"}
# Payment headers come from the relay only: whatever an agent sends there is dropped.
PAYMENT_HEADERS = {"x-payment", "payment-signature"}
# The relay calls the server, so it says so (some CDNs also refuse default library user agents).
USER_AGENT = "sampsn-x402-relay/0.1"


@dataclass
class Response:
    status: int
    headers: dict[str, str]
    body: bytes


def identity_from_env() -> Identity:
    return Identity(
        agent_id=os.environ.get("X402_AGENT_ID", "x402-agent"),
        model=os.environ.get("X402_AGENT_MODEL") or None,
        on_behalf_of=os.environ.get("X402_ON_BEHALF_OF") or None,
        roles=[r.strip() for r in os.environ.get("X402_USER_ROLES", "").split(",") if r.strip()],
        delegation_token=os.environ.get("AF_DELEGATION_TOKEN") or None,
    )


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # A redirect could carry a signed payment to another host: never follow one.
    def redirect_request(self, *args, **kwargs):  # noqa: ANN002, ANN003, ANN201
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def _json(body: bytes) -> Any:
    try:
        return json.loads(body)
    except (ValueError, json.JSONDecodeError):
        return None


def sse_messages(body: bytes) -> list[Any]:
    """The JSON-RPC messages in a text/event-stream body."""
    out, data = [], []
    for line in body.decode(errors="replace").splitlines() + [""]:
        if line.startswith("data:"):
            data.append(line[5:].lstrip())
        elif not line and data:
            msg = _json("\n".join(data).encode())
            if msg is not None:
                out.append(msg)
            data = []
    return out


def response_message(resp: Response, request_id: Any) -> dict[str, Any] | None:
    """The JSON-RPC answer to request_id in an MCP response (JSON or SSE)."""
    ctype = resp.headers.get("content-type", "").lower()
    msgs = sse_messages(resp.body) if "text/event-stream" in ctype else [_json(resp.body)]
    for m in msgs:
        if isinstance(m, dict) and m.get("id") == request_id and ("result" in m or "error" in m):
            return m
    return None


def call_digest(message: Any, body: bytes) -> tuple[str, str]:
    """(SHA-256, short preview) of the call itself: JSON-RPC id and _meta left out, so a repeat of the
    same call has the same digest. The digest is an attribute, so an approval covers this call only."""
    if isinstance(message, dict):
        msg = {k: v for k, v in message.items() if k != "id"}
        if isinstance(msg.get("params"), dict):
            msg["params"] = {k: v for k, v in msg["params"].items() if k != "_meta"}
        call = json.dumps(msg, sort_keys=True, separators=(",", ":"))
        args = (msg.get("params") or {}).get("arguments") if isinstance(msg.get("params"), dict) else None
        preview = json.dumps(args, sort_keys=True, ensure_ascii=False) if args is not None else ""
        return hashlib.sha256(call.encode()).hexdigest(), preview[:200]
    return hashlib.sha256(body).hexdigest(), ""


def call_key(upstream: str, path: str, call_sha256: str, q: Quote) -> str:
    """Identifies "the same call at the same price": an approval is picked up only by its own call."""
    parts = [upstream, path, call_sha256, str(q.chain_id), q.asset.address, q.pay_to, str(q.amount_atomic)]
    return hashlib.sha256("\x00".join(parts).encode()).hexdigest()


class Relay:
    def __init__(self, upstreams: dict[str, str], decider: Decider, approvals: ApprovalsClient,
                 identity: Identity, wallet: Wallet | None, assets: list[Asset] | None = None,
                 client_token: str | None = None, timeout: float = 120.0):
        for name, url in upstreams.items():
            u = urllib.parse.urlsplit(url)
            local = u.hostname in ("127.0.0.1", "localhost", "::1")
            if u.scheme != "https" and not (u.scheme == "http" and local):
                raise ValueError(f"upstream {name}: only https (or http on localhost): {url}")
            if not name or "/" in name:
                raise ValueError(f"upstream name {name!r} must be one path segment")
        self.upstreams = {k: v.rstrip("/") for k, v in upstreams.items()}
        self.guards = {name: Guard(decider, approvals, identity, name) for name in upstreams}
        self.wallet = wallet
        self.assets = assets if assets is not None else assets_from_env()
        self.client_token = client_token or None
        self.timeout = timeout
        self._pending: OrderedDict[str, str] = OrderedDict()  # call key -> approval id
        self._lock = threading.Lock()

    # ---- HTTP plumbing ----------------------------------------------------------------------------

    def forward(self, method: str, url: str, headers: dict[str, str], body: bytes | None) -> Response:
        req = urllib.request.Request(url, data=body if method != "GET" else None, method=method,
                                     headers=headers)
        try:
            with _opener.open(req, timeout=self.timeout) as r:
                return Response(r.status, dict(r.headers.items()), r.read(MAX_RESPONSE))
        except urllib.error.HTTPError as e:
            return Response(e.code, dict(e.headers.items()), e.read(MAX_RESPONSE))
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            return _json_response(502, {"error": f"upstream unreachable: {e}"})

    def handle(self, method: str, path: str, headers: dict[str, str], body: bytes) -> Response:
        h = {k.lower(): v for k, v in headers.items()}
        if path == "/healthz" and method == "GET":
            return _json_response(200, {"status": "ok", "wallet": self.wallet.address if self.wallet else None,
                                        "upstreams": sorted(self.upstreams)})
        if self.client_token:
            given = h.get("authorization", "")
            if not hmac.compare_digest(given.encode(), f"Bearer {self.client_token}".encode()):
                return _json_response(401, {"error": "missing or wrong bearer token"})
        split = urllib.parse.urlsplit(path)
        name, _, rest = split.path.lstrip("/").partition("/")
        if name not in self.upstreams:
            return _json_response(404, {"error": f"no upstream {name!r}", "upstreams": sorted(self.upstreams)})
        if method == "GET":
            # No server-to-client event stream through the relay (MCP allows a server to refuse it).
            return Response(405, {"allow": "POST, DELETE"}, b"")
        url = self.upstreams[name] + ("/" + rest if rest else "") + (f"?{split.query}" if split.query else "")
        fwd = {k: v for k, v in h.items() if k not in HOP_BY_HOP and k not in PAYMENT_HEADERS}
        fwd["user-agent"] = USER_AGENT
        resp = self.forward(method, url, fwd, body)
        if method != "POST":
            return resp

        message = _json(body)
        request_id = message.get("id") if isinstance(message, dict) else None
        required, transport = None, "http"
        try:
            required = payment_required(resp.status, resp.headers, resp.body)
            if required is None and request_id is not None:
                answer = response_message(resp, request_id)
                required, transport = (mcp_payment_required(answer) if answer else None), "mcp"
        except QuoteError as e:
            return self._refuse(message, {"status": "error", "message": f"Not paid: {e}"})
        if required is None:
            return resp
        return self._pay(name, path, url, fwd, body, message, required, transport)

    # ---- Paying -----------------------------------------------------------------------------------

    def _pay(self, name: str, path: str, url: str, fwd: dict[str, str], body: bytes, message: Any,
             required: dict[str, Any], transport: str) -> Response:
        try:
            options, skipped = quotes(required, transport, self.assets)
        except QuoteError as e:
            return self._refuse(message, {"status": "error", "message": f"Not paid: {e}"})
        if not options:
            return self._refuse(message, {"status": "error", "message": "Not paid: no payment option this relay "
                                          "can pay (" + "; ".join(skipped or ["none offered"]) + ")."})
        q = options[0]
        params = message.get("params") if isinstance(message, dict) else None
        tool = params.get("name") if isinstance(params, dict) and message.get("method") == "tools/call" else None
        call_sha256, preview = call_digest(message, body)
        key = call_key(name, path, call_sha256, q)
        with self._lock:
            approval_id = self._pending.get(key)
        sent: dict[str, Response] = {}

        def apply() -> str:
            if self.wallet is None:
                raise ValueError("no wallet configured (X402_WALLET_KEY_FILE)")
            payload = payment_payload(q, self.wallet.sign(q))
            if transport == "http":
                header, value = payment_header(q, payload)
                resp = self.forward("POST", url, {**fwd, header.lower(): value}, body)
            else:
                paid = json.loads(body)
                paid.setdefault("params", {}).setdefault("_meta", {})["x402/payment"] = payload
                resp = self.forward("POST", url, fwd, json.dumps(paid).encode())
            sent["response"] = resp
            answer = response_message(resp, message.get("id")) if isinstance(message, dict) else _json(resp.body)
            settled = settlement(resp.headers, answer if isinstance(answer, dict) else None)
            refused = None
            if settled is not None and not settled.get("success"):
                refused = f"payment not settled: {settled.get('errorReason') or 'no reason given'}"
            elif resp.status == 402 or (transport == "mcp" and answer and mcp_payment_required(answer)):
                refused = "the server refused the payment"
            elif settled is None and resp.status >= 400:
                refused = f"the server answered {resp.status} and confirmed no payment"
            if refused:
                # The signed authorisation has left the relay: the server could still submit it until it
                # expires. So it stays counted (outcome "applied"), but the agent is told it was refused.
                sent["refused"] = refused
                return "x402-refused-authorisation-outstanding"
            return str((settled or {}).get("transaction") or "x402-unconfirmed")

        attributes = {"protocol": "x402", "x402_version": q.x402_version, "scheme": q.scheme,
                      "network": q.network, "chain_id": q.chain_id, "asset": q.asset.address, "pay_to": q.pay_to,
                      "resource": q.resource or url, "description": q.description, "call_sha256": call_sha256}
        if tool:
            attributes["tool"] = tool
        if preview:
            attributes["arguments"] = preview
        what = tool or q.resource or url
        reason = f"x402 payment for {what}" + (f": {q.description}" if q.description else "")
        try:
            out = self.guards[name].write(
                tool=tool or "http", action="payment.send", verb="pay", resource_type="x402_resource",
                resource_id=what, reason=reason, apply=apply, amount=float(q.value), currency=q.asset.symbol,
                attributes=attributes, approval_id=approval_id)
        except (WalletError, urllib.error.URLError, OSError) as e:
            return self._refuse(message, {"status": "error", "message": f"Not paid: {e}"})
        status = out.get("status")
        with self._lock:
            if status == "require_approval" and out.get("approval_id"):
                self._pending[key] = out["approval_id"]
                while len(self._pending) > 1000:
                    self._pending.popitem(last=False)
            elif status != "pending_approval":
                self._pending.pop(key, None)  # an approval is used once (or no longer usable)
        price = f"{q.value.normalize():f} {q.asset.symbol}"
        log(f"{name} {what} {price} -> {status} {','.join(out.get('reasons') or [])}")
        if status == "allow" and "change_id" in out and "refused" not in sent:
            resp = sent["response"]
            resp.headers["x-sampsn-request-id"] = out["request_id"]
            return resp
        summary = {"status": status, "request_id": out.get("request_id"), "reasons": out.get("reasons", []),
                   "payment": {"amount": f"{q.value.normalize():f}", "currency": q.asset.symbol,
                               "pay_to": q.pay_to, "network": q.network, "resource": what}}
        if status == "require_approval":
            group = (out.get("approval") or {}).get("approver_group", "an approver")
            summary["message"] = f"Not paid: a payment of {price} for {what} needs approval by {group}."
            if out.get("approval_id"):
                summary["approval_id"] = out["approval_id"]
                summary["message"] += (f" Approval request {out['approval_id']} is open; once it is approved, make "
                                       "the same call again with the same arguments.")
        elif status == "pending_approval":
            summary["approval_id"] = out.get("approval_id")
            summary["message"] = f"Not paid: still waiting for approval {out.get('approval_id')}. {out.get('message')}"
        elif status == "allow" and "refused" in sent:
            summary["status"] = "error"
            summary["message"] = (f"Not paid: {sent['refused']}. The signed authorisation counts towards the daily "
                                  "budget until it expires, because the server could still submit it.")
        elif status == "deny":
            summary["message"] = f"Not paid: blocked by policy ({', '.join(summary['reasons'])})."
        else:
            summary["message"] = f"Not paid: {out.get('message')}"
        return self._refuse(message, summary)

    @staticmethod
    def _refuse(message: Any, summary: dict[str, Any]) -> Response:
        """An answer the agent reads: a tool error for an MCP call, else HTTP 403 (never 402: the agent
        must not try to pay by itself)."""
        if isinstance(message, dict) and "id" in message and message.get("method") == "tools/call":
            return _json_response(200, {"jsonrpc": "2.0", "id": message["id"], "result": {
                "content": [{"type": "text", "text": summary["message"]}],
                "structuredContent": summary, "isError": True}})
        return _json_response(403, summary)


def _json_response(status: int, doc: dict[str, Any]) -> Response:
    return Response(status, {"content-type": "application/json"}, json.dumps(doc).encode())


def log(line: str) -> None:
    print(f"x402-relay: {line}", file=sys.stderr, flush=True)


def make_handler(relay: Relay) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _serve(self) -> None:
            length = int(self.headers.get("content-length") or 0)
            if length > MAX_BODY:
                self.send_error(413)
                return
            body = self.rfile.read(length) if length else b""
            resp = relay.handle(self.command, self.path, dict(self.headers.items()), body)
            self.send_response(resp.status)
            for k, v in resp.headers.items():
                if k.lower() not in HOP_BY_HOP:
                    self.send_header(k, v)
            self.send_header("content-length", str(len(resp.body)))
            self.end_headers()
            self.wfile.write(resp.body)

        do_GET = do_POST = do_DELETE = _serve

        def log_message(self, fmt: str, *args: Any) -> None:  # requests are logged by Relay
            pass

    return Handler


def serve(relay: Relay, host: str, port: int) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler(relay))


def main() -> None:
    upstreams = json.loads(os.environ.get("X402_UPSTREAMS") or "{}")
    if not upstreams:
        sys.exit('x402-relay: set X402_UPSTREAMS, for example {"plymove": "https://mcp.plymove.com/mcp"}')
    key_file = os.environ.get("X402_WALLET_KEY_FILE")
    wallet = Wallet.from_file(key_file) if key_file else None
    relay = Relay(upstreams, HttpDecider(), ApprovalsClient(), identity_from_env(), wallet,
                  client_token=os.environ.get("X402_RELAY_CLIENT_TOKEN"))
    host, _, port = os.environ.get("X402_RELAY_ADDR", "127.0.0.1:8402").rpartition(":")
    server = serve(relay, host or "127.0.0.1", int(port))
    log(f"listening on {host}:{port}; wallet {wallet.address if wallet else 'none (nothing will be paid)'}; "
        + ", ".join(f"/{n} -> {u}" for n, u in relay.upstreams.items()))
    server.serve_forever()


if __name__ == "__main__":
    main()
