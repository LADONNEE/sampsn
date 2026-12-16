"""HTTP clients for the decision engine (PDP) and the approvals service.

Dependency-free on purpose (standard library only).
Fails closed: if the engine cannot be reached or answers garbage, the outcome is deny.
"""

from __future__ import annotations

import http.client
import json
import os
import ssl
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass
class Identity:
    agent_id: str
    model: str | None = None
    on_behalf_of: str | None = None
    roles: list[str] = field(default_factory=list)
    # Grant from the agent that hired this one (the hire decision's delegation_grant.token);
    # sent with every request this identity makes.
    delegation_token: str | None = None

    @classmethod
    def from_env(cls) -> "Identity":
        return cls(
            agent_id=os.environ.get("O2C_AGENT_ID", "o2c-assistant"),
            model=os.environ.get("O2C_AGENT_MODEL") or None,
            on_behalf_of=os.environ.get("O2C_ON_BEHALF_OF") or None,
            roles=[r.strip() for r in os.environ.get("O2C_USER_ROLES", "").split(",") if r.strip()],
            delegation_token=os.environ.get("AF_DELEGATION_TOKEN") or None,
        )


def action_request(
    identity: Identity,
    *,
    action: str,
    verb: str,
    system: str,
    resource_type: str,
    resource_id: str,
    amount: float | None = None,
    currency: str | None = None,
    attributes: dict[str, Any] | None = None,
    justification: str | None = None,
    tool: str | None = None,
    approval_token: str | None = None,
) -> dict[str, Any]:
    """Build an ActionRequest (spec v0.1)."""
    agent: dict[str, Any] = {"id": identity.agent_id}
    if identity.model:
        agent["model"] = identity.model
    actor: dict[str, Any] = {"agent": agent}
    if identity.on_behalf_of:
        actor["on_behalf_of"] = {"id": identity.on_behalf_of, "roles": identity.roles}
    req: dict[str, Any] = {
        "spec_version": "0.1",
        "request_id": f"req-{uuid.uuid4().hex[:12]}",
        "actor": actor,
        "action": {"verb": verb, "name": action, **({"tool": tool} if tool else {})},
        "resource": {"system": system, "type": resource_type, "id": resource_id},
    }
    if amount is not None and currency:
        req["amount"] = {"value": amount, "currency": currency}
    if attributes:
        req["attributes"] = attributes
    if justification:
        req["justification"] = justification
    if approval_token:
        req["approval_token"] = approval_token
    if identity.delegation_token:
        req["delegation_token"] = identity.delegation_token
    return req


def tls_context_from_env() -> ssl.SSLContext | None:
    """Mutual TLS with this connector's SPIFFE SVID (hardened option, step 2).

    AF_TLS_CERT, AF_TLS_KEY and AF_TLS_BUNDLE point at the files spiffe-helper writes. The files are
    read on every call, so SVID rotation needs no restart. None when AF_TLS_CERT is unset.
    """
    cert = os.environ.get("AF_TLS_CERT")
    if not cert:
        return None
    ctx = ssl.create_default_context(cafile=os.environ["AF_TLS_BUNDLE"])
    # SVIDs carry a SPIFFE ID, not a DNS name: the chain is checked against the bundle here, and
    # the server's SPIFFE ID right after the handshake (see _SpiffeHTTPSConnection).
    ctx.check_hostname = False
    ctx.load_cert_chain(cert, os.environ["AF_TLS_KEY"])
    return ctx


def peer_spiffe_id(sock: ssl.SSLSocket) -> str | None:
    cert = sock.getpeercert() or {}
    for kind, value in cert.get("subjectAltName", ()):
        if kind == "URI" and value.startswith("spiffe://"):
            return value
    return None


class SpiffeIdMismatch(ssl.SSLError):
    pass


class _SpiffeHTTPSConnection(http.client.HTTPSConnection):
    expected_id: str | None = None

    def connect(self) -> None:
        super().connect()
        if self.expected_id:
            got = peer_spiffe_id(self.sock)  # type: ignore[arg-type]
            if got != self.expected_id:
                self.close()
                raise SpiffeIdMismatch(f"server is {got!r}, expected {self.expected_id!r}")


class _SpiffeHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, ctx: ssl.SSLContext, expected_id: str | None):
        super().__init__(context=ctx)
        self._ctx, self._expected = ctx, expected_id

    def https_open(self, req):  # noqa: ANN001
        expected = self._expected

        class Conn(_SpiffeHTTPSConnection):
            expected_id = expected

        return self.do_open(Conn, req, context=self._ctx)


def _open(req: urllib.request.Request | str, timeout: float, expected_id: str | None):  # noqa: ANN202
    """urlopen with the SVID from the environment and, when given, a check of the server's SPIFFE ID."""
    ctx = tls_context_from_env()
    if ctx is None:
        return urllib.request.urlopen(req, timeout=timeout)
    return urllib.request.build_opener(_SpiffeHTTPSHandler(ctx, expected_id)).open(req, timeout=timeout)


def _post(url: str, body: dict[str, Any], timeout: float, headers: dict[str, str] | None = None,
          expected_id: str | None = None) -> dict[str, Any]:
    h = {"content-type": "application/json", **(headers or {})}
    r = urllib.request.Request(url, data=json.dumps(body).encode(), headers=h)
    with _open(r, timeout, expected_id) as resp:
        return json.loads(resp.read())


def _get(url: str, timeout: float, expected_id: str | None = None) -> dict[str, Any]:
    with _open(url, timeout, expected_id) as resp:
        return json.loads(resp.read())


class Decider(Protocol):
    def decide(self, request: dict[str, Any]) -> dict[str, Any]: ...

    def report_outcome(self, outcome: dict[str, Any]) -> None: ...


class HttpDecider:
    def __init__(self, url: str | None = None, timeout: float = 2.0, agent_spiffe_id: str | None = None):
        self.url = (url or os.environ.get("PDP_URL", "http://127.0.0.1:8181")).rstrip("/") + "/v0/decide"
        self.timeout = timeout
        # SPIFFE ID of the agent this connector verified on its own mTLS connection. Only
        # honoured when the connector's SVID is in the engine's PDP_SPIFFE_TRUSTED_CALLERS.
        self.agent_spiffe_id = agent_spiffe_id or os.environ.get("AF_AGENT_SPIFFE_ID") or None
        # Expected SPIFFE ID of the engine, checked on every TLS connection.
        self.engine_spiffe_id = os.environ.get("AF_PDP_SPIFFE_ID") or None

    def _headers(self) -> dict[str, str]:
        h = {"content-type": "application/json"}
        if self.agent_spiffe_id:
            h["x-agent-spiffe-id"] = self.agent_spiffe_id
        return h

    def decide(self, request: dict[str, Any]) -> dict[str, Any]:
        body = json.dumps(request).encode()
        http_req = urllib.request.Request(self.url, data=body, headers=self._headers())
        try:
            with _open(http_req, self.timeout, self.engine_spiffe_id) as resp:
                decision = json.loads(resp.read())
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, ssl.SSLError, OSError) as e:
            return _fail_closed(request, f"decision engine unavailable: {e}")
        if decision.get("outcome") not in {"allow", "deny", "require_approval"}:
            return _fail_closed(request, "decision engine returned an unknown outcome")
        return decision

    def report_outcome(self, outcome: dict[str, Any]) -> None:
        """Tell the engine's audit log what happened after an allow (for example the SAP change id)."""
        try:
            _post(self.url.replace("/v0/decide", "/v0/audit/outcome"), outcome, self.timeout,
                  expected_id=self.engine_spiffe_id)
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, ssl.SSLError, OSError):
            pass  # The decision itself is already in the audit log; the change id is in SAP.


class ApprovalsClient:
    """Client for the approvals service (approvals/). Optional: without it, approvals cannot be requested."""

    def __init__(self, url: str | None = None, timeout: float = 3.0):
        self.base = (url or os.environ.get("APPROVALS_URL", "")).rstrip("/")
        self.timeout = timeout
        self.service_spiffe_id = os.environ.get("AF_APPROVALS_SPIFFE_ID") or None

    @property
    def enabled(self) -> bool:
        return bool(self.base)

    def open(self, request: dict[str, Any], decision: dict[str, Any]) -> dict[str, Any]:
        return _post(f"{self.base}/v0/approvals", {"request": request, "decision": decision}, self.timeout,
                     expected_id=self.service_spiffe_id)

    def get(self, approval_id: str) -> dict[str, Any] | None:
        try:
            return _get(f"{self.base}/v0/approvals/{urllib.request.quote(approval_id)}", self.timeout,
                        self.service_spiffe_id)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            raise


def _fail_closed(request: dict[str, Any], why: str) -> dict[str, Any]:
    return {"spec_version": "0.1", "request_id": request["request_id"], "outcome": "deny",
            "policy_version": "unavailable", "reasons": ["engine-unavailable"], "errors": [why]}
