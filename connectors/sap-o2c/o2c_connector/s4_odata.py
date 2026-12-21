"""Read-only S/4HANA connection over SAP's OData APIs, in place of the in-memory mock.

Reads come from two standard services:

- API_SLS_DOC_WITH_CREDIT_BLOCK: sales documents with a credit block (amount, currency, customer).
- API_SALES_ORDER_SRV: any sales order, including its delivery block.

Writes are off by default: an action the policy allows is then reported as not executed. This is how
a pilot starts (the engine decides on real data, nothing changes in SAP), and it is all SAP's API
sandbox accepts. With O2C_S4_WRITES=1 an allowed action is sent: ReleaseCreditBlock, or a PATCH of the
sales order's DeliveryBlockReason, each with SAP's CSRF token, then read back. It only counts as done
if SAP shows the change. Tested against a local server that follows SAP's OData conventions; not yet
against a real S/4HANA.

Configuration (environment):

- O2C_S4_URL: the OData root, e.g. https://sandbox.api.sap.com/s4hanacloud/sap/opu/odata/sap
- O2C_S4_APIKEY_FILE: a file holding an API key, sent as the APIKey header (SAP's API sandbox), or
- O2C_S4_USER and O2C_S4_PASSWORD_FILE: basic authentication for a communication user.
- O2C_S4_WRITES=1: send the changes the policy allows (off by default).
- O2C_S4_CA_FILE: a CA or certificate file to trust, e.g. a test system's self-signed certificate.

Secret files must be readable by their owner only. Secrets are never logged or returned.
"""

from __future__ import annotations

import base64
import gzip
import http.cookiejar
import json
import os
import ssl
import stat
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .mock_s4 import OrderNotFound

CREDIT = "API_SLS_DOC_WITH_CREDIT_BLOCK"
ORDERS = "API_SALES_ORDER_SRV"
READ_ONLY = ("Allowed by policy, but not executed: this connection to {system} is read-only. "
             "Nothing was changed in SAP.")


class S4Error(RuntimeError):
    """SAP could not be read (network, authentication, or an unexpected answer)."""


def _secret(path: str, what: str) -> str:
    try:
        mode = os.stat(path).st_mode
    except OSError as e:
        raise S4Error(f"{what}: cannot read {path} ({e.strerror})") from None
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise S4Error(f"{what}: {path} must be readable by its owner only (chmod 600)")
    with open(path) as f:
        value = f.read().strip()
    if not value:
        raise S4Error(f"{what}: {path} is empty")
    return value


def _q(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _amount(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        raise S4Error(f"unexpected amount from SAP: {value!r}") from None


class S4OData:
    """Same interface as MockS4 (get, blocked, release_credit_block, remove_delivery_block)."""

    def __init__(self, base_url: str, headers: dict[str, str], system: str = "sap-s4", timeout: float = 30,
                 writes: bool = False, cafile: str | None = None):
        self.base = base_url.rstrip("/")
        self._headers = {"Accept": "application/json", **headers}
        self.system = system
        self.timeout = timeout
        self.writes = writes
        # SAP ties the CSRF token to the session cookie, so keep cookies for this connection.
        handlers: list[Any] = [urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())]
        if cafile:
            handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=cafile)))
        self._opener = urllib.request.build_opener(*handlers)
        self._csrf: str | None = None

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "S4OData":
        env = dict(os.environ if env is None else env)
        url = env.get("O2C_S4_URL", "")
        if not url.startswith("https://"):
            raise S4Error("O2C_S4_URL must be an https:// OData root")
        if env.get("O2C_S4_APIKEY_FILE"):
            headers = {"APIKey": _secret(env["O2C_S4_APIKEY_FILE"], "O2C_S4_APIKEY_FILE")}
        elif env.get("O2C_S4_USER") and env.get("O2C_S4_PASSWORD_FILE"):
            pw = _secret(env["O2C_S4_PASSWORD_FILE"], "O2C_S4_PASSWORD_FILE")
            token = base64.b64encode(f"{env['O2C_S4_USER']}:{pw}".encode()).decode()
            headers = {"Authorization": f"Basic {token}"}
        else:
            raise S4Error("set O2C_S4_APIKEY_FILE, or O2C_S4_USER and O2C_S4_PASSWORD_FILE")
        cafile = env.get("O2C_S4_CA_FILE") or None
        if cafile and not os.path.isfile(cafile):
            raise S4Error(f"O2C_S4_CA_FILE: {cafile} is not a file")
        return cls(url, headers, system=env.get("O2C_SYSTEM", "sap-s4"),
                   writes=env.get("O2C_S4_WRITES") == "1", cafile=cafile)

    # --- HTTP -------------------------------------------------------------------------------------

    def _get(self, service: str, path: str, params: dict[str, str] | None = None) -> dict[str, Any] | None:
        query = urllib.parse.urlencode({**(params or {}), "$format": "json"}, safe="$',()=")
        url = f"{self.base}/{service}/{path}?{query}"
        req = urllib.request.Request(url, headers=self._headers)
        try:
            with self._opener.open(req, timeout=self.timeout) as r:
                body = r.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            raise S4Error(f"SAP answered HTTP {e.code} for {service}/{path.split('(')[0]}") from None
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise S4Error(f"SAP could not be reached ({getattr(e, 'reason', e)})") from None
        if body[:2] == b"\x1f\x8b":  # SAP's sandbox compresses even when not asked to
            body = gzip.decompress(body)
        try:
            return json.loads(body).get("d")
        except ValueError:
            raise S4Error(f"SAP sent something other than JSON for {service}/{path.split('(')[0]}") from None

    # --- reads --------------------------------------------------------------------------------------

    def _credit_blocked(self, sales_order: str | None = None, top: int = 50) -> list[dict[str, Any]]:
        params = {"$top": str(top)}
        if sales_order:
            params["$filter"] = f"SalesDocument eq {_q(sales_order)}"
        d = self._get(CREDIT, "A_CreditBlockedSalesDocument", params) or {}
        return d.get("results", [])

    def get(self, sales_order: str) -> dict[str, Any]:
        sales_order = sales_order.strip()
        if not sales_order.isalnum() or len(sales_order) > 10:
            raise OrderNotFound(sales_order)
        credit = next(iter(self._credit_blocked(sales_order, top=1)), None)
        order = self._get(ORDERS, f"A_SalesOrder({_q(sales_order)})")
        if not credit and not order:
            raise OrderNotFound(sales_order)
        src = credit or order
        return {
            "sales_order": sales_order,
            "customer": src.get("SoldToParty", ""),
            "customer_name": src.get("SoldToParty", ""),
            "sales_organization": src.get("SalesOrganization", ""),
            "net_value": _amount(src.get("TotalNetAmount")),
            "currency": src.get("TransactionCurrency", ""),
            "created_by": src.get("CreatedByUser", ""),
            "credit_block": credit is not None and credit.get("TotalCreditCheckStatus") == "B",
            "delivery_block": (order or {}).get("DeliveryBlockReason") or None,
            "document_category": (credit or {}).get("SDDocumentCategory", "C"),
            "source": f"{self.system} (live OData read)",
        }

    def blocked(self) -> list[dict[str, Any]]:
        out = [{"sales_order": c["SalesDocument"], "customer_name": c.get("SoldToParty", ""),
                "net_value": _amount(c.get("TotalNetAmount")), "currency": c.get("TransactionCurrency", ""),
                "credit_block": c.get("TotalCreditCheckStatus") == "B", "delivery_block": None}
               for c in self._credit_blocked(top=20)]
        d = self._get(ORDERS, "A_SalesOrder", {"$filter": "DeliveryBlockReason ne ''", "$top": "20",
                                               "$select": "SalesOrder,SoldToParty,TotalNetAmount,"
                                                          "TransactionCurrency,DeliveryBlockReason"}) or {}
        seen = {o["sales_order"] for o in out}
        for o in d.get("results", []):
            if o["SalesOrder"] in seen:
                continue
            out.append({"sales_order": o["SalesOrder"], "customer_name": o.get("SoldToParty", ""),
                        "net_value": _amount(o.get("TotalNetAmount")), "currency": o.get("TransactionCurrency", ""),
                        "credit_block": False, "delivery_block": o.get("DeliveryBlockReason") or None})
        return out

    # --- writes -----------------------------------------------------------------------------------

    def _fetch_csrf(self, service: str) -> str:
        req = urllib.request.Request(f"{self.base}/{service}/", headers={**self._headers, "x-csrf-token": "Fetch"})
        try:
            with self._opener.open(req, timeout=self.timeout) as r:
                token = r.headers.get("x-csrf-token", "")
        except urllib.error.HTTPError as e:
            raise ValueError(f"not executed: SAP answered HTTP {e.code} when asked for a CSRF token") from None
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise ValueError(f"not executed: SAP could not be reached ({getattr(e, 'reason', e)})") from None
        if not token or token.lower() == "required":
            raise ValueError("not executed: SAP gave no CSRF token")
        self._csrf = token
        return token

    def _send(self, method: str, service: str, path: str, body: bytes = b"",
              extra: dict[str, str] | None = None) -> None:
        """Send one change. A rejected (expired) CSRF token is fetched again once; any other error means
        the change was not made, and the message says why without echoing credentials."""
        for attempt in (1, 2):
            token = self._csrf or self._fetch_csrf(service)
            headers = {**self._headers, "x-csrf-token": token, "Content-Type": "application/json", **(extra or {})}
            req = urllib.request.Request(f"{self.base}/{service}/{path}", data=body, method=method, headers=headers)
            try:
                with self._opener.open(req, timeout=self.timeout) as r:
                    r.read()
                return
            except urllib.error.HTTPError as e:
                if e.code == 403 and (e.headers.get("x-csrf-token", "").lower() == "required") and attempt == 1:
                    self._csrf = None
                    continue
                raise ValueError(f"not executed: SAP refused the change (HTTP {e.code}): {_sap_message(e)}") from None
            except (urllib.error.URLError, TimeoutError, OSError) as e:
                raise ValueError(f"not executed: SAP could not be reached ({getattr(e, 'reason', e)}); "
                                 "check in SAP whether the change was made") from None

    def _current(self, sales_order: str) -> dict[str, Any]:
        try:
            return self.get(sales_order)
        except S4Error as e:
            raise ValueError(f"not executed: {e}") from None

    def _change_id(self, sales_order: str, what: str) -> str:
        return f"{self.system}:{sales_order}:{what}@{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}"

    def release_credit_block(self, sales_order: str, by: str, reason: str) -> str:
        current = self._current(sales_order)
        if not current["credit_block"]:
            raise ValueError(f"sales order {sales_order} has no credit block")
        if not self.writes:
            raise ValueError(READ_ONLY.format(system=self.system))
        query = urllib.parse.urlencode({"SalesDocument": _q(sales_order),
                                        "SDDocumentCategory": _q(current.get("document_category") or "C")},
                                       safe="'")
        self._send("POST", CREDIT, f"ReleaseCreditBlock?{query}")
        if self._current(sales_order)["credit_block"]:
            raise ValueError(f"SAP accepted the release, but sales order {sales_order} still shows a credit "
                             "block; not counted as done")
        return self._change_id(sales_order, "credit-block-released")

    def remove_delivery_block(self, sales_order: str, by: str, reason: str) -> str:
        current = self._current(sales_order)
        if not current["delivery_block"]:
            raise ValueError(f"sales order {sales_order} has no delivery block")
        if not self.writes:
            raise ValueError(READ_ONLY.format(system=self.system))
        try:  # the ETag makes SAP refuse the change if the order was edited since this read
            etag = ((self._get(ORDERS, f"A_SalesOrder({_q(sales_order)})") or {}).get("__metadata") or {}).get("etag")
        except S4Error as e:
            raise ValueError(f"not executed: {e}") from None
        if not etag:
            raise ValueError(f"not executed: SAP gave no ETag for sales order {sales_order}")
        self._send("PATCH", ORDERS, f"A_SalesOrder({_q(sales_order)})",
                   json.dumps({"DeliveryBlockReason": ""}).encode(), {"If-Match": etag})
        if self._current(sales_order)["delivery_block"]:
            raise ValueError(f"SAP accepted the change, but sales order {sales_order} still has a delivery "
                             "block; not counted as done")
        return self._change_id(sales_order, "delivery-block-removed")


def _sap_message(e: urllib.error.HTTPError) -> str:
    """The message from SAP's OData error body, shortened; never the request or its headers."""
    try:
        raw = e.read()
        if raw[:2] == b"\x1f\x8b":
            raw = gzip.decompress(raw)
        err = json.loads(raw).get("error", {})
        msg = err.get("message", {})
        text = msg.get("value") if isinstance(msg, dict) else str(msg)
        return (text or "no message")[:300]
    except Exception:
        return "no readable message"
