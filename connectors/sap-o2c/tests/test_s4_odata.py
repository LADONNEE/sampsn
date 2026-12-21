"""The S/4HANA connection, against a local server that answers like SAP.

Reads are shaped like SAP's API sandbox answers. Writes follow SAP's OData V2 conventions (CSRF
token tied to a session cookie, function import by POST, PATCH with If-Match): the sandbox refuses
all writes, so this side is not yet checked against a real system."""

import copy
import gzip
import json
import os
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from o2c_connector.firewall import Identity
from o2c_connector.mock_s4 import OrderNotFound
from o2c_connector.s4_odata import S4Error, S4OData
from o2c_connector.server import build_server

from test_connector import RecordingDecider, call

CLERK = Identity(agent_id="o2c-assistant", on_behalf_of="u-1007", roles=["ar_clerk"])
KEY = "test-api-key-not-a-secret"

# Shaped like the sandbox's answers of 21 December 2026 (fields trimmed).
CREDIT_BLOCKED = [
    {"SalesDocument": "42451", "SDDocumentCategory": "C", "SalesOrganization": "1710", "CreatedByUser": "CB9980000130",
     "SoldToParty": "17100005", "TotalNetAmount": "17.55", "TransactionCurrency": "USD",
     "TotalCreditCheckStatus": "B", "__metadata": {"type": "x"}},
    {"SalesDocument": "64873", "SDDocumentCategory": "C", "SalesOrganization": "1710", "CreatedByUser": "S4TESTER",
     "SoldToParty": "CACU_S04", "TotalNetAmount": "10530.00", "TransactionCurrency": "USD",
     "TotalCreditCheckStatus": "B"},
]
ORDERS = {
    "42451": {"SalesOrder": "42451", "SoldToParty": "17100005", "TotalNetAmount": "17.55",
              "TransactionCurrency": "USD", "SalesOrganization": "1710", "DeliveryBlockReason": ""},
    "70001": {"SalesOrder": "70001", "SoldToParty": "17100003", "TotalNetAmount": "980.00",
              "TransactionCurrency": "EUR", "SalesOrganization": "1010", "DeliveryBlockReason": "01"},
}


class FakeSap(BaseHTTPRequestHandler):
    seen: list = []
    credit: list = []
    orders: dict = {}
    writable = False      # SAP's sandbox: every write is refused with 405
    tokens: dict = {}     # session cookie -> CSRF token
    issued = 0
    expire_once = False   # the next write finds its token expired
    refuse = None         # an OData error to answer the next write with
    no_effect = False     # answer OK but change nothing

    @classmethod
    def reset(cls):
        cls.seen, cls.tokens, cls.issued = [], {}, 0
        cls.credit, cls.orders = copy.deepcopy(CREDIT_BLOCKED), copy.deepcopy(ORDERS)
        for so, o in cls.orders.items():
            o["__metadata"] = {"etag": f"W/\"datetimeoffset'2026-12-21T10%3A00%3A00.{so}Z'\""}
        cls.writable, cls.expire_once, cls.refuse, cls.no_effect = False, False, None, False

    def log_message(self, *a):
        pass

    def do_GET(self):
        FakeSap.seen.append((self.path, self.headers.get("APIKey")))
        if self.headers.get("APIKey") != KEY:
            return self.reply(401, {"fault": {"faultstring": "Invalid ApiKey"}})
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        if u.path.endswith("_SRV/") or u.path.endswith("_BLOCK/"):  # service document, where clients fetch a token
            extra = {}
            if self.headers.get("x-csrf-token", "").lower() == "fetch":
                session, token = f"s{FakeSap.issued}", f"tok-{FakeSap.issued}"
                FakeSap.issued += 1
                FakeSap.tokens[session] = token
                extra = {"x-csrf-token": token, "set-cookie": f"SAP_SESSIONID={session}; path=/; HttpOnly"}
            return self.reply(200, {"d": {"EntitySets": []}}, extra=extra)
        if u.path.endswith("/API_SLS_DOC_WITH_CREDIT_BLOCK/A_CreditBlockedSalesDocument"):
            rows = FakeSap.credit
            if "$filter" in q:
                want = q["$filter"][0].split("'")[1]
                rows = [r for r in rows if r["SalesDocument"] == want]
            return self.reply(200, {"d": {"results": rows}}, gz=True)
        if u.path.endswith("/API_SALES_ORDER_SRV/A_SalesOrder"):
            rows = [o for o in FakeSap.orders.values() if o["DeliveryBlockReason"]]
            return self.reply(200, {"d": {"results": rows}})
        if "/API_SALES_ORDER_SRV/A_SalesOrder('" in urllib.parse.unquote(u.path):
            so = urllib.parse.unquote(u.path).split("'")[1]
            if so in FakeSap.orders:
                return self.reply(200, {"d": FakeSap.orders[so]})
        return self.reply(404, {"error": {"message": "not found"}})

    def _write_allowed(self):
        """Checks SAP makes before any change. Returns False after answering."""
        length = self.headers.get("content-length")
        if length is None:
            self.reply(411, {"error": "Content-Length missing"})
            return False
        self.body = self.rfile.read(int(length))
        if self.headers.get("APIKey") != KEY:
            self.reply(401, {"fault": {"faultstring": "Invalid ApiKey"}})
            return False
        if not FakeSap.writable:
            self.reply(405, {"code": "OPERATION_NOT_SUPPORTED"})
            return False
        cookie = self.headers.get("cookie", "")
        session = cookie.split("SAP_SESSIONID=")[1].split(";")[0] if "SAP_SESSIONID=" in cookie else None
        token = self.headers.get("x-csrf-token")
        if FakeSap.expire_once:
            FakeSap.expire_once = False
            FakeSap.tokens.pop(session, None)
        if not session or FakeSap.tokens.get(session) != token:
            self.reply(403, {"error": "CSRF token validation failed"}, extra={"x-csrf-token": "Required"})
            return False
        if FakeSap.refuse:
            code, msg = FakeSap.refuse
            FakeSap.refuse = None
            self.reply(code, {"error": {"code": "V1/042", "message": {"lang": "en", "value": msg}}})
            return False
        return True

    def do_POST(self):
        FakeSap.seen.append(("POST " + self.path, self.headers.get("x-csrf-token")))
        if not self._write_allowed():
            return
        u = urllib.parse.urlparse(self.path)
        q = {k: v[0].strip("'") for k, v in urllib.parse.parse_qs(u.query).items()}
        if u.path.endswith("/API_SLS_DOC_WITH_CREDIT_BLOCK/ReleaseCreditBlock"):
            doc = next((r for r in FakeSap.credit if r["SalesDocument"] == q.get("SalesDocument")), None)
            if not doc or q.get("SDDocumentCategory") != doc["SDDocumentCategory"]:
                return self.reply(400, {"error": {"message": {"value": "Sales document is not credit blocked"}}})
            if not FakeSap.no_effect:
                FakeSap.credit.remove(doc)
            return self.reply(200, {"d": {**doc, "TotalCreditCheckStatus": "A"}})
        self.reply(404, {"error": {"message": {"value": "not found"}}})

    def do_PATCH(self):
        FakeSap.seen.append(("PATCH " + self.path, self.headers.get("x-csrf-token")))
        if not self._write_allowed():
            return
        so = urllib.parse.unquote(urllib.parse.urlparse(self.path).path).split("'")[1]
        order = FakeSap.orders.get(so)
        if order is None:
            return self.reply(404, {"error": {"message": {"value": "not found"}}})
        if self.headers.get("If-Match") != order["__metadata"]["etag"]:
            return self.reply(412, {"error": {"message": {"value": "Precondition failed: the order was changed"}}})
        if not FakeSap.no_effect:
            order.update({k: v for k, v in json.loads(self.body).items() if k == "DeliveryBlockReason"})
        self.send_response(204)
        self.send_header("content-length", "0")
        self.end_headers()

    def reply(self, code, body, gz=False, extra=None):
        data = json.dumps(body).encode()
        if gz:  # the sandbox compresses even when not asked to
            data = gzip.compress(data)
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def sap():
    FakeSap.reset()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), FakeSap)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_port}/sap/opu/odata/sap"
    httpd.shutdown()


def s4(url, key=KEY, writes=False):
    return S4OData(url, {"APIKey": key}, system="sap-sandbox", writes=writes)


def writes(_sap):
    return [p for p, _ in FakeSap.seen if p.startswith(("POST", "PATCH"))]


def test_reads_amount_and_block_from_sap(sap):
    o = s4(sap).get("42451")
    assert (o["net_value"], o["currency"], o["credit_block"], o["customer"]) == (17.55, "USD", True, "17100005")
    assert o["sales_organization"] == "1710" and o["delivery_block"] is None
    assert all(key == KEY for _, key in FakeSap.seen)


def test_delivery_block_comes_from_the_sales_order_api(sap):
    o = s4(sap).get("70001")
    assert (o["credit_block"], o["delivery_block"], o["currency"]) == (False, "01", "EUR")


def test_blocked_lists_credit_and_delivery_blocks(sap):
    rows = s4(sap).blocked()
    assert [r["sales_order"] for r in rows] == ["42451", "64873", "70001"]
    assert rows[1]["net_value"] == 10530.0


def test_unknown_order_and_odd_ids_are_not_found(sap):
    with pytest.raises(OrderNotFound):
        s4(sap).get("99999")
    with pytest.raises(OrderNotFound):
        s4(sap).get("42451' or 1 eq 1")
    assert not any("or 1 eq 1" in p for p, _ in FakeSap.seen)


def test_wrong_key_is_an_error_that_names_no_secret(sap):
    with pytest.raises(S4Error) as e:
        s4(sap, key="wrong").get("42451")
    assert "401" in str(e.value) and "wrong" not in str(e.value)


def test_allowed_release_is_decided_on_sap_data_and_not_executed(sap):
    d = RecordingDecider()
    server = build_server(s4(sap), d, CLERK, "sap-sandbox")
    out = call(server, "release_credit_block", sales_order="42451", reason="customer paid")
    req = d.seen[0]
    assert req["amount"] == {"value": 17.55, "currency": "USD"}
    assert req["attributes"] == {"customer": "17100005", "sales_organization": "1710"}
    assert out["status"] == "error" and "not executed" in out["message"] and "read-only" in out["message"]
    assert not any(p.startswith(("POST", "PATCH")) for p, _ in FakeSap.seen)


def test_sap_unreachable_means_not_executed():
    d = RecordingDecider()
    server = build_server(s4("http://127.0.0.1:9/odata"), d, CLERK, "sap-sandbox")
    out = call(server, "release_credit_block", sales_order="42451", reason="customer paid")
    assert out["status"] == "error" and "not executed" in out["message"]
    assert d.seen == []


def test_from_env_needs_https_and_a_private_key_file(tmp_path):
    key = tmp_path / "key"
    key.write_text(KEY)
    with pytest.raises(S4Error, match="https"):
        S4OData.from_env({"O2C_S4_URL": "http://sap.example", "O2C_S4_APIKEY_FILE": str(key)})
    os.chmod(key, 0o644)
    with pytest.raises(S4Error, match="owner only"):
        S4OData.from_env({"O2C_S4_URL": "https://sap.example", "O2C_S4_APIKEY_FILE": str(key)})
    os.chmod(key, 0o600)
    c = S4OData.from_env({"O2C_S4_URL": "https://sap.example/odata", "O2C_S4_APIKEY_FILE": str(key)})
    assert c.base == "https://sap.example/odata" and KEY not in repr(c.__dict__.get("base"))


# --- writes, with O2C_S4_WRITES=1 -------------------------------------------------------------------

def test_writes_are_off_by_default(tmp_path):
    key = tmp_path / "key"
    key.write_text(KEY)
    os.chmod(key, 0o600)
    env = {"O2C_S4_URL": "https://sap.example/odata", "O2C_S4_APIKEY_FILE": str(key)}
    assert S4OData.from_env(env).writes is False
    assert S4OData.from_env({**env, "O2C_S4_WRITES": "true"}).writes is False
    assert S4OData.from_env({**env, "O2C_S4_WRITES": "1"}).writes is True
    with pytest.raises(S4Error, match="O2C_S4_CA_FILE"):
        S4OData.from_env({**env, "O2C_S4_CA_FILE": str(tmp_path / "missing.pem")})


def test_release_sends_release_credit_block_with_a_csrf_token(sap):
    FakeSap.writable = True
    d = RecordingDecider()
    server = build_server(s4(sap, writes=True), d, CLERK, "sap-sandbox")
    out = call(server, "release_credit_block", sales_order="42451", reason="customer paid")
    assert out["status"] == "allow", out
    assert out["change_id"].startswith("sap-sandbox:42451:credit-block-released@")
    posts = [(p, t) for p, t in FakeSap.seen if p.startswith("POST")]
    assert len(posts) == 1
    assert "ReleaseCreditBlock?SalesDocument='42451'&SDDocumentCategory='C'" in urllib.parse.unquote(posts[0][0])
    assert posts[0][1] == "tok-0"
    assert s4(sap).get("42451")["credit_block"] is False


def test_an_expired_token_is_fetched_again_once(sap):
    FakeSap.writable, FakeSap.expire_once = True, True
    assert s4(sap, writes=True).release_credit_block("42451", "u-1007", "customer paid")
    assert [t for p, t in FakeSap.seen if p.startswith("POST")] == ["tok-0", "tok-1"]


def test_sap_refusal_is_not_executed_and_says_why(sap):
    FakeSap.writable, FakeSap.refuse = True, (400, "Credit limit of customer 17100005 exceeded")
    with pytest.raises(ValueError) as e:
        s4(sap, writes=True).release_credit_block("42451", "u-1007", "customer paid")
    msg = str(e.value)
    assert msg.startswith("not executed") and "HTTP 400" in msg and "Credit limit" in msg
    assert KEY not in msg and "tok-" not in msg
    assert s4(sap).get("42451")["credit_block"] is True


def test_sandbox_405_is_not_executed(sap):
    with pytest.raises(ValueError, match="not executed.*HTTP 405"):
        s4(sap, writes=True).release_credit_block("42451", "u-1007", "customer paid")


def test_ok_without_effect_is_not_counted_as_done(sap):
    FakeSap.writable, FakeSap.no_effect = True, True
    with pytest.raises(ValueError, match="still shows a credit block"):
        s4(sap, writes=True).release_credit_block("42451", "u-1007", "customer paid")


def test_no_credit_block_means_no_request(sap):
    FakeSap.writable = True
    with pytest.raises(ValueError, match="has no credit block"):
        s4(sap, writes=True).release_credit_block("70001", "u-1007", "x")
    assert writes(sap) == []


def test_delivery_block_is_removed_with_the_orders_etag(sap):
    FakeSap.writable = True
    change = s4(sap, writes=True).remove_delivery_block("70001", "u-1007", "goods cleared")
    assert change.startswith("sap-sandbox:70001:delivery-block-removed@")
    assert writes(sap) == ["PATCH /sap/opu/odata/sap/API_SALES_ORDER_SRV/A_SalesOrder('70001')"]
    assert s4(sap).get("70001")["delivery_block"] is None


def test_order_changed_since_read_is_not_executed(sap):
    FakeSap.writable = True
    c = s4(sap, writes=True)
    real_send = c._send

    def edited_meanwhile(*a, **kw):  # someone edits the order between our read and our change
        FakeSap.orders["70001"]["__metadata"]["etag"] = 'W/"changed"'
        return real_send(*a, **kw)
    c._send = edited_meanwhile
    with pytest.raises(ValueError, match="not executed.*HTTP 412"):
        c.remove_delivery_block("70001", "u-1007", "goods cleared")
    assert FakeSap.orders["70001"]["DeliveryBlockReason"] == "01"
