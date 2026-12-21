"""The read-only S/4HANA connection, against a local server that answers like SAP's API sandbox."""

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

    def log_message(self, *a):
        pass

    def do_GET(self):
        FakeSap.seen.append((self.path, self.headers.get("APIKey")))
        if self.headers.get("APIKey") != KEY:
            return self.reply(401, {"fault": {"faultstring": "Invalid ApiKey"}})
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        if u.path.endswith("/API_SLS_DOC_WITH_CREDIT_BLOCK/A_CreditBlockedSalesDocument"):
            rows = CREDIT_BLOCKED
            if "$filter" in q:
                want = q["$filter"][0].split("'")[1]
                rows = [r for r in rows if r["SalesDocument"] == want]
            return self.reply(200, {"d": {"results": rows}}, gz=True)
        if u.path.endswith("/API_SALES_ORDER_SRV/A_SalesOrder"):
            rows = [o for o in ORDERS.values() if o["DeliveryBlockReason"]]
            return self.reply(200, {"d": {"results": rows}})
        if "/API_SALES_ORDER_SRV/A_SalesOrder('" in urllib.parse.unquote(u.path):
            so = urllib.parse.unquote(u.path).split("'")[1]
            if so in ORDERS:
                return self.reply(200, {"d": ORDERS[so]})
        return self.reply(404, {"error": {"message": "not found"}})

    def do_POST(self):
        FakeSap.seen.append(("POST " + self.path, None))
        self.reply(405, {"code": "OPERATION_NOT_SUPPORTED"})

    do_PATCH = do_POST

    def reply(self, code, body, gz=False):
        data = json.dumps(body).encode()
        if gz:  # the sandbox compresses even when not asked to
            data = gzip.compress(data)
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def sap():
    FakeSap.seen = []
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), FakeSap)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_port}/sap/opu/odata/sap"
    httpd.shutdown()


def s4(url, key=KEY):
    return S4OData(url, {"APIKey": key}, system="sap-sandbox")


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
