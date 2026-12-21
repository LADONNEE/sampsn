"""In-memory stand-in for S/4HANA: API_SALES_ORDER_SRV (orders, delivery blocks) and
API_SLS_DOC_WITH_CREDIT_BLOCK (credit block release).

Field names follow the business meaning, not the OData names, so the demo stays readable.
Every write returns a change id, which the audit trail ties to the decision.
"""

from __future__ import annotations

import copy
import itertools
import json
from dataclasses import dataclass, field
from importlib import resources
from typing import Any


class OrderNotFound(KeyError):
    pass


@dataclass
class MockS4:
    orders: dict[str, dict[str, Any]] = field(default_factory=dict)
    change_log: list[dict[str, Any]] = field(default_factory=list)
    _seq: itertools.count = field(default_factory=lambda: itertools.count(1))

    @classmethod
    def with_sample_data(cls) -> "MockS4":
        raw = resources.files("o2c_connector").joinpath("data/sales_orders.json").read_text()
        return cls(orders={o["sales_order"]: o for o in json.loads(raw)})

    def get(self, sales_order: str) -> dict[str, Any]:
        try:
            return copy.deepcopy(self.orders[sales_order])
        except KeyError:
            raise OrderNotFound(sales_order) from None

    def blocked(self) -> list[dict[str, Any]]:
        return [
            {k: o[k] for k in ("sales_order", "customer_name", "net_value", "currency", "credit_block", "delivery_block")}
            for o in self.orders.values()
            if o["credit_block"] or o["delivery_block"]
        ]

    def _change(self, sales_order: str, field_name: str, old: Any, new: Any, by: str, reason: str) -> str:
        change_id = f"CHG-{next(self._seq):06d}"
        self.change_log.append(
            {"change_id": change_id, "sales_order": sales_order, "field": field_name,
             "old": old, "new": new, "by": by, "reason": reason}
        )
        return change_id

    def release_credit_block(self, sales_order: str, by: str, reason: str) -> str:
        o = self.orders.get(sales_order) or self._missing(sales_order)
        if not o["credit_block"]:
            raise ValueError(f"sales order {sales_order} has no credit block")
        o["credit_block"] = False
        return self._change(sales_order, "credit_block", True, False, by, reason)

    def remove_delivery_block(self, sales_order: str, by: str, reason: str) -> str:
        o = self.orders.get(sales_order) or self._missing(sales_order)
        if not o["delivery_block"]:
            raise ValueError(f"sales order {sales_order} has no delivery block")
        old, o["delivery_block"] = o["delivery_block"], None
        return self._change(sales_order, "delivery_block", old, None, by, reason)

    @staticmethod
    def _missing(sales_order: str):
        raise OrderNotFound(sales_order)
