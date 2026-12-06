"""In-memory stand-in for a Salesforce org's Opportunity object (REST API field names).

Swapping in the real org (simple-salesforce or the REST API with OAuth) only touches this module.
Every write returns a record id for the field-history entry, used as the change id in the audit trail.
"""

from __future__ import annotations

import copy
import itertools
import json
from dataclasses import dataclass, field
from importlib import resources
from typing import Any


class NotFound(KeyError):
    pass


@dataclass
class MockOrg:
    opportunities: dict[str, dict[str, Any]] = field(default_factory=dict)
    history: list[dict[str, Any]] = field(default_factory=list)
    _seq: itertools.count = field(default_factory=lambda: itertools.count(1))

    @classmethod
    def with_sample_data(cls) -> "MockOrg":
        raw = resources.files("sf_connector").joinpath("data/opportunities.json").read_text()
        return cls(opportunities={o["Id"]: o for o in json.loads(raw)})

    def get(self, opp_id: str) -> dict[str, Any]:
        if opp_id not in self.opportunities:
            raise NotFound(opp_id)
        return copy.deepcopy(self.opportunities[opp_id])

    def open(self) -> list[dict[str, Any]]:
        return [{k: o[k] for k in ("Id", "Name", "AccountName", "Amount", "CurrencyIsoCode", "StageName", "OwnerId",
                                   "Discount__c")}
                for o in self.opportunities.values() if not o["IsClosed"]]

    def _record(self, opp_id: str, fld: str, old: Any, new: Any, by: str) -> str:
        hid = f"017{next(self._seq):012d}"  # OpportunityFieldHistory-style id
        self.history.append({"Id": hid, "OpportunityId": opp_id, "Field": fld, "OldValue": old, "NewValue": new,
                             "CreatedById": by})
        return hid

    def set_discount(self, opp_id: str, pct: float, by: str) -> str:
        o = self.opportunities[opp_id]
        if o["IsClosed"]:
            raise ValueError(f"opportunity {opp_id} is closed")
        old, o["Discount__c"] = o["Discount__c"], pct
        return self._record(opp_id, "Discount__c", old, pct, by)

    def close_won(self, opp_id: str, by: str) -> str:
        o = self.opportunities[opp_id]
        if o["IsClosed"]:
            raise ValueError(f"opportunity {opp_id} is already closed")
        old = o["StageName"]
        o["StageName"], o["IsClosed"] = "Closed Won", True
        return self._record(opp_id, "StageName", old, "Closed Won", by)
