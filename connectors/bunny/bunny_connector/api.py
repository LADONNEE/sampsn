"""bunny.net API clients: the real one (standard library HTTP) and an in-memory mock with the same interface.

Shapes follow bunny.net's public API reference (checked 2026-12-06):

- Edge Storage: ``https://{region}.storage.bunnycdn.com/{zone}/{path}``; ``AccessKey`` = the storage zone
  password (it only reaches that one zone). ``PUT`` uploads raw bytes (optional ``Checksum`` header, SHA-256
  upper-case hex) and answers 201; ``GET .../dir/`` lists a directory as JSON (``ObjectName``, ``Length``,
  ``IsDirectory``, ``Checksum``); ``DELETE`` removes a file.
- Core API: ``https://api.bunny.net`` with ``AccessKey`` = an API key. Use a *scoped* key limited to the
  pull zone and DNS zone the agent may touch (``PullZone.Purge``, ``DnsZone.Read``, ``DnsZone.Update``),
  never the account key. ``POST /pullzone/{id}/purgeCache`` (204), ``GET /dnszone/{id}`` (zone with
  ``Records``), ``PUT /dnszone/{id}/records`` (add, 201), ``POST /dnszone/{id}/records/{rid}`` (update, 204),
  ``DELETE /dnszone/{id}/records/{rid}`` (204).

Deleting zones, reading or resetting passwords and API keys are deliberately not implemented by either
client: the policy denies them, the scoped key should not allow them, and the connector cannot do them.
"""

from __future__ import annotations

import copy
import hashlib
import itertools
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Protocol

# bunny.net DnsRecordTypes enum.
RECORD_TYPES = ["A", "AAAA", "CNAME", "TXT", "MX", "Redirect", "Flatten", "PullZone", "SRV", "CAA", "PTR",
                "Script", "NS", "SVCB", "HTTPS", "TLSA"]


class BunnyError(ValueError):
    """The API refused the call. A ValueError, so the SDK reports the action as failed in the audit log."""


class NotImplementedOnPurpose(BunnyError):
    pass


class NoCredentials(BunnyError):
    pass


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def record_type_name(t: int | str) -> str:
    return RECORD_TYPES[t] if isinstance(t, int) and 0 <= t < len(RECORD_TYPES) else str(t)


def record_type_code(name: str) -> int:
    for i, n in enumerate(RECORD_TYPES):
        if n.lower() == name.strip().lower():
            return i
    raise BunnyError(f"unknown DNS record type {name!r}")


class BunnyApi(Protocol):
    def walk(self, zone: str) -> dict[str, str]: ...
    def upload(self, zone: str, path: str, data: bytes) -> None: ...
    def delete_file(self, zone: str, path: str) -> None: ...
    def pull_zone_name(self, pull_zone_id: int) -> str: ...
    def purge_pull_zone(self, pull_zone_id: int) -> None: ...
    def get_dns_zone(self, zone_id: int) -> dict[str, Any]: ...
    def add_dns_record(self, zone_id: int, record: dict[str, Any]) -> dict[str, Any]: ...
    def update_dns_record(self, zone_id: int, record_id: int, record: dict[str, Any]) -> None: ...
    def delete_dns_record(self, zone_id: int, record_id: int) -> None: ...


@dataclass
class HttpBunny:
    """The real API. Holds the credentials so the agent never does."""

    storage_zone: str | None = None
    storage_key: str | None = None
    storage_host: str = "https://storage.bunnycdn.com"
    api_key: str | None = None
    api_base: str = "https://api.bunny.net"
    pull_zone_names: dict[int, str] = field(default_factory=dict)
    timeout: float = 30.0

    @classmethod
    def from_env(cls) -> "HttpBunny":
        host = os.environ.get("BUNNY_STORAGE_HOST", "storage.bunnycdn.com")
        names = {}
        for pair in filter(None, (p.strip() for p in os.environ.get("BUNNY_PULL_ZONES", "").split(","))):
            pid, _, name = pair.partition("=")
            names[int(pid)] = name
        return cls(
            storage_zone=os.environ.get("BUNNY_STORAGE_ZONE") or None,
            storage_key=os.environ.get("BUNNY_STORAGE_KEY") or None,
            storage_host=host if "://" in host else f"https://{host}",
            api_key=os.environ.get("BUNNY_API_KEY") or None,
            api_base=os.environ.get("BUNNY_API_BASE", "https://api.bunny.net"),
            pull_zone_names=names,
        )

    def _call(self, method: str, url: str, key: str | None, body: bytes | None = None,
              headers: dict[str, str] | None = None) -> Any:
        if not key:
            raise NoCredentials("no credentials configured for this call")
        h = {"AccessKey": key, "accept": "application/json", **(headers or {})}
        req = urllib.request.Request(url, data=body, method=method, headers=h)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                raw = r.read()
        except urllib.error.HTTPError as e:
            detail = e.read()[:300].decode(errors="replace")
            raise BunnyError(f"bunny.net answered {e.code} to {method} {urllib.parse.urlsplit(url).path}: {detail}")
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise BunnyError(f"bunny.net unreachable: {e}")
        try:
            return json.loads(raw) if raw.strip() else None
        except json.JSONDecodeError:
            return None

    def _storage_key(self, zone: str) -> str | None:
        # One storage zone password, one zone. Anything else has no credentials here.
        return self.storage_key if zone == self.storage_zone else None

    def _storage_url(self, zone: str, path: str) -> str:
        return f"{self.storage_host.rstrip('/')}/{urllib.parse.quote(zone)}/{urllib.parse.quote(path.lstrip('/'))}"

    def walk(self, zone: str) -> dict[str, str]:
        out: dict[str, str] = {}
        todo = [""]
        while todo:
            d = todo.pop()
            for obj in self._call("GET", self._storage_url(zone, d), self._storage_key(zone)) or []:
                rel = f"{d}{obj['ObjectName']}"
                if obj.get("IsDirectory"):
                    todo.append(rel + "/")
                else:
                    out[rel] = (obj.get("Checksum") or "").upper()
        return out

    def upload(self, zone: str, path: str, data: bytes) -> None:
        self._call("PUT", self._storage_url(zone, path), self._storage_key(zone), data,
                   {"content-type": "application/octet-stream", "Checksum": sha256_hex(data)})

    def delete_file(self, zone: str, path: str) -> None:
        self._call("DELETE", self._storage_url(zone, path), self._storage_key(zone))

    def pull_zone_name(self, pull_zone_id: int) -> str:
        if pull_zone_id in self.pull_zone_names:  # a scoped purge-only key may not be allowed to read the zone
            return self.pull_zone_names[pull_zone_id]
        return self._call("GET", f"{self.api_base}/pullzone/{pull_zone_id}", self.api_key)["Name"]

    def purge_pull_zone(self, pull_zone_id: int) -> None:
        self._call("POST", f"{self.api_base}/pullzone/{pull_zone_id}/purgeCache", self.api_key, b"{}",
                   {"content-type": "application/json"})

    def get_dns_zone(self, zone_id: int) -> dict[str, Any]:
        return self._call("GET", f"{self.api_base}/dnszone/{zone_id}", self.api_key)

    def add_dns_record(self, zone_id: int, record: dict[str, Any]) -> dict[str, Any]:
        return self._call("PUT", f"{self.api_base}/dnszone/{zone_id}/records", self.api_key,
                          json.dumps(record).encode(), {"content-type": "application/json"})

    def update_dns_record(self, zone_id: int, record_id: int, record: dict[str, Any]) -> None:
        self._call("POST", f"{self.api_base}/dnszone/{zone_id}/records/{record_id}", self.api_key,
                   json.dumps({**record, "Id": record_id}).encode(), {"content-type": "application/json"})

    def delete_dns_record(self, zone_id: int, record_id: int) -> None:
        self._call("DELETE", f"{self.api_base}/dnszone/{zone_id}/records/{record_id}", self.api_key)


@dataclass
class MockBunny:
    """In-memory stand-in with the same interface, for tests and demos."""

    storage: dict[str, dict[str, bytes]] = field(default_factory=dict)
    pull_zones: dict[int, dict[str, Any]] = field(default_factory=dict)
    dns_zones: dict[int, dict[str, Any]] = field(default_factory=dict)
    purges: list[int] = field(default_factory=list)
    _ids: itertools.count = field(default_factory=lambda: itertools.count(9001))

    @classmethod
    def with_sample_data(cls) -> "MockBunny":
        return cls(
            storage={"sampsn": {"index.html": b"<h1>old</h1>", "old/unused.css": b"body{}"},
                     "ladonnee-www": {"index.html": b"<h1>LADONNEE</h1>"}},
            pull_zones={4101: {"Id": 4101, "Name": "sampsn"}, 4102: {"Id": 4102, "Name": "ladonnee-www"}},
            dns_zones={7001: {"Id": 7001, "Domain": "ladonnee.com", "Records": [
                {"Id": 1, "Type": 0, "Name": "", "Value": "203.0.113.10", "Ttl": 300},
                {"Id": 2, "Type": 2, "Name": "www", "Value": "ladonnee-www.b-cdn.net", "Ttl": 300},
                {"Id": 3, "Type": 4, "Name": "", "Value": "mx.example.net", "Ttl": 3600, "Priority": 10},
                {"Id": 4, "Type": 12, "Name": "", "Value": "kiki.bunny.net", "Ttl": 3600},
            ]}},
        )

    def _zone(self, zone: str) -> dict[str, bytes]:
        if zone not in self.storage:
            raise BunnyError(f"storage zone {zone} not found")
        return self.storage[zone]

    def walk(self, zone: str) -> dict[str, str]:
        return {p: sha256_hex(b) for p, b in self._zone(zone).items()}

    def upload(self, zone: str, path: str, data: bytes) -> None:
        self._zone(zone)[path.lstrip("/")] = data

    def delete_file(self, zone: str, path: str) -> None:
        if self._zone(zone).pop(path.lstrip("/"), None) is None:
            raise BunnyError(f"{path} not found")

    def pull_zone_name(self, pull_zone_id: int) -> str:
        if pull_zone_id not in self.pull_zones:
            raise BunnyError(f"pull zone {pull_zone_id} not found")
        return self.pull_zones[pull_zone_id]["Name"]

    def purge_pull_zone(self, pull_zone_id: int) -> None:
        self.pull_zone_name(pull_zone_id)
        self.purges.append(pull_zone_id)

    def get_dns_zone(self, zone_id: int) -> dict[str, Any]:
        if zone_id not in self.dns_zones:
            raise BunnyError(f"DNS zone {zone_id} not found")
        return copy.deepcopy(self.dns_zones[zone_id])

    def add_dns_record(self, zone_id: int, record: dict[str, Any]) -> dict[str, Any]:
        rec = {**record, "Id": next(self._ids)}
        self.dns_zones[zone_id]["Records"].append(rec)
        return copy.deepcopy(rec)

    def update_dns_record(self, zone_id: int, record_id: int, record: dict[str, Any]) -> None:
        for r in self.dns_zones[zone_id]["Records"]:
            if r["Id"] == record_id:
                r.update(record)
                return
        raise BunnyError(f"DNS record {record_id} not found")

    def delete_dns_record(self, zone_id: int, record_id: int) -> None:
        recs = self.dns_zones[zone_id]["Records"]
        keep = [r for r in recs if r["Id"] != record_id]
        if len(keep) == len(recs):
            raise BunnyError(f"DNS record {record_id} not found")
        self.dns_zones[zone_id]["Records"] = keep
