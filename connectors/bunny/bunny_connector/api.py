"""bunny.net API clients: the real one (standard library HTTP) and an in-memory mock with the same interface.

Shapes follow bunny.net's public API reference (checked 2026-12-06):

- Edge Storage: ``https://{region}.storage.bunnycdn.com/{zone}/{path}``; ``AccessKey`` = the storage zone
  password (it only reaches that one zone). ``PUT`` uploads raw bytes (optional ``Checksum`` header, SHA-256
  upper-case hex) and answers 201; ``GET .../dir/`` lists a directory as JSON (``ObjectName``, ``Length``,
  ``IsDirectory``, ``Checksum``); ``DELETE`` removes a file.
- S3-compatible storage (zones created with S3 enabled): ``https://{region}-s3.storage.bunnycdn.com``, path
  style ``/{zone}/{key}``, AWS Signature V4 with access key id = the zone name and secret = the same zone
  password. ``ListObjectsV2`` lists files with MD5 ETags, ``PutObject`` uploads (``Content-MD5`` checked by
  the server), ``DeleteObject`` deletes. Chosen with ``BUNNY_S3_ENDPOINT`` (``S3Bunny``).
- Core API: ``https://api.bunny.net`` with ``AccessKey`` = an API key. Use a *scoped* key limited to the
  pull zone and DNS zone the agent may touch (``PullZone.Purge``, ``DnsZone.Read``, ``DnsZone.Update``),
  never the account key. ``POST /pullzone/{id}/purgeCache`` (204), ``GET /dnszone/{id}`` (zone with
  ``Records``), ``PUT /dnszone/{id}/records`` (add, 201), ``POST /dnszone/{id}/records/{rid}`` (update, 204),
  ``DELETE /dnszone/{id}/records/{rid}`` (204).

Deleting zones, reading or resetting passwords and API keys are deliberately not implemented by either
client: the policy denies them, the scoped key should not allow them, and the connector cannot do them.
"""

from __future__ import annotations

import base64
import copy
import datetime
import hashlib
import hmac
import itertools
import json
import mimetypes
import os
import xml.etree.ElementTree as ET
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field, fields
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


def md5_hex(data: bytes) -> str:
    return hashlib.md5(data, usedforsecurity=False).hexdigest().upper()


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


def parse_pull_zones(value: str) -> dict[int, str]:
    """BUNNY_PULL_ZONES: "id=name,...". Refuses anything else, so a typo fails at startup instead of
    a purge later being checked against a blank name (and refused) or going to the wrong zone."""
    names: dict[int, str] = {}
    for pair in filter(None, (p.strip() for p in value.split(","))):
        pid, _, name = (s.strip() for s in pair.partition("="))
        if not pid.isdigit() or not name:
            raise ValueError(f"BUNNY_PULL_ZONES: {pair!r} is not <pull zone id>=<pull zone name>, "
                             "e.g. 7196594=sampsn (the id is a number from the bunny.net dashboard)")
        names[int(pid)] = name
    return names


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
    # What walk() lists per file, computed the same way for a local file (the deploy plan compares them).
    checksum = staticmethod(sha256_hex)

    @classmethod
    def from_env(cls) -> "HttpBunny":
        host = os.environ.get("BUNNY_STORAGE_HOST", "storage.bunnycdn.com")
        names = parse_pull_zones(os.environ.get("BUNNY_PULL_ZONES", ""))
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


def sigv4_headers(method: str, url: str, headers: dict[str, str], payload_sha256: str, access_key: str,
                  secret: str, region: str, now: datetime.datetime, service: str = "s3") -> dict[str, str]:
    """AWS Signature V4: the headers to send, Authorization included. ``url`` must already be URI-encoded."""
    u = urllib.parse.urlsplit(url)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    h = {k.lower(): " ".join(str(v).split()) for k, v in headers.items()}
    h.update({"host": u.netloc, "x-amz-date": amz_date, "x-amz-content-sha256": payload_sha256})
    signed = ";".join(sorted(h))
    query = "&".join(f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}"
                     for k, v in sorted(urllib.parse.parse_qsl(u.query, keep_blank_values=True)))
    canonical = "\n".join([method, u.path or "/", query, "".join(f"{k}:{h[k]}\n" for k in sorted(h)), signed,
                           payload_sha256])
    scope = f"{amz_date[:8]}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    key = ("AWS4" + secret).encode()
    for part in (amz_date[:8], region, service, "aws4_request"):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    sig = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    h["authorization"] = f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed}, Signature={sig}"
    return h


@dataclass
class S3Bunny(HttpBunny):
    """Storage through bunny.net's S3-compatible API; pull zones and DNS still use the core API.

    Same credential as the HTTP storage API: the zone name is the access key id, the zone password the
    secret, and it opens that one zone only."""

    s3_endpoint: str = "https://de-s3.storage.bunnycdn.com"
    s3_region: str = ""  # default: the endpoint's first label before "-s3" ("de")
    checksum = staticmethod(md5_hex)  # ETag of a single-part upload

    def _region(self) -> str:
        if self.s3_region:
            return self.s3_region
        host = urllib.parse.urlsplit(self.s3_endpoint).hostname or ""
        return host.split(".")[0].removesuffix("-s3") or "us-east-1"

    def _s3(self, method: str, zone: str, key: str = "", query: dict[str, str] | None = None, body: bytes = b"",
            headers: dict[str, str] | None = None) -> bytes:
        secret = self._storage_key(zone)
        if not secret:
            raise NoCredentials("no credentials configured for this call")
        path = "/" + urllib.parse.quote(zone, safe="") + ("/" + urllib.parse.quote(key.lstrip("/"), safe="/-_.~")
                                                          if key else "")
        qs = urllib.parse.urlencode(sorted((query or {}).items()), quote_via=urllib.parse.quote)
        url = self.s3_endpoint.rstrip("/") + path + (f"?{qs}" if qs else "")
        h = sigv4_headers(method, url, headers or {}, hashlib.sha256(body).hexdigest(), zone, secret, self._region(),
                          datetime.datetime.now(datetime.timezone.utc))
        req = urllib.request.Request(url, data=body if method in ("PUT", "POST") else None, method=method, headers=h)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            detail = e.read()[:300].decode(errors="replace")
            raise BunnyError(f"bunny.net S3 answered {e.code} to {method} {urllib.parse.urlsplit(url).path}: {detail}")
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise BunnyError(f"bunny.net S3 unreachable: {e}")

    def walk(self, zone: str) -> dict[str, str]:
        out: dict[str, str] = {}
        token = None
        while True:
            q = {"list-type": "2", **({"continuation-token": token} if token else {})}
            root = ET.fromstring(self._s3("GET", zone, query=q))
            tag = lambda el: el.tag.rsplit("}", 1)[-1]  # noqa: E731  (ignore the XML namespace)
            for item in root:
                if tag(item) == "Contents":
                    f = {tag(c): (c.text or "") for c in item}
                    if not f.get("Key", "").endswith("/"):
                        out[f["Key"]] = f.get("ETag", "").strip('"').upper()
            fields_ = {tag(c): (c.text or "") for c in root}
            if fields_.get("IsTruncated") != "true":
                return out
            token = fields_.get("NextContinuationToken")

    def upload(self, zone: str, path: str, data: bytes) -> None:
        ctype = mimetypes.guess_type(path)[0] or "application/octet-stream"
        self._s3("PUT", zone, path, body=data, headers={
            "content-type": ctype, "content-md5": base64.b64encode(hashlib.md5(data, usedforsecurity=False).digest()).decode()})

    def delete_file(self, zone: str, path: str) -> None:
        self._s3("DELETE", zone, path)


def api_from_env() -> HttpBunny:
    """The client the environment asks for: S3 storage if BUNNY_S3_ENDPOINT is set, else the HTTP storage API."""
    base = HttpBunny.from_env()
    endpoint = os.environ.get("BUNNY_S3_ENDPOINT")
    if not endpoint:
        return base
    return S3Bunny(**{f.name: getattr(base, f.name) for f in fields(HttpBunny)},
                   s3_endpoint=endpoint if "://" in endpoint else f"https://{endpoint}",
                   s3_region=os.environ.get("BUNNY_S3_REGION", ""))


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
