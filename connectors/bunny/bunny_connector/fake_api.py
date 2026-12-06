"""A local stand-in for bunny.net's HTTP API (Edge Storage + core API), backed by MockBunny.

Speaks the same paths, headers and status codes as the real service, so the real client (HttpBunny)
can be tested and demoed without an account. Checks the AccessKey header like bunny.net does: the storage
zone password only opens its own zone, the API key only the core API. Every request is recorded.

    bunny-fake-api --port 8484      (storage at /storage/..., core API at /api/...)
"""

from __future__ import annotations

import argparse
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import unquote, urlsplit

from .api import BunnyError, MockBunny, sha256_hex


class FakeBunny:
    def __init__(self, mock: MockBunny | None = None, storage_keys: dict[str, str] | None = None,
                 api_key: str = "test-scoped-api-key"):
        self.mock = mock or MockBunny.with_sample_data()
        self.storage_keys = storage_keys or {"sampsn": "test-storage-password"}
        self.api_key = api_key
        self.requests: list[dict[str, Any]] = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a: Any) -> None:
                pass

            def _send(self, code: int, body: Any = None) -> None:
                raw = b"" if body is None else json.dumps(body).encode()
                self.send_response(code)
                if raw:
                    self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _handle(self) -> None:
                n = int(self.headers.get("content-length") or 0)
                body = self.rfile.read(n) if n else b""
                path = unquote(urlsplit(self.path).path)
                fake.requests.append({"method": self.command, "path": path, "access_key": self.headers.get("AccessKey"),
                                      "checksum": self.headers.get("Checksum"), "bytes": len(body)})
                try:
                    code, out = fake.route(self.command, path, self.headers.get("AccessKey"), body,
                                           self.headers.get("Checksum"))
                except BunnyError as e:
                    code, out = 404, {"HttpCode": 404, "Message": str(e)}
                self._send(code, out)

            do_GET = do_PUT = do_POST = do_DELETE = _handle

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)

    # bunny.net answers 401 with this body for a wrong AccessKey.
    UNAUTHORIZED = (401, {"HttpCode": 401, "Message": "Unauthorized"})

    def route(self, method: str, path: str, key: str | None, body: bytes, checksum: str | None) -> tuple[int, Any]:
        m = self.mock
        if path.startswith("/storage/"):
            zone, _, rel = path[len("/storage/"):].partition("/")
            if not key or self.storage_keys.get(zone) != key:
                return self.UNAUTHORIZED
            files = m.storage.setdefault(zone, {})
            if method == "GET" and (rel == "" or rel.endswith("/")):
                seen: dict[str, dict[str, Any]] = {}
                for p, data in files.items():
                    if not p.startswith(rel):
                        continue
                    head, sep, _ = p[len(rel):].partition("/")
                    if sep:
                        seen[head] = {"ObjectName": head, "IsDirectory": True, "Length": 0, "Checksum": None}
                    else:
                        seen[head] = {"ObjectName": head, "IsDirectory": False, "Length": len(data),
                                      "Checksum": sha256_hex(data), "Path": f"/{zone}/{rel}"}
                return 200, list(seen.values())
            if method == "PUT":
                if checksum and checksum.upper() != sha256_hex(body):
                    return 400, {"HttpCode": 400, "Message": "Checksum mismatch"}
                m.upload(zone, rel, body)
                return 201, {"HttpCode": 201, "Message": "File uploaded."}
            if method == "DELETE":
                m.delete_file(zone, rel)
                return 200, {"HttpCode": 200, "Message": "File deleted successfuly."}
            return 405, None
        if path.startswith("/api/"):
            if key != self.api_key:
                return self.UNAUTHORIZED
            parts = path[len("/api/"):].strip("/").split("/")
            if parts[0] == "pullzone" and len(parts) == 2 and method == "GET":
                return 200, {"Id": int(parts[1]), "Name": m.pull_zone_name(int(parts[1]))}
            if parts[0] == "pullzone" and len(parts) == 3 and parts[2] == "purgeCache" and method == "POST":
                m.purge_pull_zone(int(parts[1]))
                return 204, None
            if parts[0] == "dnszone" and len(parts) == 2 and method == "GET":
                return 200, m.get_dns_zone(int(parts[1]))
            if parts[0] == "dnszone" and len(parts) == 3 and parts[2] == "records" and method == "PUT":
                return 201, m.add_dns_record(int(parts[1]), json.loads(body))
            if parts[0] == "dnszone" and len(parts) == 4 and parts[2] == "records":
                if method == "POST":
                    m.update_dns_record(int(parts[1]), int(parts[3]), json.loads(body))
                    return 204, None
                if method == "DELETE":
                    m.delete_dns_record(int(parts[1]), int(parts[3]))
                    return 204, None
            return 404, {"HttpCode": 404, "Message": "Not found"}
        return 404, None

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def start(self) -> "FakeBunny":
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        return self

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--port", type=int, default=8484)
    args = ap.parse_args()
    fake = FakeBunny()
    fake.httpd.server_close()
    fake.httpd = ThreadingHTTPServer(("127.0.0.1", args.port), fake.httpd.RequestHandlerClass)
    print(f"fake bunny.net on {fake.url}: storage {fake.url}/storage, API {fake.url}/api")
    fake.httpd.serve_forever()


if __name__ == "__main__":
    main()
