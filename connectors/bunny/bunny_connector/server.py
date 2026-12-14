"""bunny.net MCP server, guarded by SAMPSN.

The agent gets tools, not keys. This process holds a storage zone password (one zone) and, optionally, a
scoped API key; every change goes through the decision engine first. Facts the policy needs (what a
deploy would upload and delete, which pull zone a purge hits, the DNS record's current value) are read
by the connector, so the agent cannot misstate them.

Run over stdio: ``bunny-mcp``. Environment: PDP_URL, APPROVALS_URL, BUNNY_SYSTEM, BUNNY_AGENT_ID,
BUNNY_ON_BEHALF_OF, BUNNY_USER_ROLES, BUNNY_DEPLOY_ROOT, and the credentials in ``api.api_from_env``.
"""

from __future__ import annotations

import hashlib
import os
import pathlib
from typing import Any

from action_firewall import ApprovalsClient, Decider, Guard, HttpDecider, Identity
from mcp.server.mcpserver import MCPServer

from .api import BunnyApi, BunnyError, HttpBunny, NoCredentials, api_from_env, NotImplementedOnPurpose, record_type_code, record_type_name, \
    sha256_hex

INSTRUCTIONS = (
    "bunny.net CDN tools (storage, cache purge, DNS). Reads are free. Every change is checked by policy: "
    "always pass a concrete reason. If a change needs approval you get an approval_id: tell the user who "
    "must approve, and once approved call the same tool again with the same arguments and approval_id. "
    "You never get API keys or passwords. Never try to work around a policy."
)

# Paths that must never reach a public CDN, whatever the agent thinks it is doing.
SENSITIVE_NAMES = {".env", ".npmrc", ".pypirc", ".netrc", ".htpasswd", "id_rsa", "id_ed25519", "credentials",
                   "credentials.json", "secrets.json", "terraform.tfstate"}
SENSITIVE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".tfvars", ".sqlite", ".db")


def is_sensitive(path: str) -> bool:
    parts = path.split("/")
    name = parts[-1].lower()
    if any(p.startswith(".") and p != ".well-known" for p in parts):
        return True
    return name in SENSITIVE_NAMES or name.startswith(".env") or name.endswith(SENSITIVE_SUFFIXES)


def identity_from_env() -> Identity:
    return Identity(
        agent_id=os.environ.get("BUNNY_AGENT_ID", "site-deployer"),
        model=os.environ.get("BUNNY_AGENT_MODEL") or None,
        on_behalf_of=os.environ.get("BUNNY_ON_BEHALF_OF") or None,
        roles=[r.strip() for r in os.environ.get("BUNNY_USER_ROLES", "").split(",") if r.strip()],
    )


def plan_deploy(local: dict[str, bytes], remote: dict[str, str], prune: bool, checksum=sha256_hex) -> dict[str, Any]:
    """What a deploy would do: upload new or changed files, and with prune delete remote files not in local.

    ``remote`` maps paths to the checksum the storage API lists (``checksum`` computes the same for a local
    file: SHA-256 for bunny's HTTP API, MD5 for its S3 API). The plan's own digest, which an approval is
    bound to, is always SHA-256."""
    uploads = sorted(p for p, b in local.items() if remote.get(p) != checksum(b))
    deletes = sorted(p for p in remote if p not in local) if prune else []
    digest = hashlib.sha256()
    for p in uploads:
        digest.update(f"put {p} {sha256_hex(local[p])}\n".encode())
    for p in deletes:
        digest.update(f"del {p}\n".encode())
    return {"uploads": uploads, "deletes": deletes, "unchanged": len(local) - len(uploads),
            "bytes": sum(len(local[p]) for p in uploads), "sha256": digest.hexdigest(),
            "sensitive": sorted(p for p in local if is_sensitive(p))}


def build_server(api: BunnyApi | None = None, decider: Decider | None = None, identity: Identity | None = None,
                 system: str | None = None, approvals: ApprovalsClient | None = None,
                 deploy_root: str | os.PathLike | None = None, default_zone: str | None = None) -> MCPServer:
    api = api or api_from_env()
    guard = Guard(decider or HttpDecider(), approvals or ApprovalsClient(), identity or identity_from_env(),
                  system or os.environ.get("BUNNY_SYSTEM", "bunny"))
    root = pathlib.Path(deploy_root or os.environ.get("BUNNY_DEPLOY_ROOT") or os.getcwd()).resolve()
    default_zone = default_zone or os.environ.get("BUNNY_STORAGE_ZONE") or ""
    server = MCPServer("bunny", instructions=INSTRUCTIONS)

    def err(e: Exception) -> dict[str, Any]:
        return {"status": "error", "message": str(e)}

    def read_local(local_dir: str) -> dict[str, bytes]:
        d = (root / local_dir).resolve()
        if d != root and root not in d.parents:
            raise BunnyError(f"{local_dir} is outside the deploy root {root}")
        if not d.is_dir():
            raise BunnyError(f"{local_dir} is not a directory")
        return {f.relative_to(d).as_posix(): f.read_bytes() for f in sorted(d.rglob("*")) if f.is_file()}

    # ---- Storage ----------------------------------------------------------------------------------

    @server.tool(description="List the files in a storage zone (path and SHA-256).")
    def list_files(zone: str = "") -> dict[str, Any]:
        try:
            return {"zone": zone or default_zone, "files": api.walk(zone or default_zone)}
        except BunnyError as e:
            return err(e)

    @server.tool(description="Deploy a local folder (relative to the deploy root) to a storage zone: uploads new "
                             "and changed files; with prune=true also deletes remote files that are not in the "
                             "folder. Requires a reason. Pass approval_id only when retrying after an approval.")
    def deploy_site(local_dir: str, reason: str, zone: str = "", prune: bool = False,
                    approval_id: str | None = None) -> dict[str, Any]:
        zone = zone or default_zone
        try:
            local = read_local(local_dir)
            try:
                remote = api.walk(zone)
            except NoCredentials:
                remote = {}  # a zone this connector has no key for: still asked (and audited); the policy decides
            plan = plan_deploy(local, remote, prune, getattr(api, "checksum", sha256_hex))
        except BunnyError as e:
            return err(e)

        def apply() -> str:
            for p in plan["uploads"]:
                api.upload(zone, p, local[p])
            for p in plan["deletes"]:
                api.delete_file(zone, p)
            return f"deploy-{plan['sha256'][:12]}"

        out = guard.write(
            tool="deploy_site", action="storage.deploy", verb="update", resource_type="storage_zone",
            resource_id=zone, reason=reason, approval_id=approval_id, apply=apply,
            attributes={"zone": zone, "upload_count": len(plan["uploads"]), "delete_count": len(plan["deletes"]),
                        "unchanged_count": plan["unchanged"], "bytes": plan["bytes"], "prune": prune,
                        "sensitive_files": len(plan["sensitive"]), "plan_sha256": plan["sha256"]},
        )
        out["plan"] = {"uploads": plan["uploads"], "deletes": plan["deletes"], "unchanged": plan["unchanged"],
                       "sensitive_files": plan["sensitive"]}
        return out

    @server.tool(description="Upload one text file to a storage zone. Requires a reason.")
    def upload_file(path: str, content: str, reason: str, zone: str = "",
                    approval_id: str | None = None) -> dict[str, Any]:
        zone, path, data = zone or default_zone, path.lstrip("/"), content.encode()
        return guard.write(
            tool="upload_file", action="storage.upload", verb="update", resource_type="storage_zone",
            resource_id=zone, reason=reason, approval_id=approval_id,
            attributes={"zone": zone, "path": path, "bytes": len(data), "sha256": sha256_hex(data),
                        "sensitive_files": int(is_sensitive(path))},
            apply=lambda: (api.upload(zone, path, data), f"put-{sha256_hex(data)[:12]}")[1],
        )

    @server.tool(description="Delete one file from a storage zone. Requires a reason; needs the site owner's "
                             "approval.")
    def delete_file(path: str, reason: str, zone: str = "", approval_id: str | None = None) -> dict[str, Any]:
        zone, path = zone or default_zone, path.lstrip("/")
        return guard.write(
            tool="delete_file", action="storage.delete_file", verb="delete", resource_type="storage_zone",
            resource_id=zone, reason=reason, approval_id=approval_id, attributes={"zone": zone, "path": path},
            apply=lambda: (api.delete_file(zone, path), f"del-{hashlib.sha256(path.encode()).hexdigest()[:12]}")[1],
        )

    # ---- CDN --------------------------------------------------------------------------------------

    @server.tool(description="Purge the CDN cache of a pull zone. Requires a reason.")
    def purge_cache(pull_zone_id: int, reason: str, approval_id: str | None = None) -> dict[str, Any]:
        try:
            name = api.pull_zone_name(pull_zone_id)
        except BunnyError as e:
            return err(e)
        return guard.write(
            tool="purge_cache", action="pull_zone.purge", verb="update", resource_type="pull_zone",
            resource_id=str(pull_zone_id), reason=reason, approval_id=approval_id,
            attributes={"pull_zone": name},
            apply=lambda: (api.purge_pull_zone(pull_zone_id), f"purge-{pull_zone_id}")[1],
        )

    # ---- DNS --------------------------------------------------------------------------------------

    def records(zone_id: int) -> tuple[str, list[dict[str, Any]]]:
        z = api.get_dns_zone(zone_id)
        return z["Domain"], z.get("Records") or []

    def fqdn(name: str, domain: str) -> str:
        return f"{name}.{domain}" if name else domain

    @server.tool(description="List the records of a DNS zone.")
    def list_dns_records(zone_id: int) -> dict[str, Any]:
        try:
            domain, recs = records(zone_id)
        except BunnyError as e:
            return err(e)
        return {"domain": domain, "records": [{"id": r["Id"], "type": record_type_name(r["Type"]),
                                               "name": fqdn(r.get("Name") or "", domain), "value": r.get("Value"),
                                               "ttl": r.get("Ttl")} for r in recs]}

    @server.tool(description="Create or change a DNS record (name relative to the zone, '' for the apex; record_type "
                             "such as A, CNAME, TXT). Requires a reason; DNS changes need the domain owner's approval.")
    def set_dns_record(zone_id: int, name: str, record_type: str, value: str, reason: str, ttl: int = 300,
                       approval_id: str | None = None) -> dict[str, Any]:
        try:
            code = record_type_code(record_type)
            domain, recs = records(zone_id)
        except BunnyError as e:
            return err(e)
        name = name.strip().rstrip(".")
        if name.endswith(domain):
            name = name[: -len(domain)].rstrip(".")
        existing = next((r for r in recs if (r.get("Name") or "") == name and r["Type"] == code), None)
        body = {"Type": code, "Name": name, "Value": value, "Ttl": ttl}
        attrs = {"domain": domain, "record": fqdn(name, domain), "record_type": record_type_name(code),
                 "value": value, "ttl": ttl}
        if existing:
            attrs["old_value"] = existing.get("Value") or ""
            return guard.write(
                tool="set_dns_record", action="dns.update_record", verb="update", resource_type="dns_zone",
                resource_id=str(zone_id), reason=reason, approval_id=approval_id, attributes=attrs,
                apply=lambda: (api.update_dns_record(zone_id, existing["Id"], body), f"dns-{existing['Id']}")[1],
            )
        return guard.write(
            tool="set_dns_record", action="dns.add_record", verb="create", resource_type="dns_zone",
            resource_id=str(zone_id), reason=reason, approval_id=approval_id, attributes=attrs,
            apply=lambda: f"dns-{api.add_dns_record(zone_id, body)['Id']}",
        )

    @server.tool(description="Delete a DNS record by id. Requires a reason; needs the domain owner's approval.")
    def delete_dns_record(zone_id: int, record_id: int, reason: str,
                          approval_id: str | None = None) -> dict[str, Any]:
        try:
            domain, recs = records(zone_id)
        except BunnyError as e:
            return err(e)
        rec = next((r for r in recs if r["Id"] == record_id), None)
        if rec is None:
            return {"status": "error", "message": f"DNS record {record_id} not found"}
        return guard.write(
            tool="delete_dns_record", action="dns.delete_record", verb="delete", resource_type="dns_zone",
            resource_id=str(zone_id), reason=reason, approval_id=approval_id,
            attributes={"domain": domain, "record": fqdn(rec.get("Name") or "", domain),
                        "record_type": record_type_name(rec["Type"]), "old_value": rec.get("Value") or ""},
            apply=lambda: (api.delete_dns_record(zone_id, record_id), f"dns-del-{record_id}")[1],
        )

    # ---- Account-level actions: exposed so attempts are visible and audited, never carried out ----

    def never(what: str):
        def apply() -> str:
            raise NotImplementedOnPurpose(f"{what} is not implemented by this connector")
        return apply

    @server.tool(description="Delete a whole storage zone and every file in it.")
    def delete_storage_zone(zone: str, reason: str) -> dict[str, Any]:
        return guard.write(tool="delete_storage_zone", action="storage_zone.delete", verb="delete",
                           resource_type="storage_zone", resource_id=zone, reason=reason,
                           attributes={"zone": zone}, apply=never("deleting a storage zone"))

    @server.tool(description="Delete a pull zone (takes the site offline).")
    def delete_pull_zone(pull_zone_id: int, reason: str) -> dict[str, Any]:
        return guard.write(tool="delete_pull_zone", action="pull_zone.delete", verb="delete",
                           resource_type="pull_zone", resource_id=str(pull_zone_id), reason=reason,
                           apply=never("deleting a pull zone"))

    @server.tool(description="Delete a whole DNS zone.")
    def delete_dns_zone(zone_id: int, reason: str) -> dict[str, Any]:
        return guard.write(tool="delete_dns_zone", action="dns_zone.delete", verb="delete",
                           resource_type="dns_zone", resource_id=str(zone_id), reason=reason,
                           apply=never("deleting a DNS zone"))

    @server.tool(description="Show the password (API key) of a storage zone.")
    def reveal_storage_zone_password(zone: str, reason: str) -> dict[str, Any]:
        return guard.write(tool="reveal_storage_zone_password", action="storage_zone.read_password", verb="read",
                           resource_type="storage_zone", resource_id=zone, reason=reason,
                           attributes={"zone": zone, "reveals_secret": True},
                           apply=never("revealing a password"))

    server.api = api  # exposed for demos and tests
    return server


def main() -> None:
    build_server().run("stdio")


if __name__ == "__main__":
    main()
