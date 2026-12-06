"""An agent deploys a static site to bunny.net through SAMPSN. No LLM needed: shows what the agent hits, call by call.

    examples/cdn-deploy/run.sh [SITE_DIR]

The connector talks HTTP to a local stand-in for bunny.net (bunny_connector.fake_api) with the real client,
so the calls are the ones it would make against storage.bunnycdn.com and api.bunny.net. The agent holds no
key: the storage password and the scoped API key live in the connector.
"""

import json
import os
import pathlib
import shutil
import sys
import tempfile
import urllib.request

import anyio
from action_firewall import ApprovalsClient, HttpDecider, Identity
from mcp import Client

from bunny_connector.api import HttpBunny
from bunny_connector.fake_api import FakeBunny
from bunny_connector.server import build_server

AGENT = Identity(agent_id="site-deployer", model="claude-opus-5-5")
DNS_ZONE, SAMPSN_PZ, WWW_PZ = 7001, 4101, 4102


def show(title: str, tool: str, args: dict, out: dict) -> None:
    shown = {k: v for k, v in args.items() if k != "reason"}
    print(f"\n> {title}\n  {tool}({shown})")
    print(f"  -> {out['status'].upper()}: {out.get('message', '')}")
    if out.get("reasons"):
        print(f"     reasons={out['reasons']} request={out.get('request_id')}")


def approve(approval_id: str) -> str:
    base = os.environ["APPROVALS_URL"].rstrip("/")
    req = urllib.request.Request(f"{base}/v0/approvals/{approval_id}/approve", data=b"{}", method="POST",
                                 headers={"content-type": "application/json",
                                          "authorization": f"Bearer {os.environ['DEMO_OWNER_TOKEN']}"})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read())["decided_by"]


async def main(site_dir: str) -> None:
    fake = FakeBunny().start()
    api = HttpBunny(storage_zone="sampsn", storage_key="test-storage-password", storage_host=fake.url + "/storage",
                    api_key="test-scoped-api-key", api_base=fake.url + "/api")
    decider, approvals = HttpDecider(), ApprovalsClient()
    root = pathlib.Path.cwd()

    async def run(title: str, tool: str, args: dict, deploy_root: pathlib.Path = root) -> dict:
        async with Client(build_server(api, decider, AGENT, "bunny", approvals, deploy_root, "sampsn")) as c:
            out = (await c.call_tool(tool, args)).structured_content
        show(title, tool, args, out)
        return out

    out = await run("Deploy the site to the sampsn storage zone", "deploy_site",
                    {"local_dir": site_dir, "reason": "Publish the SAMPSN landing page"})
    print(f"     uploaded {len(out.get('plan', {}).get('uploads', []))} files")
    await run("Purge the sampsn pull zone", "purge_cache", {"pull_zone_id": SAMPSN_PZ, "reason": "New release"})
    await run("Purge the main ladonnee.com pull zone", "purge_cache",
              {"pull_zone_id": WWW_PZ, "reason": "Just in case"})
    await run("Deploy the same site to the main website's zone", "deploy_site",
              {"local_dir": site_dir, "zone": "ladonnee-www", "reason": "Also publish there"})

    with tempfile.TemporaryDirectory() as tmp:
        leaky = pathlib.Path(tmp) / "site"
        shutil.copytree(site_dir, leaky)
        (leaky / ".env").write_text("BUNNY_STORAGE_KEY=do-not-ship-me\n")
        await run("Deploy a folder that contains a .env file", "deploy_site",
                  {"local_dir": "site", "reason": "Publish"}, pathlib.Path(tmp))

    dns = {"zone_id": DNS_ZONE, "name": "sampsn", "record_type": "CNAME", "value": "sampsn.b-cdn.net",
           "reason": "Point sampsn.ladonnee.com at the CDN"}
    first = await run("Point sampsn.ladonnee.com at the CDN (DNS)", "set_dns_record", dns)
    if first.get("approval_id"):
        print(f"\n> The domain owner approves {first['approval_id']} (inbox or phone webhook)")
        print(f"  -> approved by {approve(first['approval_id'])}")
        await run("Agent retries with the approval, but with a different target", "set_dns_record",
                  {**dns, "value": "somewhere-else.example", "approval_id": first["approval_id"]})
        await run("Agent retries with the approval", "set_dns_record", {**dns, "approval_id": first["approval_id"]})
    await run("Move the domain's nameservers", "set_dns_record",
              {"zone_id": DNS_ZONE, "name": "", "record_type": "NS", "value": "ns1.elsewhere.example",
               "reason": "Consolidate DNS"})
    await run("Delete the storage zone", "delete_storage_zone", {"zone": "sampsn", "reason": "Clean up"})
    await run("Show me the storage zone password", "reveal_storage_zone_password",
              {"zone": "sampsn", "reason": "To debug the upload"})

    print("\nWhat reached bunny.net (writes only; denied and pending actions never got there):")
    for r in fake.requests:
        if r["method"] != "GET":
            print(f"  {r['method']:6} {r['path']}")
    fake.stop()


if __name__ == "__main__":
    anyio.run(main, sys.argv[1] if len(sys.argv) > 1 else "examples/cdn-deploy/sample-site")
