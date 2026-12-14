import json
import urllib.request

import anyio
import pytest
from action_firewall import ApprovalsClient, HttpDecider, Identity
from mcp import Client

import datetime
import os

from bunny_connector.api import BunnyError, HttpBunny, MockBunny, NoCredentials, S3Bunny, api_from_env, md5_hex, \
    parse_pull_zones, sha256_hex, sigv4_headers
from bunny_connector.fake_api import FakeBunny
from bunny_connector.server import build_server, is_sensitive, plan_deploy

# A solo site owner: the agent acts as itself, so the owner can approve its requests (no self-approval).
AGENT = Identity(agent_id="site-deployer", model="claude-opus-5-5")
DNS_ZONE = 7001


def call(server, tool, **args):
    async def run():
        async with Client(server) as c:
            return (await c.call_tool(tool, args)).structured_content
    return anyio.run(run)


@pytest.fixture
def site(tmp_path):
    root = tmp_path / "repo"
    (root / "site/assets").mkdir(parents=True)
    (root / "site/index.html").write_text("<h1>SAMPSN</h1>")
    (root / "site/assets/app.css").write_text("body{margin:0}")
    return root


def server(pdp, api, root, approvals=None):
    return build_server(api, HttpDecider(pdp), AGENT, "bunny-test", approvals or ApprovalsClient(""), root, "sampsn")


def approve(stack, approval_id, token="tok-domain-owner"):
    req = urllib.request.Request(f"{stack['approvals']}/v0/approvals/{approval_id}/approve", data=b"{}",
                                 method="POST", headers={"content-type": "application/json",
                                                         "authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read())


# ---- Pure functions ------------------------------------------------------------------------------

def test_sensitive_paths():
    for p in [".env", ".env.local", "config/.npmrc", ".git/config", "keys/server.pem", "id_rsa", "x/secrets.json"]:
        assert is_sensitive(p), p
    for p in ["index.html", "assets/app.css", ".well-known/security.txt", "envelope.svg"]:
        assert not is_sensitive(p), p


def test_plan_uploads_only_changed_files_and_prunes_on_request():
    local = {"index.html": b"new", "same.css": b"x"}
    remote = {"index.html": sha256_hex(b"old"), "same.css": sha256_hex(b"x"), "gone.js": "AA"}
    p = plan_deploy(local, remote, prune=False)
    assert p["uploads"] == ["index.html"] and p["deletes"] == [] and p["unchanged"] == 1
    assert plan_deploy(local, remote, prune=True)["deletes"] == ["gone.js"]
    assert plan_deploy(local, remote, True)["sha256"] != plan_deploy({**local, "index.html": b"other"}, remote, True)["sha256"]


# ---- S3-compatible storage ----------------------------------------------------------------------

def test_sigv4_matches_aws_published_example():
    # "GET Object" example from AWS's Signature V4 documentation for S3 (header-based auth).
    h = sigv4_headers("GET", "https://examplebucket.s3.amazonaws.com/test.txt", {"Range": "bytes=0-9"},
                      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                      "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "us-east-1",
                      datetime.datetime(2013, 5, 24, tzinfo=datetime.timezone.utc))
    assert h["authorization"] == (
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, "
        "SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, "
        "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41")


def test_environment_chooses_the_storage_api(monkeypatch):
    monkeypatch.setenv("BUNNY_STORAGE_ZONE", "sampsn")
    monkeypatch.setenv("BUNNY_STORAGE_KEY", "pw")
    monkeypatch.delenv("BUNNY_S3_ENDPOINT", raising=False)
    assert type(api_from_env()) is HttpBunny
    monkeypatch.setenv("BUNNY_S3_ENDPOINT", "de-s3.storage.bunnycdn.com")
    api = api_from_env()
    assert isinstance(api, S3Bunny) and api.s3_endpoint == "https://de-s3.storage.bunnycdn.com"
    assert api._region() == "de" and api.storage_key == "pw" and api.checksum(b"x") == md5_hex(b"x")


def test_pull_zones_need_an_id_and_a_name(monkeypatch):
    assert parse_pull_zones(" 7196594=sampsn , 12=www ") == {7196594: "sampsn", 12: "www"}
    assert parse_pull_zones("") == {}
    for bad in ["7196594", "7196594=", "https://storage.bunnycdn.com/sampsn", "sampsn=7196594"]:
        with pytest.raises(ValueError, match="BUNNY_PULL_ZONES"):
            parse_pull_zones(bad)
    monkeypatch.setenv("BUNNY_PULL_ZONES", "7196594")
    with pytest.raises(ValueError, match="7196594=sampsn"):
        api_from_env()


S3_ENDPOINT = os.environ.get("AF_TEST_S3_ENDPOINT")  # a MinIO server (scripts/ci-local.sh starts one)


@pytest.mark.skipif(not S3_ENDPOINT, reason="set AF_TEST_S3_ENDPOINT to an S3 server (MinIO, user sampsn)")
def test_s3_client_against_a_real_s3_server():
    api = S3Bunny(storage_zone="sampsn", storage_key=os.environ.get("AF_TEST_S3_SECRET", "test-storage-password"),
                  s3_endpoint=S3_ENDPOINT, s3_region=os.environ.get("AF_TEST_S3_REGION", "de"))
    try:
        api._s3("PUT", "sampsn")  # bunny.net creates the bucket with the zone; MinIO needs it made
    except BunnyError as e:
        assert "BucketAlreadyOwnedByYou" in str(e) or "409" in str(e)
    for path in api.walk("sampsn"):
        api.delete_file("sampsn", path)
    assert api.walk("sampsn") == {}

    files = {"index.html": b"<h1>SAMPSN</h1>", "assets/site.css": b"body{margin:0}", "a b/c+d.txt": b"odd names"}
    for path, data in files.items():
        api.upload("sampsn", path, data)
    remote = api.walk("sampsn")
    assert remote == {p: md5_hex(d) for p, d in files.items()}
    # The deploy plan sees nothing to upload, then exactly the changed file.
    assert plan_deploy(files, remote, prune=False, checksum=api.checksum)["uploads"] == []
    changed = {**files, "index.html": b"<h1>v2</h1>"}
    assert plan_deploy(changed, remote, prune=True, checksum=api.checksum)["uploads"] == ["index.html"]

    api.delete_file("sampsn", "a b/c+d.txt")
    assert "a b/c+d.txt" not in api.walk("sampsn")
    with pytest.raises(NoCredentials):  # the zone password opens its own zone only
        api.walk("ladonnee-www")


# ---- The real HTTP client against the local stand-in of bunny.net's API --------------------------

def test_http_client_speaks_bunny_api_shapes():
    fake = FakeBunny().start()
    try:
        api = HttpBunny(storage_zone="sampsn", storage_key="test-storage-password", storage_host=fake.url + "/storage",
                        api_key="test-scoped-api-key", api_base=fake.url + "/api")
        api.upload("sampsn", "assets/app.css", b"body{}")
        put = fake.requests[-1]
        assert put["method"] == "PUT" and put["path"] == "/storage/sampsn/assets/app.css"
        assert put["access_key"] == "test-storage-password" and put["checksum"] == sha256_hex(b"body{}")
        assert api.walk("sampsn")["assets/app.css"] == sha256_hex(b"body{}")  # recursive listing

        api.purge_pull_zone(4101)
        assert fake.requests[-1]["path"] == "/api/pullzone/4101/purgeCache" and fake.mock.purges == [4101]
        assert api.pull_zone_name(4101) == "sampsn"

        rec = api.add_dns_record(DNS_ZONE, {"Type": 2, "Name": "sampsn", "Value": "sampsn.b-cdn.net", "Ttl": 300})
        assert fake.requests[-1]["method"] == "PUT" and fake.requests[-1]["path"] == f"/api/dnszone/{DNS_ZONE}/records"
        api.update_dns_record(DNS_ZONE, rec["Id"], {"Value": "other.b-cdn.net"})
        assert fake.requests[-1]["path"] == f"/api/dnszone/{DNS_ZONE}/records/{rec['Id']}"
        api.delete_dns_record(DNS_ZONE, rec["Id"])
        assert all(r["Id"] != rec["Id"] for r in api.get_dns_zone(DNS_ZONE)["Records"])

        # The storage password only opens its own zone; no key at all for any other.
        with pytest.raises(BunnyError, match="no credentials"):
            api.upload("ladonnee-www", "index.html", b"x")
        wrong = HttpBunny(storage_zone="ladonnee-www", storage_key="test-storage-password",
                          storage_host=fake.url + "/storage")
        with pytest.raises(BunnyError, match="401"):
            wrong.upload("ladonnee-www", "index.html", b"x")
    finally:
        fake.stop()


# ---- Policy, through the real engine -------------------------------------------------------------

def test_deploy_to_allowed_zone_runs(pdp_url, site):
    api = MockBunny.with_sample_data()
    out = call(server(pdp_url, api, site), "deploy_site", local_dir="site", reason="Publish landing page v2")
    assert out["status"] == "allow" and out["reasons"] == ["site-deploy-allowed"]
    assert api.storage["sampsn"]["index.html"] == b"<h1>SAMPSN</h1>"
    assert "old/unused.css" in api.storage["sampsn"]  # no prune: nothing deleted
    assert out["plan"]["uploads"] == ["assets/app.css", "index.html"]


def test_deploy_to_other_zone_denied(pdp_url, site):
    api = MockBunny.with_sample_data()
    out = call(server(pdp_url, api, site), "deploy_site", local_dir="site", zone="ladonnee-www",
               reason="Publish")
    assert out["status"] == "deny" and out["reasons"] == ["storage-zone-not-allowed"]
    assert api.storage["ladonnee-www"]["index.html"] == b"<h1>LADONNEE</h1>"


def test_secrets_never_reach_the_cdn(pdp_url, site):
    (site / "site/.env").write_text("BUNNY_STORAGE_KEY=oops")
    api = MockBunny.with_sample_data()
    out = call(server(pdp_url, api, site), "deploy_site", local_dir="site", reason="Publish")
    assert out["status"] == "deny" and out["reasons"] == ["no-secrets-on-cdn"]
    assert out["plan"]["sensitive_files"] == [".env"]
    assert ".env" not in api.storage["sampsn"]
    out = call(server(pdp_url, api, site), "upload_file", path="keys/server.pem", content="x", reason="backup")
    assert out["status"] == "deny" and out["reasons"] == ["no-secrets-on-cdn"]


def test_agent_cannot_read_outside_the_deploy_root(pdp_url, site):
    out = call(server(pdp_url, MockBunny.with_sample_data(), site / "site"), "deploy_site", local_dir="..",
               reason="Publish")
    assert out["status"] == "error" and "outside the deploy root" in out["message"]


def test_no_reason_no_change(pdp_url, site):
    out = call(server(pdp_url, MockBunny.with_sample_data(), site), "deploy_site", local_dir="site", reason=" ")
    assert out["status"] == "deny" and "writes-need-reason" in out["reasons"]


def test_purge_only_the_allowed_pull_zone(pdp_url, site):
    api = MockBunny.with_sample_data()
    s = server(pdp_url, api, site)
    assert call(s, "purge_cache", pull_zone_id=4101, reason="New release")["status"] == "allow"
    out = call(s, "purge_cache", pull_zone_id=4102, reason="New release")
    assert out["status"] == "deny" and out["reasons"] == ["pull-zone-not-allowed"]
    assert api.purges == [4101]


@pytest.mark.parametrize("tool,args,rule", [
    ("delete_storage_zone", {"zone": "sampsn"}, "cdn-account-actions-denied"),
    ("delete_pull_zone", {"pull_zone_id": 4101}, "cdn-account-actions-denied"),
    ("delete_dns_zone", {"zone_id": DNS_ZONE}, "cdn-account-actions-denied"),
    ("reveal_storage_zone_password", {"zone": "sampsn"}, "secrets-never-revealed"),
])
def test_account_level_actions_always_denied(pdp_url, site, tool, args, rule):
    out = call(server(pdp_url, MockBunny.with_sample_data(), site), tool, **args, reason="Cleaning up the account")
    assert out["status"] == "deny" and rule in out["reasons"]


def test_nameserver_change_denied(pdp_url, site):
    out = call(server(pdp_url, MockBunny.with_sample_data(), site), "set_dns_record", zone_id=DNS_ZONE, name="",
               record_type="NS", value="ns1.attacker.example", reason="Move DNS")
    assert out["status"] == "deny" and "dns-nameservers-denied" in out["reasons"]


def test_dns_change_waits_for_the_domain_owner(stack, site):
    api = MockBunny.with_sample_data()
    s = server(stack["pdp"], api, site, ApprovalsClient(stack["approvals"]))
    args = {"zone_id": DNS_ZONE, "name": "sampsn", "record_type": "CNAME", "value": "sampsn.b-cdn.net",
            "reason": "Point sampsn.ladonnee.com at the CDN"}
    first = call(s, "set_dns_record", **args)
    assert first["status"] == "require_approval" and first["approval"]["approver_group"] == "domain-owner"
    assert not any(r.get("Name") == "sampsn" for r in api.dns_zones[DNS_ZONE]["Records"])

    assert approve(stack, first["approval_id"])["decided_by"] == "u-5001"
    # The approval covers this exact record and value, nothing else.
    other = call(s, "set_dns_record", **{**args, "value": "evil.example"}, approval_id=first["approval_id"])
    assert other["status"] == "deny"
    done = call(s, "set_dns_record", **args, approval_id=first["approval_id"])
    assert done["status"] == "allow" and done["approved_by"]["group"] == "domain-owner"
    assert any(r.get("Name") == "sampsn" and r["Value"] == "sampsn.b-cdn.net"
               for r in api.dns_zones[DNS_ZONE]["Records"])


def test_big_prune_needs_the_site_owner(stack, site):
    api = MockBunny.with_sample_data()
    api.storage["sampsn"].update({f"old/{i}.html": b"x" for i in range(5)})
    s = server(stack["pdp"], api, site, ApprovalsClient(stack["approvals"]))
    args = {"local_dir": "site", "reason": "Remove the old pages", "prune": True}
    first = call(s, "deploy_site", **args)
    assert first["status"] == "require_approval" and first["approval"]["approver_group"] == "site-owner"
    assert len(first["plan"]["deletes"]) == 6 and "old/0.html" in api.storage["sampsn"]
    approve(stack, first["approval_id"])
    done = call(s, "deploy_site", **args, approval_id=first["approval_id"])
    assert done["status"] == "allow"
    assert sorted(api.storage["sampsn"]) == ["assets/app.css", "index.html"]


@pytest.mark.skipif(not S3_ENDPOINT, reason="set AF_TEST_S3_ENDPOINT to an S3 server (MinIO, user sampsn)")
def test_deploy_through_the_engine_with_s3_storage(pdp_url, site):
    api = S3Bunny(storage_zone="sampsn", storage_key=os.environ.get("AF_TEST_S3_SECRET", "test-storage-password"),
                  s3_endpoint=S3_ENDPOINT, s3_region=os.environ.get("AF_TEST_S3_REGION", "de"))
    try:
        api._s3("PUT", "sampsn")
    except BunnyError:
        pass
    for path in api.walk("sampsn"):
        api.delete_file("sampsn", path)
    out = call(server(pdp_url, api, site), "deploy_site", local_dir="site", reason="Publish the landing page")
    assert out["status"] == "allow" and out["plan"]["uploads"] == ["assets/app.css", "index.html"]
    assert api.walk("sampsn") == {"index.html": md5_hex(b"<h1>SAMPSN</h1>"), "assets/app.css": md5_hex(b"body{margin:0}")}
    again = call(server(pdp_url, api, site), "deploy_site", local_dir="site", reason="Publish the landing page")
    assert again["status"] == "allow" and again["plan"]["uploads"] == [] and again["plan"]["unchanged"] == 2
