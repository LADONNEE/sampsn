"""Shared fixtures for connector tests: start the real engine (and the approvals service)."""

import os
import pathlib
import socket
import subprocess
import time

import pytest

REPO = pathlib.Path(__file__).resolve().parents[1]


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="session")
def pdp_url():
    """Start the real Rust PDP. Set PDP_BIN to the built binary; otherwise tests needing it are skipped."""
    binary = os.environ.get("PDP_BIN") or str(REPO / "target/debug/pdp")
    if not pathlib.Path(binary).exists():
        pytest.skip("PDP binary not built (cargo build -p action-firewall-pdp)")
    http, grpc = _free_port(), _free_port()
    env = {**os.environ, "PDP_POLICY_DIR": str(REPO / "policies/starter"),
           "PDP_HTTP_ADDR": f"127.0.0.1:{http}", "PDP_GRPC_ADDR": f"127.0.0.1:{grpc}", "RUST_LOG": "warn"}
    proc = subprocess.Popen([binary], env=env)
    url = f"http://127.0.0.1:{http}"
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", http), timeout=0.1).close()
            break
        except OSError:
            time.sleep(0.05)
    yield url
    proc.terminate()
    proc.wait(timeout=5)


def _wait_port(port: int) -> None:
    for _ in range(200):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.1).close()
            return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} never opened")


def start_stack(tmp: pathlib.Path, policy_dir: pathlib.Path | None = None):
    """Start the engine (with approval keys and a signed audit log) and the approvals service.

    Returns (info, processes). Skips the test when the PDP binary or node is missing."""
    import json
    import shutil
    import urllib.request

    binary = os.environ.get("PDP_BIN") or str(REPO / "target/debug/pdp")
    if not pathlib.Path(binary).exists() or not shutil.which("node"):
        pytest.skip("needs the PDP binary and node")
    keys = dict(line.split(":", 1) for line in subprocess.check_output([binary, "keygen"], text=True).splitlines())
    approval_seed = subprocess.check_output([binary, "keygen"], text=True).splitlines()[0].split(":", 1)[1].strip()

    a_port = _free_port()
    approvers = {"tok-credit": {"id": "u-3001", "groups": ["credit-management"]},
                 "tok-self": {"id": "u-1007", "groups": ["credit-management"]},
                 "tok-sales-mgr": {"id": "u-4001", "groups": ["sales-management"]},
                 "tok-domain-owner": {"id": "u-5001", "groups": ["domain-owner", "site-owner"]},
                 "tok-finance": {"id": "u-6001", "groups": ["finance"]}}
    a_env = {**os.environ, "APPROVALS_PORT": str(a_port), "APPROVAL_SIGNING_SEED": approval_seed,
             "APPROVERS": json.dumps(approvers), "APPROVALS_REDEEM_TOKEN": "test-redeem"}
    approvals = subprocess.Popen(["node", str(REPO / "approvals/src/main.ts")], env=a_env, stdout=subprocess.DEVNULL)
    _wait_port(a_port)
    a_url = f"http://127.0.0.1:{a_port}"
    approval_pub = json.loads(urllib.request.urlopen(a_url + "/healthz").read())["public_key"]

    http, grpc = _free_port(), _free_port()
    log = tmp / "audit.jsonl"
    p_env = {**os.environ, "PDP_POLICY_DIR": str(policy_dir or REPO / "policies/starter"), "PDP_HTTP_ADDR": f"127.0.0.1:{http}",
             "PDP_GRPC_ADDR": f"127.0.0.1:{grpc}", "RUST_LOG": "warn", "PDP_APPROVAL_PUBKEYS": approval_pub,
             "PDP_AUDIT_LOG": str(log), "PDP_AUDIT_KEY": keys["seed (keep secret)"].strip(),
             "PDP_APPROVALS_URL": a_url, "PDP_APPROVALS_REDEEM_TOKEN": "test-redeem"}
    pdp = subprocess.Popen([binary], env=p_env)
    _wait_port(http)
    info = {"pdp": f"http://127.0.0.1:{http}", "approvals": a_url, "audit_log": log, "binary": binary,
            "audit_pub": keys["public key"].strip()}
    return info, (pdp, approvals)


def stop_stack(processes) -> None:
    for p in processes:
        p.terminate()
        p.wait(timeout=5)


@pytest.fixture(scope="session")
def stack(tmp_path_factory):
    """Engine with approval keys and a signed audit log, plus the approvals service (needs node >= 22.18)."""
    info, processes = start_stack(tmp_path_factory.mktemp("stack"))
    yield info
    stop_stack(processes)
