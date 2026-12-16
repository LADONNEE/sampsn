"""Delegation end to end with the real engine binary: a hires b through the SDK, b spends for a.

a may spend 0.05 USDC a day in total (nested mode): what b spends with a's grant counts too.
"""

from __future__ import annotations

import os
import subprocess

import pytest

from action_firewall.client import HttpDecider, Identity, action_request
from conftest import REPO, _free_port, _wait_port

POLICIES = """
@id("hire-allow-list")
forbid (principal, action, resource)
when { context.verb == "delegate" }
unless { context has resource_id && context.agent.id == "a" && context.resource_id == "b" };

@id("a-daily-budget")
forbid (principal == Agent::"a", action, resource)
when { context has amount_micro && context has totals &&
       context.totals.day_amount_micro + context.amount_micro > 50000 };

@id("allow-rest")
permit (principal, action, resource);
"""


@pytest.fixture(scope="module")
def engine_url(tmp_path_factory):
    binary = os.environ.get("PDP_BIN") or str(REPO / "target/debug/pdp")
    if not os.path.exists(binary):
        pytest.skip("engine binary not built")
    policies = tmp_path_factory.mktemp("deleg-policies")
    (policies / "p.cedar").write_text(POLICIES)
    seed = subprocess.check_output([binary, "keygen"], text=True).splitlines()[0].split(":", 1)[1].strip()
    http, grpc = _free_port(), _free_port()
    env = {**os.environ, "PDP_POLICY_DIR": str(policies), "PDP_HTTP_ADDR": f"127.0.0.1:{http}",
           "PDP_GRPC_ADDR": f"127.0.0.1:{grpc}", "RUST_LOG": "warn", "PDP_DELEGATION_KEY": seed}
    proc = subprocess.Popen([binary], env=env)
    try:
        _wait_port(http)
        yield f"http://127.0.0.1:{http}"
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def _spend(identity: Identity, usdc: float) -> dict:
    return action_request(identity, action="plymove.explain_position", verb="execute", system="plymove",
                          resource_type="tool", resource_id="explain_position", amount=usdc, currency="USDC")


def test_a_hires_b_and_b_spends_on_as_budget(engine_url):
    decider = HttpDecider(engine_url)
    a = Identity(agent_id="a")
    hire = decider.decide(action_request(a, action="agent.delegate", verb="delegate", system="agents",
                                         resource_type="agent", resource_id="b"))
    assert hire["outcome"] == "allow", hire
    grant = hire["delegation_grant"]
    assert grant["to"] == "b"

    nobody = decider.decide(action_request(a, action="agent.delegate", verb="delegate", system="agents",
                                           resource_type="agent", resource_id="d"))
    assert nobody["outcome"] == "deny" and "delegation_grant" not in nobody

    assert decider.decide(_spend(a, 0.03))["outcome"] == "allow"
    b = Identity(agent_id="b", delegation_token=grant["token"])
    first = decider.decide(_spend(b, 0.015))
    assert first["outcome"] == "allow", first
    assert first["delegated"]["origin"] == "a"
    over = decider.decide(_spend(b, 0.015))
    assert over["outcome"] == "deny" and over["reasons"] == ["a-daily-budget"], over

    # Another agent cannot use b's grant.
    c = Identity(agent_id="c", delegation_token=grant["token"])
    assert decider.decide(_spend(c, 0.001))["reasons"] == ["invalid-delegation-token"]
