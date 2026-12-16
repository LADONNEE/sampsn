"""Read an x402 payment quote and pick the option the relay can pay.

A paid server answers an unpaid call with a quote: what it costs, in which token, on which chain,
paid to whom. Three forms exist:

* x402 v1 over HTTP: status 402, the quote in the JSON body (``x402Version``, ``accepts``);
* x402 v2 over HTTP: status 402, the quote base64-encoded in the ``PAYMENT-REQUIRED`` header;
* x402 v2 over MCP: a tools/call result with ``isError`` and the quote in ``structuredContent``.

Each option in ``accepts`` is normalised to a ``Quote``. Only ``exact`` payments in a token the
relay knows (chain id, contract address, decimals) are payable; anything else is skipped, so the
relay never signs for a token whose value it cannot state to the engine.
"""

from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass, field
from decimal import ROUND_CEILING, Decimal
from typing import Any

# x402 v1 network names (spec section 11.1). v2 uses CAIP-2 ids such as "eip155:8453".
V1_NETWORKS = {"base": 8453, "base-sepolia": 84532, "avalanche": 43114, "avalanche-fuji": 43113}


@dataclass(frozen=True)
class Asset:
    chain_id: int
    address: str  # lower case
    symbol: str
    decimals: int
    eip712_name: str  # the token contract's EIP-712 domain (fixed by the contract, not by the server)
    eip712_version: str


# Circle's USDC. Others can be added with X402_ASSETS (a JSON list of Asset fields).
KNOWN_ASSETS = [
    Asset(8453, "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", "USDC", 6, "USD Coin", "2"),
    Asset(84532, "0x036cbd53842c5426634e7929541ec2318f3dcf7e", "USDC", 6, "USDC", "2"),
]


def assets_from_env() -> list[Asset]:
    extra = json.loads(os.environ.get("X402_ASSETS") or "[]")
    return KNOWN_ASSETS + [Asset(int(a["chain_id"]), a["address"].lower(), a["symbol"], int(a["decimals"]),
                                 a["eip712_name"], str(a["eip712_version"])) for a in extra]


class QuoteError(ValueError):
    pass


@dataclass
class Quote:
    """One payable option of a 402 answer."""

    x402_version: int
    transport: str  # "http" (v1 body or v2 header) or "mcp" (v2 in a tool result)
    scheme: str
    network: str  # as the server wrote it ("base" or "eip155:8453")
    chain_id: int
    asset: Asset
    pay_to: str  # lower case
    amount_atomic: int  # in the token's smallest unit: what gets signed
    max_timeout_seconds: int
    resource: str
    description: str
    requirement: dict[str, Any] = field(repr=False)  # the option exactly as the server sent it
    resource_info: dict[str, Any] | None = field(default=None, repr=False)  # v2 top-level resource

    @property
    def value(self) -> Decimal:
        """The amount in whole tokens, rounded up to a millionth (the engine's precision)."""
        exact = Decimal(self.amount_atomic).scaleb(-self.asset.decimals)
        return exact.quantize(Decimal("0.000001"), rounding=ROUND_CEILING)


def chain_id_of(network: str) -> int | None:
    if network in V1_NETWORKS:
        return V1_NETWORKS[network]
    if network.startswith("eip155:") and network[7:].isdigit():
        return int(network[7:])
    return None


def _b64json(value: str) -> dict[str, Any]:
    try:
        return json.loads(base64.b64decode(value + "=" * (-len(value) % 4)))
    except (ValueError, json.JSONDecodeError) as e:
        raise QuoteError(f"unreadable payment header: {e}") from e


def payment_required(status: int, headers: dict[str, str], body: bytes) -> dict[str, Any] | None:
    """The PaymentRequired object of an HTTP 402 answer, or None if this is no x402 answer."""
    if status != 402:
        return None
    h = {k.lower(): v for k, v in headers.items()}
    if "payment-required" in h:
        return _b64json(h["payment-required"])
    try:
        doc = json.loads(body or b"null")
    except json.JSONDecodeError:
        return None
    if isinstance(doc, dict) and "accepts" in doc and "x402Version" in doc:
        return doc
    return None


def mcp_payment_required(message: dict[str, Any]) -> dict[str, Any] | None:
    """The PaymentRequired object in an MCP tools/call result (x402 v2 MCP transport), or None."""
    result = message.get("result") if isinstance(message, dict) else None
    if not isinstance(result, dict) or not result.get("isError"):
        return None
    sc = result.get("structuredContent")
    if isinstance(sc, dict) and "accepts" in sc and sc.get("x402Version") == 2:
        return sc
    return None


def quotes(required: dict[str, Any], transport: str, assets: list[Asset]) -> tuple[list[Quote], list[str]]:
    """All payable options, cheapest first, and why the others were skipped."""
    version = required.get("x402Version")
    if version not in (1, 2):
        raise QuoteError(f"unsupported x402 version {version!r}")
    top = required.get("resource") if isinstance(required.get("resource"), dict) else None
    out: list[Quote] = []
    skipped: list[str] = []
    for req in required.get("accepts") or []:
        if not isinstance(req, dict):
            continue
        scheme, network = str(req.get("scheme", "")), str(req.get("network", ""))
        chain_id = chain_id_of(network)
        address = str(req.get("asset", "")).lower()
        asset = next((a for a in assets if a.chain_id == chain_id and a.address == address), None)
        raw_amount = req.get("maxAmountRequired") if version == 1 else req.get("amount")
        why = None
        if scheme != "exact":
            why = f"scheme {scheme!r}"
        elif chain_id is None:
            why = f"network {network!r}"
        elif asset is None:
            why = f"unknown token {address} on chain {chain_id}"
        elif not str(raw_amount or "").isdigit():
            why = f"amount {raw_amount!r}"
        elif not str(req.get("payTo", "")).startswith("0x") or len(str(req.get("payTo"))) != 42:
            why = f"payee {req.get('payTo')!r}"
        if why:
            skipped.append(why)
            continue
        out.append(Quote(
            x402_version=version, transport=transport, scheme=scheme, network=network, chain_id=chain_id,
            asset=asset, pay_to=str(req["payTo"]).lower(), amount_atomic=int(raw_amount),
            max_timeout_seconds=int(req.get("maxTimeoutSeconds") or 60),
            resource=str(req.get("resource") or (top or {}).get("url") or ""),
            description=str(req.get("description") or (top or {}).get("description") or "")[:200],
            requirement=req, resource_info=top,
        ))
    out.sort(key=lambda q: q.value)
    return out, skipped
