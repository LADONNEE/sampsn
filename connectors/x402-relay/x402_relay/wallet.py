"""The relay's wallet: signs an x402 "exact" payment for exactly the amount the engine allowed.

The signature is an EIP-3009 ``TransferWithAuthorization`` (EIP-712 typed data) for the token
contract: from this wallet, to the quoted payee, for the quoted amount, valid for a short window,
with a random nonce. The server (or its facilitator) submits it; it cannot change the amount or the
payee without breaking the signature, and the nonce makes it single-use.

The private key is read from a file (X402_WALLET_KEY_FILE) that only its owner may read. It never
leaves this module: not in logs, not in errors, not in answers.
"""

from __future__ import annotations

import base64
import json
import os
import stat
import time
from typing import Any

from eth_account import Account
from eth_account.messages import encode_typed_data

from .quote import Quote

TRANSFER_WITH_AUTHORIZATION = [
    {"name": "from", "type": "address"},
    {"name": "to", "type": "address"},
    {"name": "value", "type": "uint256"},
    {"name": "validAfter", "type": "uint256"},
    {"name": "validBefore", "type": "uint256"},
    {"name": "nonce", "type": "bytes32"},
]


class WalletError(ValueError):
    pass


def typed_data(quote: Quote, authorization: dict[str, Any]) -> dict[str, Any]:
    """The EIP-712 message that is signed (also used to verify a signature)."""
    return {
        "types": {
            "EIP712Domain": [
                {"name": "name", "type": "string"},
                {"name": "version", "type": "string"},
                {"name": "chainId", "type": "uint256"},
                {"name": "verifyingContract", "type": "address"},
            ],
            "TransferWithAuthorization": TRANSFER_WITH_AUTHORIZATION,
        },
        "primaryType": "TransferWithAuthorization",
        "domain": {"name": quote.asset.eip712_name, "version": quote.asset.eip712_version,
                   "chainId": quote.chain_id, "verifyingContract": quote.asset.address},
        "message": {
            "from": authorization["from"], "to": authorization["to"], "value": int(authorization["value"]),
            "validAfter": int(authorization["validAfter"]), "validBefore": int(authorization["validBefore"]),
            "nonce": bytes.fromhex(authorization["nonce"][2:]),
        },
    }


def recover_signer(quote: Quote, authorization: dict[str, Any], signature: str) -> str:
    return Account.recover_message(encode_typed_data(full_message=typed_data(quote, authorization)),
                                   signature=signature)


class Wallet:
    def __init__(self, private_key: str):
        try:
            self._account = Account.from_key(private_key.strip())
        except (ValueError, TypeError):
            raise WalletError("the wallet key is not a valid private key") from None

    def __repr__(self) -> str:  # never the key
        return f"Wallet({self.address})"

    @property
    def address(self) -> str:
        return self._account.address

    @classmethod
    def from_file(cls, path: str) -> "Wallet":
        mode = os.stat(path).st_mode
        if mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise WalletError(f"{path} must be readable by its owner only (chmod 600)")
        with open(path) as f:
            return cls(f.read())

    def sign(self, quote: Quote, now: int | None = None) -> dict[str, Any]:
        """The scheme payload {signature, authorization} for exactly this quote."""
        now = int(now if now is not None else time.time())
        authorization = {
            "from": self.address,
            "to": quote.requirement["payTo"],
            "value": str(quote.amount_atomic),
            "validAfter": str(now - 600),  # tolerates a facilitator clock a little behind
            "validBefore": str(now + quote.max_timeout_seconds),
            "nonce": "0x" + os.urandom(32).hex(),
        }
        signed = self._account.sign_message(encode_typed_data(full_message=typed_data(quote, authorization)))
        return {"signature": "0x" + signed.signature.hex().removeprefix("0x"), "authorization": authorization}


def payment_payload(quote: Quote, scheme_payload: dict[str, Any]) -> dict[str, Any]:
    """The PaymentPayload for the quote's x402 version."""
    if quote.x402_version == 1:
        return {"x402Version": 1, "scheme": quote.scheme, "network": quote.network, "payload": scheme_payload}
    out: dict[str, Any] = {"x402Version": 2, "accepted": quote.requirement, "payload": scheme_payload}
    if quote.resource_info:
        out["resource"] = quote.resource_info
    return out


def payment_header(quote: Quote, payload: dict[str, Any]) -> tuple[str, str]:
    """(header name, value) carrying the payment over HTTP."""
    value = base64.b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode()
    return ("X-PAYMENT" if quote.x402_version == 1 else "PAYMENT-SIGNATURE"), value


def settlement(headers: dict[str, str], message: dict[str, Any] | None) -> dict[str, Any] | None:
    """The server's settlement answer (X-PAYMENT-RESPONSE, PAYMENT-RESPONSE or MCP _meta), if any."""
    h = {k.lower(): v for k, v in headers.items()}
    for name in ("x-payment-response", "payment-response"):
        if name in h:
            try:
                raw = h[name]
                return json.loads(base64.b64decode(raw + "=" * (-len(raw) % 4)))
            except (ValueError, json.JSONDecodeError):
                return {"success": False, "errorReason": "unreadable settlement header"}
    result = (message or {}).get("result")
    if isinstance(result, dict):
        meta = result.get("_meta") or {}
        if isinstance(meta.get("x402/payment-response"), dict):
            return meta["x402/payment-response"]
    return None
