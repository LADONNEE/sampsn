"""Connector SDK for action-firewall.

A connector maps a system's tool calls to the vendor-neutral action model, looks up the facts
policies need (amounts, owners, company codes) from the system itself, and only executes what the
engine allows. `Guard.write` does the generic part; the connector supplies the system specifics.
"""

from .client import ApprovalsClient, Decider, HttpDecider, Identity, action_request
from .guard import Guard

__all__ = ["ApprovalsClient", "Decider", "Guard", "HttpDecider", "Identity", "action_request"]
