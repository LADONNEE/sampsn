// Agent payments pack: what an agent may pay, to whom, and how much a day.
// The x402 relay (connectors/x402-relay) holds the wallet. It reads the server's payment quote
// (the HTTP 402 answer) and asks the engine before it signs anything, as:
//   action    payment.send, verb "pay"
//   amount    exactly the quoted amount, currency = the token's symbol (USDC); with 6 decimals
//             context.amount_micro is the amount in atomic units (0.015 USDC = 15000)
//   attributes protocol ("x402"), x402_version, scheme, network, chain_id, asset, pay_to
//             (addresses in lower case), resource, description (the server's), tool (MCP tool
//             name, if any), arguments (first 200 characters), call_sha256 (the exact call, so
//             an approval covers this call and no other)
//   totals    context.totals.day_amount_micro = what this agent already paid in 24 h (USDC only)
// The signature then covers exactly that amount and that payee, so the price checked is the price paid.
// Edit the list marked EDIT with the addresses your agents may pay. See docs/x402-relay.md.

// Only USDC, only by exact transfer, only on the chains listed (Base and Base Sepolia).
@id("payment-unsupported")
forbid (principal, action == Action::"payment.send", resource)
unless {
  context has amount_micro && context has currency && context.currency == "USDC" &&
  context.attributes has scheme && context.attributes.scheme == "exact" &&
  context.attributes has chain_id && [8453, 84532].contains(context.attributes.chain_id)
};

// Pay only known payees. A quote that points at another address is refused, whatever it costs.
// EDIT: replace the placeholder (the zero address, which no transfer can reach) with your payees,
// in lower case.
@id("payment-payee-not-allowed")
forbid (principal, action == Action::"payment.send", resource)
unless {
  context.attributes has pay_to &&
  ["0x0000000000000000000000000000000000000000"].contains(context.attributes.pay_to)
};

// No single payment above 0.50 USDC, approval or not.
@id("payment-over-0.50")
forbid (principal, action == Action::"payment.send", resource)
when { context has amount_micro && context.amount_micro > 500000 };

// At most 1 USDC per agent per 24 hours, approved payments included.
@id("payment-daily-budget")
forbid (principal, action == Action::"payment.send", resource)
when {
  context has amount_micro && context has totals &&
  context.totals.day_amount_micro + context.amount_micro > 1000000
};

// Above 0.10 USDC a person approves the payment first. The approval covers this amount, this
// payee and this resource: a new quote needs a new approval.
@id("payment-over-0.10-needs-finance")
@approval("finance")
@approval_sla_minutes("60")
@approval_message("This payment is above 0.10 USDC.")
forbid (principal, action == Action::"payment.send", resource)
when {
  context has amount_micro && context.amount_micro > 100000 &&
  !(context.approved && context has approval_group && context.approval_group == "finance")
};

@id("payment-allowed")
permit (principal, action == Action::"payment.send", resource);
