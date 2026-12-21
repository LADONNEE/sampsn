// SAP O2C starter pack: releasing a credit block on a sales order.
//
// The PDP maps every ActionRequest to Cedar as:
//   principal = Agent::"<actor.agent.id>"
//   action    = Action::"<action.name>"
//   resource  = Resource::"<system>/<type>/<id>"
//   context   = { verb, action, tool?, system, resource_type, resource_id?,
//                 amount? (whole units), amount_minor? (x 100), amount_micro? (x 1,000,000),
//                 currency?, justification?,
//                 approved, approver?, approval_group?  (only from a verified approval token)
//                 agent: {id, model?}, on_behalf_of?: {id, roles, department?},
//                 attributes: {...}, environment?,
//                 totals?: {hour_count, day_count, hour_amount, day_amount,     (writes only: what this
//                           hour_amount_minor, day_amount_minor,                agent already did with this action
//                           hour_amount_micro, day_amount_micro} }
//                                                                               in the last hour / 24 h)
//
// A forbid with @approval("group") means "needs approval", not "deny".

@id("credit-release-needs-amount")
forbid (
  principal,
  action == Action::"sales_order.release_credit_block",
  resource
)
unless { context has amount && context has currency };

@id("credit-release-over-50k")
@approval("credit-management")
@approval_sla_minutes("240")
@approval_message("Credit release above EUR 50,000 needs a credit manager.")
forbid (
  principal,
  action == Action::"sales_order.release_credit_block",
  resource
)
when {
  context has amount && context has currency &&
  context.currency == "EUR" && context.amount > 50000 &&
  !(context.approved && context has approval_group && context.approval_group == "credit-management")
};

@id("credit-release-daily-limit")
@approval("credit-management")
@approval_sla_minutes("240")
@approval_message("This agent has released more than EUR 500,000 of credit in the last 24 hours; a credit manager must confirm.")
forbid (
  principal,
  action == Action::"sales_order.release_credit_block",
  resource
)
when {
  context has amount && context has currency && context has totals &&
  context.currency == "EUR" && context.totals.day_amount + context.amount > 500000 &&
  !(context.approved && context has approval_group && context.approval_group == "credit-management")
};

// The limits above are in EUR. A release in any other currency is not compared with them, so a
// credit manager decides. EDIT: add the currencies you trade in, each with its own limits above.
@id("credit-release-other-currency")
@approval("credit-management")
@approval_sla_minutes("240")
@approval_message("Credit release in a currency other than EUR: the limits are set in EUR, so a credit manager decides.")
forbid (
  principal,
  action == Action::"sales_order.release_credit_block",
  resource
)
when {
  context has amount && context has currency && !["EUR"].contains(context.currency) &&
  !(context.approved && context has approval_group && context.approval_group == "credit-management")
};

@id("credit-release-allowed")
@obligation("attach_change_id")
permit (
  principal,
  action == Action::"sales_order.release_credit_block",
  resource
);
