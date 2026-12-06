// Segregation of duties: the person an agent acts for may not release credit
// if they are in sales (they would be approving their own deals).

@id("sod-sales-cannot-release-credit")
forbid (
  principal,
  action == Action::"sales_order.release_credit_block",
  resource
)
when {
  context has on_behalf_of && context.on_behalf_of.roles.contains("sales_rep")
};

// Four eyes: nobody approves their own request.

@id("four-eyes-no-self-approval")
forbid (principal, action, resource)
when {
  context.approved && context has approver && context has on_behalf_of &&
  context.approver == context.on_behalf_of.id
};
