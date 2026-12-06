// Salesforce starter pack: discounts and closing deals.
// The connector adds context.attributes: owner, account, stage, current_discount_bp,
// and for discounts discount_bp (basis points: 2500 = 25%).

@id("discount-over-40-denied")
forbid (principal, action == Action::"opportunity.apply_discount", resource)
when { context.attributes has discount_bp && context.attributes.discount_bp > 4000 };

@id("discount-over-20-needs-sales-management")
@approval("sales-management")
@approval_sla_minutes("480")
@approval_message("Discounts above 20% need a sales manager.")
forbid (principal, action == Action::"opportunity.apply_discount", resource)
when {
  context.attributes has discount_bp && context.attributes.discount_bp > 2000 &&
  !(context.approved && context has approval_group && context.approval_group == "sales-management")
};

@id("discount-allowed")
@obligation("attach_change_id")
permit (principal, action == Action::"opportunity.apply_discount", resource);

// Only the deal owner (through their agent) may close it.
@id("close-won-owner-only")
forbid (principal, action == Action::"opportunity.close_won", resource)
when {
  !(context has on_behalf_of && context.attributes has owner &&
    context.on_behalf_of.id == context.attributes.owner)
};

@id("close-won-allowed")
@obligation("attach_change_id")
permit (principal, action == Action::"opportunity.close_won", resource);
