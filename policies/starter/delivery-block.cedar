// SAP O2C starter pack: removing a delivery block. No amount limit; the reason rule is in universal.cedar.

@id("delivery-unblock-allowed")
@obligation("attach_change_id")
permit (
  principal,
  action == Action::"sales_order.remove_delivery_block",
  resource
);
