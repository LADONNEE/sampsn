# Cloud spend example

Mappings that put a cloud CLI MCP server behind SAMPSN, for the starter rules in
`policies/starter/cloud.cedar`. Full description: [docs/cloud-spend.md](../../docs/cloud-spend.md).

- `aws.json`: `call_aws` and `suggest_aws_commands` of the AWS API MCP server
  (awslabs/mcp, `aws-api-mcp-server`), with six EC2 prices.
- `gcloud.json`: `run_gcloud_command` of Google's gcloud MCP server (googleapis/gcloud-mcp). It
  has no prices: until you add yours, every launch it can price needs approval.

The six EC2 prices in `aws.json` are on-demand Linux prices for us-east-1, as shown by
instances.vantage.sh on 2026-12-16. Replace them with what you pay, in the most expensive region
you allow.

Try it without a cloud account:

```
PDP_POLICY_DIR=policies/starter PDP_MAPPING=examples/cloud/aws.json cargo run --release -p action-firewall-pdp
curl -s localhost:8181/v0/mcp/check -H 'x-agent-id: ops' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"call_aws",
       "arguments":{"cli_command":"aws ec2 run-instances --image-id ami-1 --instance-type g5.xlarge --count 6 --region us-east-1"}}}'
```

The answer is `require_approval` by `platform` with reason `cloud-over-5-per-hour-needs-platform`:
six g5.xlarge cost 6.036 USD an hour. With `--count 1` it is allowed.
