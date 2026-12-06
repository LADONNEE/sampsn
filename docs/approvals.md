# Approvals: single use and company sign-in

## Each approval works once

When an approved request comes back to the engine with its approval token and the policies allow
it, the engine **redeems** the approval at the approvals service before answering `allow`. The
service marks it `used`; any later attempt with the same approval is denied with
`approval-already-used`, on every engine replica. If the approvals service cannot be reached at
that moment, the engine denies (`approval-service-unavailable`): it fails closed.

The token is still bound to the exact action (agent, user, system, object, amount, attributes), so
it also cannot be stretched to a different action. If the action then fails in the target system,
the approval is spent and a new one is needed.

| Where | Setting |
|---|---|
| Helm | on automatically when `approvals.enabled` (secret key `approvals-redeem-token`, generated once) |
| Engine | `PDP_APPROVALS_URL` (approvals service base URL), `PDP_APPROVALS_REDEEM_TOKEN` |
| Approvals service | `APPROVALS_REDEEM_TOKEN` (same value) |

Without these settings, tokens stay reusable until they expire (24 h by default) and the engine
logs a warning at start.

## Company sign-in for approvers (OpenID Connect, Enterprise)

Approvers sign in to the inbox with their company account instead of a shared token. The service
uses the standard authorization code flow with PKCE, checks the ID token's signature, issuer,
audience, expiry and nonce, and keeps an 8-hour session in a signed, HttpOnly, SameSite cookie.
Approve and reject requests from the browser are also checked against cross-site requests.

Two things decide who may approve:

- **Groups:** values of the ID token's `groups` claim mapped to approver groups (`groupMap`).
- **Direct list:** user id to approver groups (`approvers`), for providers without a groups claim.

The **approver id** is the `userClaim` (default `email`). Use the same identifier that connectors
send as `on_behalf_of`, so the four-eyes rule (no approving your own request) works.

Once sign-in is on, the old approver tokens are refused unless `allowBearerTokens: true`.

Register the inbox as a web application at the identity provider with redirect URI
`<approvals.publicUrl>/auth/callback`, then:

```yaml
approvals:
  publicUrl: https://approvals.acme.com      # where people open the inbox (behind your ingress / TLS)
  oidc:
    enabled: true
    issuer: ...
    clientId: ...
    groupMap: { ... }
secrets:
  oidcClientSecret: ...                       # or key oidc-client-secret in existingSecret
```

### Microsoft Entra ID

- App registration, platform **Web**, redirect URI as above; create a client secret.
- Token configuration: **Add groups claim** (security groups). Entra sends group **object IDs**.
- `issuer: https://login.microsoftonline.com/<tenant id>/v2.0`
- `userClaim: preferred_username` (the UPN) if `email` is not populated in your tenant.
- `groupMap: { "<object id of the Credit Management group>": credit-management }`

Users in more than 200 groups get a "groups overage" instead of the list; assign the relevant
groups to the application ("groups assigned to the application") to avoid it.

### Okta

- Applications, **OIDC Web Application**, sign-in redirect URI as above.
- Authorization server (e.g. `default`): add a `groups` claim to the ID token with a filter such
  as "starts with Approvers-".
- `issuer: https://<your okta domain>/oauth2/default`
- `groupMap: { "Approvers-Credit": credit-management }`

### Google Workspace

- Google Cloud console, OAuth client of type **Web application**, redirect URI as above.
- Google ID tokens carry no groups, so list approvers directly:
- `issuer: https://accounts.google.com`
- `approvers: { "anna@acme.com": [credit-management] }`

### How it is tested

Against a local mock OpenID provider: the full redirect flow with PKCE, four-eyes with signed-in
users (the requester cannot approve), group mapping and the direct list, CSRF guards, ID tokens for
another application or with a replayed nonce refused, forged session cookies ignored, old tokens
refused once sign-in is on. No real Entra ID, Okta or Google tenant has been used yet.
