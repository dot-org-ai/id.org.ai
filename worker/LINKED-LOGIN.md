# Test sign-in on linked domains

Only a trusted ingress Worker may hold the [linked verifier](../workers/auth/linked.ts) and [issuer](linked-issuer.ts) bindings. Any HTTPS domain or subdomain routed to that ingress can use the same sign-in. The issuer keeps no list of application domains. Authentication gives no tenant, order or operation permission.

| Caller | Binding | Target |
| --- | --- | --- |
| Ingress | `AUTH` | Issuer default `authenticateRequest(request)` |
| Ingress | `OAUTH` | Same issuer's named `AuthService.fetch(request)` |
| Issuer | `TEST_APPROVAL` | Private `TestApproval.current()` |
| Issuer | `TEST_IDENTITY` | Own isolated SQLite `TestIdentityDO` |

Bind both names to one reviewed Test service. The caller uses `AUTH.authenticateRequest(request)` on protected requests and `OAUTH.fetch(request)` on the narrow browser routes. Both use the same issuer and live session owner. An existing binding name does not demonstrate that its deployed version supports this API. Inspect versions and consumers before any change.

A split deployment can instead bind `AUTH` to the separate verifier's default or named `AuthRPC`. That verifier calls the issuer's named `OAUTH.verifyRequest(request)`. An older Test caller may use the issuer default HTTP binding `AUTH_HTTP.fetch(request)` for the same browser routes. None of these entrypoints accepts an unbound token.

## Trust boundary

Forward the actual incoming Request, including its URL, Host, headers and Cloudflare context. The verifier passes that Request directly to the issuer. No RPC accepts a domain argument, token string or serialized request. Allow only the intended ingress and verifier as consumers. Do not hand bindings to arbitrary tenant code or expose a public RPC proxy. A Worker with a binding can construct a new Request with plausible metadata. A client header, IP address or `cf` property cannot establish that the correct Worker called.

Keep the original application request for business processing. Where a body is needed twice, bound its size and clone the native Request before forwarding it. The verifier consumes no body. Both bindings require canonical HTTPS, a matching Host with no extra port, and unambiguous credentials. Never use forwarded host headers as redirect instructions. Suppress request, response, credential and profile logs at every hop.

Use a new random UUID `generation` for each service approval. The policy owner must permanently retire it on withdrawal and issue a different UUID on reinstatement, even with identical dates. Use a short fixed epoch-millisecond `validUntil`. The [contract](private-login.ts) also requires `environment` and `providerEnvironment` both equal to `test`, `privateIngress` true, one HTTPS `issuer`, its exact `registeredCallback` ending in `/api/callback` and the dedicated Test WorkOS `clientId`. It accepts no buyer host, organization, tenant or business fields. Absent or withdrawn approval disables login and verification. Only the issuer needs the matching trusted `TEST_WORKOS_CLIENT_ID` and `TEST_WORKOS_API_KEY`. Never add either to staging.

## Flow

1. On any linked domain, forward exact GET `/auth` or `/login` to the issuer HTTP binding. The server records the actual initiating origin with a short one-use state and a browser marker. It returns the host-only `__Host-id-test` cookie and redirects to WorkOS. No client return URL is accepted.
2. Only the registered issuer handles GET `/api/callback`. It consumes state before the WorkOS exchange. The issuer redirects to the recorded origin's `/callback` with a short one-use ticket. Never reconstruct the originating host from a provider response.
3. The linked host forwards the original callback. The issuer checks the host and browser before issuing a Secure, HttpOnly, SameSite=Lax, path-rooted `__Host-auth` cookie and returning to that host's `/account`. Neither cookie has a Domain attribute.
4. For protected operations call `AUTH.authenticateRequest(request)`. The issuer checks the signed service generation, exact origin, session class, expiration and live revocable record. Successful RPC returns only the WorkOS user ID and optional organization ID. A missing organization does not block sign-in. Never treat this result as proof of workspace or order access. Keep `/api/session` private or filter its response at ingress.
5. Forward same-origin POST `/logout`. The issuer confirms durable revocation before clearing the cookie. Failed sign-out requires reconciliation. No shared cache or production identity services are used.

## Disconnected check and staging

Use Node 22 and frozen dependencies from a clean checkout. The staging command with `--single` generates only the private linked issuer. Omit that flag to stage the additional verifier. It requires a separately supplied private service policy. The test intercepts the provider, simulates Cloudflare edge metadata and uses the same bindings for multiple unrelated hosts and deep subdomains. It makes no assertion about live DNS, ownership or provider configuration.

```sh
node scripts/linked-test.mjs "$REVIEWED_SHA" "$FRESH_SUFFIX_12_HEX" "$NEW_ABSOLUTE_DIRECTORY" --single
"$HOME/.local/bin/wrangler-lock" -- node test/linked-services.mjs "$NEW_ABSOLUTE_DIRECTORY"
```

This is a separate Test install. Preserve existing Test services and their pinned recheck. Use only fresh isolated names after consumer and collision checks. Follow the [one-time signer setup](PRIVATE-LOGIN.md#initialize-and-recover) for the new namespace. Do not import old keys, tickets or sessions. Outstanding old tickets lack the new origin binding and must expire or be abandoned. To disable sign-in, withdraw the service generation and detach ingress. Preserve the isolated namespace for reconciliation.

The Test implementation uses a single object and a best-effort limit of 64 concurrent pending records per type. Production capacity and retention remain untested. Before opening a deployment, verify ingress rate limits, scheduled cleanup, operator recovery, and isolation of the provider registration and service consumers. No public route, domain, policy writer or live credential is installed here.
