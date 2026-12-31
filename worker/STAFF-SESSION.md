# Existing staff sessions on a trusted preview ingress

[StaffAuthService](index.ts) adds an opt-in, session-only service entrypoint to the existing identity Worker. No HTTP route, callback, new login, production configuration or storage migration is installed. Existing default HTTP, AuthService, AuthRPC and AuthIdentity consumers keep their existing contracts. This path checks an existing signed-in browser on its own trusted HTTPS host. Use the separate isolated issuer for testing provider exchanges, callback handling and logout.

## Read boundary

A trusted first-party Worker passes its original native Request directly to `verifyPreviewSession(request)`. Accept only an exact GET on `/__platform/test/<slug>` with a matching Host, browser fetch metadata for a same-origin application fetch, and no credentials in query parameters, redirects, authorization headers or client-selected identity. An Origin or Referer, when present, must match. Require a host for which the issuer sets host-only session cookies. The verifier accepts the existing canonical `auth` cookie or its complete chunk set. It checks the current issuer keys, signature, session audience, time limits, session class, durable browser session record and account freeze state. Missing state denies access without bootstrap, provider calls or session creation. An older session without the current audience or session identifier is ineligible.

The result is null on denial. A success contains only `{subject, validUntil}`. The subject is `staff:` plus the lowercase SHA-256 digest of UTF-8 `JSON.stringify(['id.org.ai/preview/v1', origin, sub])` using the verified issuer subject and canonical request origin. The deadline is epoch milliseconds. Neither this digest nor browser metadata proves an operator role. Keep this result and client credentials inside the trusted ingress. Verify a current independent staff assignment and a separate short preview lease before and after a fixed read. Never use token roles, a user-provided selector, a Snippet header or a previous positive answer.

The existing session is a bearer credential. The JWT has no cryptographic origin binding. Same-origin checks help prevent browser cross-site use. They do not defeat stolen credentials or an untrusted script running on the privileged origin. Restrict this capability to a controlled first-party host without tenant content, untrusted scripts, shared cookies, active untrusted service workers or permissive CORS. The operator lease specifies that exact host. Ordinary sign-in on arbitrary linked hosts has no new registration requirement.

## Activation and rollback

1. Verify the exact active candidate artifact and consumer inventory privately. Only the trusted gateway may hold a binding to this named entrypoint. Cloudflare binding isolation is the caller boundary. A Worker can construct a Request, so never expose a forwarding endpoint, tenant binding, development proxy or user-selectable RPC target.
2. On a dedicated gateway the two identity bindings can be AUTH on the same service's default export and OAUTH on `StaffAuthService`. On a gateway already using a broader OAUTH contract, **preserve it** and use a private `STAFF_SESSION` alias on the same service for this method. No additional identity Worker is required. Never repoint a consumer that expects a login, token verification or issuance method at this narrow entrypoint.
3. Keep the preview closed until the independent staff, lease, routing and private Test reader checks are verified. Use an existing authorized staff session only. Do not copy browser cookies into tests or logs.
4. Withdraw the lease and verify denial. Remove the staff assignment, detach the private binding and restore the prior reviewed gateway and issuer versions if needed. Preserve identity storage and existing consumer bindings. No issuer credentials or provider settings change.

## Offline regression

From the owning checkout with dependencies installed, use the shared lock for the disconnected Workers suite.

```sh
pnpm typecheck
"$HOME/.local/bin/wrangler-lock" -- pnpm exec vitest run test/preview-session.test.ts test/session-cookie-scope.test.ts test/session-revocation.test.ts test/token-class.test.ts
```
