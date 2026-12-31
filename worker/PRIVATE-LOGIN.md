# Isolated Test sign-in

[privateLogin](private-login.ts) provides a private `fetch` handler and the `verifyToken` method of a private AuthService. The production Worker imports neither this module nor the [Test AuthRPC](../workers/auth/private.ts). There is no route, default approval, production key fallback or deployment configuration.

## Before connecting a host

1. Obtain a single access-restricted HTTPS Test host and a distinct Test issuer. Verify the exact issuer `/api/callback` registration with the Test WorkOS client before connecting it. Supply the matching Test client ID and dedicated Test secret from trusted configuration. The module accepts only a Test-prefixed key. A prefix alone cannot prove provider registration.
2. Assign a private IdentityDO namespace with no production consumers. Its `private-login` shard must already hold the protected Test signing key set at `private-test-signing-keys`, in the format used by SigningKeyManager. The handler refuses to create or replace keys. Protect the current assignment lookup and include the verified account, tenant, namespace and connection revision in its binding. Short approvals cap access. A new assignment or approval requires a fresh login.
3. Use the separate [issuer](private-issuer.ts) and [verifier](../workers/auth/private.ts) entrypoints below. Preserve the exact URL on private HTTP requests. Keep all public routes and the production AuthRPC unchanged.
4. The receiving application owns the verified callback-to-session record. After successful redemption, bind the canonical credential digest to the exact current assignment, subject, organization and authorized account. Consult the issuer's live session endpoint on protected reads. Do not use a successful login as a grant. Check current operation permissions separately. Remove local state on logout, expiry or reassignment.
5. Rate-limit admissions at private ingress and arrange scheduled cleanup before hosting. Each login or return admission examines up to 65 existing records of that kind and removes expired entries. The threshold of 64 active entries is best effort because listing and insertion are separate calls. Unused records can persist without later traffic. All expiries are checked when consuming records.

## Request sequence

- The exact host's `GET /login` sets a five-minute host-only browser marker and redirects to WorkOS. Only the registered issuer receives `GET /api/callback`. A single-use state and exact Test organization are required. An organization selection challenge is denied.
- The issuer returns a one-use ticket to the initiating host's `GET /callback`. The same browser marker, live assignment and ticket deadline are checked before minting a host-only session. Tickets expire within a minute. The host continues to `/account`.
- The exact host's `GET /api/session` and Test AuthRPC check the same signed session against IdentityDO. A session lasts at most 15 minutes. Same-origin `POST /logout` requires an explicit revoked record before returning success. The caller must treat failed logout as uncertain.
- To disable the Test, withdraw approval and deny ingress. Preserve the isolated state for reconciliation and verify previous sessions fail. No production migration or rollback is required.

## Verification

Use Node 22 with the frozen workspace dependencies. The Worker tests mock WorkOS HTTP and exercise the real code exchange, signing, session store and RPC. No browser or live provider is needed.

```sh
"$HOME/.local/bin/wrangler-lock" -- pnpm exec vitest run test/private-login.test.ts test/login-state-binding.test.ts test/session-cookie-scope.test.ts test/session-revocation.test.ts
"$HOME/.local/bin/wrangler-lock" -- node test/private-services.mjs
pnpm typecheck
```

## Service plan

The repository's normal Worker configs target shared services. Use fresh private names and a separate Test account or isolated Test resources after checking existing bindings. Never inherit the production configuration, normal Worker names or existing object migrations.

| Caller | Local binding | Isolated service | Method |
| --- | --- | --- | --- |
| Private application | `AUTH` | `workers/auth/private.ts` named `AuthRPC` | `authenticate(null, cookie)` |
| Private application | `AUTH_HTTP` | `worker/private-issuer.ts` default | `fetch(request)` |
| Test AuthRPC | `OAUTH` | Same isolated issuer, named `AuthService` | `verifyToken(token)` |
| Test issuer | `TEST_APPROVAL` | Trusted current Test registry RPC | `current()` returns an approved assignment or null |
| Test issuer | `TEST_IDENTITY` | New isolated `IdentityDO` namespace | Session records, one-use returns and Test key storage |

The full issuer requires `TEST_WORKOS_CLIENT_ID` and `TEST_WORKOS_API_KEY`. The Test verifier has no HTTP API and needs only the OAUTH service binding. The issuer checks approval before and after remote operations. Withdrawing approval disables access even to a previously issued session. Keep both Workers private with preview URLs and workers.dev disabled. Review distribution of code, ownership of the registry and access controls on the HTTPS gateway before connecting approved Test hosts.

### First verify transport without user state

[The staging script](../scripts/private-transport.mjs) creates a closed pair from a clean checkout. The issuer exports only its HTTP and RPC handlers. It has no credentials, private keys, provider, registry, object classes or storage bindings. The verifier has only the isolated OAUTH service. No custom domain, route, tail consumer or telemetry is configured. Use a fresh randomly selected suffix after checking for name collisions.

```sh
node scripts/private-transport.mjs "$REVIEWED_SHA" "$SUFFIX_12_HEX" "$NEW_ABSOLUTE_DIRECTORY"
"$HOME/.local/bin/wrangler-lock" -- node test/private-services.mjs "$NEW_ABSOLUTE_DIRECTORY"
```

The local test exercises the closed bundles and a separate full sign-in with a simulated provider and disposable Test state. No command here deploys either service.

For an authorized remote rehearsal, stage the issuer first, then the verifier. Inspect both immutable versions, absence of public exposure, and the exact OAUTH binding before connecting a loopback development client. Use remote service bindings to those versions' private service names only. Do not forward real cookies, tokens or identity hints. Check the following fixed denials.

- The default issuer returns 403 for GET `/login` and `/api/session`. Verifier HTTP returns 404.
- Direct issuer RPC `verifyToken('test.test.test')` returns `valid: false`.
- The verifier's `authenticate(null, 'auth=test.test.test')` returns 401 with `Invalid token` after issuer denial. A missing or failed OAUTH RPC returns 503 with `Private issuer unavailable`. An exception or an absent development proxy is a transport failure.

Stop the client and verify the versions, current consumers and absence of new bindings before retiring those two temporary Workers, verifier first. A closed pair cannot accept a login. Provision a separate full Test pair only after the prerequisites above, and verify the single-use return, wrong browser, changed assignment, expired authority, exact organization and confirmed sign-out on that pair. Keep activation and operator approval separate from the transport result.
