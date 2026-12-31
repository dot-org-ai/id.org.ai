# Isolated Test sign-in

[privateLogin](private-login.ts) provides a private `fetch` handler and the `verifyToken` method of a private AuthService. The production Worker imports neither this module nor the [Test AuthRPC](../workers/auth/private.ts). There is no route, default approval, production key fallback or deployment configuration.

## Before connecting a host

1. Obtain a single access-restricted HTTPS Test host and a distinct Test issuer. Verify the exact issuer `/api/callback` registration with the Test WorkOS client before connecting it. Supply the matching Test client ID and dedicated Test secret from trusted configuration. The module accepts only a Test-prefixed key. A prefix alone cannot prove provider registration.
2. Assign a private IdentityDO namespace with no production consumers. Its `private-login` shard must already hold the protected Test signing key set at `private-test-signing-keys`, in the format used by SigningKeyManager. The handler refuses to create or replace keys. Protect the current assignment lookup and include the verified account, tenant, namespace and connection revision in its binding. Short approvals cap access. A new assignment or approval requires a fresh login.
3. Use separate reviewed Test entrypoints. Connect the returned `fetch` function only to the exact private HTTP paths below, with the original URL intact. Expose `verifyToken` as a private AuthService RPC and bind only that service to the Test AuthRPC's OAUTH. Keep all public routes and the production AuthRPC unchanged. Service deployment and wiring remain separate work.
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
pnpm typecheck
```
