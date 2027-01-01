# Roadmap

Let people and agents prove who they are and whom they represent across applications.

[Overview](README.md) · [Orchestrator brief](DEV.md)

## Withdraw a delegation

A person gives an agent read access to a report in one application. A second application holds an independent grant. Use test identities for both.

- [ ] [Delegation](test/oauth-delegation.test.ts) Verify the intended issuer, client, audience and read scope. Refuse a write or a request for another resource.
- [ ] [Grants](worker/routes/grants.ts) Withdraw the first grant. Confirm the next online check rejects the same token, refreshing fails and the second application retains its own access.
- [ ] [Clients](worker/routes/grants.ts) Check an offline verifier separately. A locally verified access JWT can remain valid until expiry. Record that window and use a current grant check for actions that require immediate withdrawal.
- [ ] [Sessions](test/session-revocation.test.ts) Confirm that signing out closes that session while a second session for the same person still works.

## Evidence before changing clients

Run the [CI checks](.github/workflows/ci.yml) and record the client versions, verification method and expected allow or deny result for each case. Exclude tokens, secrets and identifying records. Test the previous client against the change and confirm that rollback preserves revocations. Document which checks use simulated providers and which have independent confirmation.

Keep deployments and changes to live sign-in separately authorized.
