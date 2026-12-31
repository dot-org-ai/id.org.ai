// Only the isolated SQLite namespace, current authority and internal verifier.
// Login remains closed. Do not put approvals, domains, client IDs or secrets
// in this generator or in the staging directory.
import { stage, suffix, worker } from './stage-private.mjs'

const issuer = 'id-persistent-oauth-' + suffix
await stage([
  ['oauth', 'worker/private-persistent.ts', ['AuthService','IdentitySetup','TestIdentityDO','default'], {
    ...worker, name: issuer,
    services: [{ binding: 'TEST_APPROVAL', service: 'id-persistent-authority-' + suffix, entrypoint: 'TestApproval' }],
    durable_objects: { bindings: [{ name: 'TEST_IDENTITY', class_name: 'TestIdentityDO' }] },
    migrations: [{ tag: 'private-test-v1', new_sqlite_classes: ['TestIdentityDO'] }],
  }],
  ['auth', 'workers/auth/private.ts', ['AuthRPC','default'], {
    ...worker, name: 'id-persistent-auth-' + suffix,
    services: [{ binding: 'OAUTH', service: issuer, entrypoint: 'AuthService' }],
  }],
])
