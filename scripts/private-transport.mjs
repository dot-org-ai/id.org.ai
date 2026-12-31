import { stage, suffix, worker } from './stage-private.mjs'

const issuer = 'id-test-oauth-' + suffix
const stages = [
  ['oauth', 'worker/private-transport.ts', ['AuthService','default'], { ...worker, name: issuer }],
  ['auth', 'workers/auth/private.ts', ['AuthRPC','default'], { ...worker, name: 'id-test-auth-' + suffix,
    services: [{ binding: 'OAUTH', service: issuer, entrypoint: 'AuthService' }] }],
]

await stage(stages)
