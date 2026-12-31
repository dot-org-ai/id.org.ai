// Separate private Test build. Bind only to an isolated object namespace,
// a trusted current assignment service and dedicated Test credentials.
import { WorkerEntrypoint } from 'cloudflare:workers'
import { privateLogin, type TestLoginApproval } from './private-login'
import type { Env } from './types'
export { IdentityDO } from '../src/server/do/Identity'

export interface PrivateBindings {
  TEST_IDENTITY: DurableObjectNamespace
  TEST_APPROVAL: { current(): Promise<TestLoginApproval | null> }
  TEST_WORKOS_CLIENT_ID: string
  TEST_WORKOS_API_KEY: string
}

function issuer(env: PrivateBindings) {
  // Session primitives use only IDENTITY and the explicit Test signing
  // manager. No shared production binding, signing key or secret is copied.
  const isolated = { IDENTITY: env.TEST_IDENTITY } as Env
  return privateLogin(isolated, () => env.TEST_APPROVAL.current(), {
    testClientId: env.TEST_WORKOS_CLIENT_ID, testApiKey: env.TEST_WORKOS_API_KEY,
  })
}

export default {
  fetch(request: Request, env: PrivateBindings) {
    return issuer(env).fetch(request)
  },
}

export class AuthService extends WorkerEntrypoint<PrivateBindings> {
  verifyToken(token: string) {
    return issuer(this.env).verifyToken(token)
  }
}
