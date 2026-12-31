import { WorkerEntrypoint } from 'cloudflare:workers'
import { localIdentity, ownerName, TestSigningOwner, closed, invalid } from './private-signer'
export { IdentitySetup } from './private-signer'
import { privateLogin } from './private-login'
import type { PrivateBindings } from './private-issuer'

interface Bindings extends Omit<Partial<PrivateBindings>, 'TEST_IDENTITY'> {
  TEST_IDENTITY: DurableObjectNamespace<TestIdentityDO>
}

export class TestIdentityDO extends TestSigningOwner<Bindings> {
  async #login() {
    const approval = this.env.TEST_APPROVAL
    const testClientId = this.env.TEST_WORKOS_CLIENT_ID
    const testApiKey = this.env.TEST_WORKOS_API_KEY
    if (!approval || !testClientId || !testApiKey || !(await this.status()).ready) throw invalid()
    return privateLogin(localIdentity(this.ctx), () => approval.current(), { testClientId, testApiKey })
  }

  async handle(request: Request) {
    try { return await (await this.#login()).fetch(request) } catch { return closed() }
  }

  async verify(token: string) {
    try { return await (await this.#login()).verifyToken(token) } catch { return { valid: false } }
  }
}

function owner(env: Bindings) {
  return env.TEST_IDENTITY.getByName(ownerName)
}

export class AuthService extends WorkerEntrypoint<Bindings> {
  async verifyToken(token: string) {
    try { return await owner(this.env).verify(token) } catch { return { valid: false } }
  }
}

export default {
  async fetch(request: Request, env: Bindings) {
    try { return await owner(env).handle(request) } catch { return closed() }
  },
}
