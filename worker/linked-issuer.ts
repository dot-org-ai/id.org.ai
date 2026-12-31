// Unmounted Test issuer for trusted service-bound ingress. Sign-in has no
// host registry, business tenant or operation grant dependency.
import { WorkerEntrypoint } from 'cloudflare:workers'
import { linkedLogin, type LinkedApproval } from './private-login'
import { linkedURL } from './linked-request'
import { localIdentity, ownerName, TestSigningOwner } from './private-signer'
export { IdentitySetup } from './private-signer'

interface Bindings {
  TEST_IDENTITY: DurableObjectNamespace<TestIdentityDO>
  TEST_APPROVAL: { current(): Promise<LinkedApproval | null> }
  TEST_WORKOS_CLIENT_ID: string
  TEST_WORKOS_API_KEY: string
}

const closed = () => new Response(null, { status: 403, headers: { 'cache-control': 'private, no-store' } })
const invalid = () => ({ valid: false } as const)

export class TestIdentityDO extends TestSigningOwner<Bindings> {
  async #login(request: Request) {
    const { TEST_APPROVAL, TEST_WORKOS_CLIENT_ID: testClientId, TEST_WORKOS_API_KEY: testApiKey } = this.env
    if (!linkedURL(request) || !TEST_APPROVAL || !testClientId || !testApiKey || !(await this.status()).ready)
      throw Error('Private Test identity unavailable')
    return linkedLogin(localIdentity(this.ctx), () => TEST_APPROVAL.current(), { testClientId, testApiKey }, request)
  }
  async handle(request: Request, ...extra: unknown[]) {
    if (extra.length) return closed()
    try { return await (await this.#login(request)).fetch(request) } catch { return closed() }
  }
  async verifyRequest(request: Request, ...extra: unknown[]) {
    if (extra.length) return invalid()
    try { return await (await this.#login(request)).verifyRequest() } catch { return invalid() }
  }
}

export class AuthService extends WorkerEntrypoint<Bindings> {
  async verifyRequest(request: Request, ...extra: unknown[]) {
    if (extra.length || !linkedURL(request)) return invalid()
    return this.env.TEST_IDENTITY.getByName(ownerName).verifyRequest(request)
  }
}
export default {
  async fetch(request: Request, env: Bindings) {
    if (!linkedURL(request)) return closed()
    try { return await env.TEST_IDENTITY.getByName(ownerName).handle(request) } catch { return closed() }
  },
}
