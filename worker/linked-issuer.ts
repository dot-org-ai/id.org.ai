// Unmounted Test issuer for trusted service-bound ingress. Sign-in has no
// host registry, business tenant or operation grant dependency.
import { WorkerEntrypoint } from 'cloudflare:workers'
import { linkedLogin, type LinkedApproval } from './private-login'
import { linkedURL, authenticate, denied } from './linked-request'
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

async function serve(request: Request, env: Bindings) {
  if (!linkedURL(request)) return closed()
  try { return await env.TEST_IDENTITY.getByName(ownerName).handle(request) } catch { return closed() }
}

async function verify(request: Request, env: Bindings) {
  if (!linkedURL(request)) return invalid()
  return env.TEST_IDENTITY.getByName(ownerName).verifyRequest(request)
}

export class AuthService extends WorkerEntrypoint<Bindings> {
  fetch(request: Request) { return serve(request, this.env) }

  async verifyRequest(request: Request, ...extra: unknown[]) {
    if (extra.length) return invalid()
    return verify(request, this.env)
  }
}
// One private service can expose both AUTH (default) and OAUTH (named).
// Both paths pass the original request through the same live verifier.
export default class LinkedIssuer extends WorkerEntrypoint<Bindings> {
  fetch(request: Request) { return serve(request, this.env) }
  async authenticateRequest(request: Request, ...extra: unknown[]) {
    if (extra.length) return denied()
    return authenticate(request, input => verify(input, this.env))
  }
}
