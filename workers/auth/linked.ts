// Separate private Test entrypoint. The actual incoming Request, including
// Cloudflare metadata, is the only accepted input. No token-only fallback.
import { WorkerEntrypoint } from 'cloudflare:workers'
import { authenticate, denied, type Verify } from '../../worker/linked-request'

interface Bindings { OAUTH: { verifyRequest(request: Request): Promise<Verify> } }
export class AuthRPC extends WorkerEntrypoint<Bindings> {
  fetch() { return new Response(null, { status: 404 }) }

  async authenticateRequest(request: Request, ...extra: unknown[]) {
    if (extra.length) return denied()
    return authenticate(request, input => this.env.OAUTH.verifyRequest(input))
  }
}
// The same narrow RPC is available through a default service binding.
export default AuthRPC
