// Separate private Test entrypoint. The actual incoming Request, including
// Cloudflare metadata, is the only accepted input. No token-only fallback.
import { WorkerEntrypoint } from 'cloudflare:workers'
import { linkedURL } from '../../worker/linked-request'

type User = { id: string; organizationId?: string }
type Verify = { valid: true; user: User } | { valid: false }
interface Bindings { OAUTH: { verifyRequest(request: Request): Promise<Verify> } }
const denied = () => ({ ok: false, status: 401, error: 'Invalid session' } as const)

export class AuthRPC extends WorkerEntrypoint<Bindings> {
  async authenticateRequest(request: Request, ...extra: unknown[]) {
    if (extra.length || !linkedURL(request)) return denied()
    try {
      const result = await this.env.OAUTH.verifyRequest(request)
      if (!result.valid) return denied()
      const { id, organizationId } = result.user
      if (typeof id !== 'string' || !/^user_[a-zA-Z0-9_-]+$/.test(id) ||
          (organizationId !== undefined && (typeof organizationId !== 'string' || !/^org_[a-zA-Z0-9_-]+$/.test(organizationId)))) return denied()
      return { ok: true, user: { id, ...(organizationId ? { organizationId } : {}) } } as const
    } catch {
      return { ok: false, status: 503, error: 'Private issuer unavailable' } as const
    }
  }
}
export default { fetch: () => new Response(null, { status: 404 }) }
