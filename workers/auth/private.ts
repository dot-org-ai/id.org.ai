// Private Test build only. Use the existing AuthRPC cookie handling with
// exactly one private issuer. Never consult shared caches or public JWKS.
import { AuthRPC as Base, type AuthResult } from './index'

export class AuthRPC extends Base {
  override async getOrganization() { return null }
  override async invalidate() { return false }

  override async verifyToken(token: string) {
    try {
      if (this.env.OAUTH) return await this.env.OAUTH.verifyToken(token)
    } catch { /* fail closed */ }
    return { valid: false, error: 'Private issuer unavailable' }
  }

  override async authenticate(authorization?: string | null, cookie?: string | null): Promise<AuthResult> {
    if (authorization != null || !cookie || !/^auth=[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+$/.test(cookie))
      return { ok: false, status: 401, error: 'Private session required' }
    const result = await super.authenticate(null, cookie)
    if (!result.ok && result.error === 'Private issuer unavailable') return { ...result, status: 503 }
    return result
  }
}

// No HTTP verification or management endpoints in this build.
export default { fetch: () => new Response(null, { status: 404 }) }
