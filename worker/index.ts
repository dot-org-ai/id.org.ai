/**
 * id.org.ai — Agent-First Identity
 *
 * Cloudflare Worker entry point.
 * Routes: id.org.ai, auth.org.ai
 *
 * Every request is authenticated via MCPAuth (three-tier):
 *   L0: No auth — anonymous, read scopes, 30 req/min
 *   L1: ses_* token — session, read+write, 100 req/min
 *   L2+: oai_* key — API key, full scopes, 1000+ req/min
 *
 * Sharding: Each identity gets its own Durable Object instance.
 * The shard key is derived from the request:
 *   - API key (oai_*) → KV lookup: apikey:{key} → identityId
 *   - Session token (ses_*) → KV lookup: session:{token} → identityId
 *   - Claim token (clm_*) → KV lookup: claim:{token} → identityId
 *   - Provision (POST /api/provision) → new UUID (creates new DO)
 *   - Anonymous L0 → no DO needed (schema-only responses)
 *
 * Internal communication: Workers RPC (stub.method()) — no HTTP overhead,
 * no X-Worker-Auth headers, inherently trusted.
 */

import { WorkerEntrypoint } from 'cloudflare:workers'
import { previewSession } from './preview-session'
import { Hono } from 'hono'
import { corsMiddleware, originValidationMiddleware } from './middleware/origin'
import { requestOriginOf } from '../src/sdk/csrf'
import * as jose from 'jose'
import { IdentityDO } from '../src/server/do/Identity'
import type { IdentityStub } from '../src/server/do/Identity'
import type { Env, Variables, AuthRPCResult, AuthUser, VerifyResult } from './types'
import { parseCookieValue } from './utils/cookies'
import { mcpResourceUri } from './utils/mcp-resource'
import { authenticateRequest } from './middleware/auth'
import {
  getStubForIdentity,
  getSigningKeyManager,
  identityStubMiddleware,
  verifySessionJwt,
} from './middleware/tenant'
import { oauthRoutes, getOAuthProvider, createOAuthProvider } from './routes/oauth'
import { grantRoutes } from './routes/grants'
import { SCOPES_SUPPORTED } from '../src/sdk/oauth/delegation'
import { claimRoutes } from './routes/claim'
import { LEGACY_AUTH_ORIGIN, LEGACY_JWKS_URL, LEGACY_WORKOS_BRIDGE_ISSUER } from '../src/sdk/auth'
import type { VerifyTokenResult } from '../src/sdk/auth'
import { isIdOrgAiSessionToken } from '../src/sdk/auth/token-class'
import { authVerifyRoutes, verifyIdentityTokenWithEnv, type VerifyIdentityOptions } from './routes/auth-verify'
import { validateWorkOSApiKey } from '../src/sdk/workos/apikey'
import { configureWorkOSBase, workosUrl } from '../src/sdk/workos/base'
import { errorResponse, ErrorCode, errorMessage } from '../src/sdk/errors'
import { getCachedUser, cacheUser, invalidateCachedToken, isNegativelyCached, cacheNegativeResult } from './utils/cache'
import { checkSessionState, claimsPrivilege, rereadPrivilege, verifySessionCookie, SESSION_CACHE_TTL_SECONDS } from './utils/session'
import { auditRoutes } from './routes/audit'
import { authRoutes } from './routes/auth'
import { magicLinkRoutes, startMagicLink, type MagicLinkResult } from './routes/magic-link'
import { loginEmailRoutes } from './routes/login-email'
import { apiKeyRoutes } from './routes/api-keys'
import { mcpRoutes } from './routes/mcp'
import { workosRoutes } from './routes/workos'
import { githubRoutes } from './routes/github'
import { aapRoutes } from './routes/aap'
import { credentialRoutes } from './routes/credentials'
import { resolveRoutes } from './routes/resolve'
import { dlvpRoutes } from './routes/dlvp'
import { requestIdMiddleware } from './middleware/request-id'
import { htmlErrorsMiddleware } from './middleware/html-errors'
import { staticUiRoutes } from './routes/static-ui'
import { galleryRoutes } from './ui/gallery/routes'

export { IdentityDO }

// ── JWKS Cache ──────────────────────────────────────────────────────────
// Module-level cache for JWKS verifiers (persists across requests within isolate)
// Supports our own JWKS and WorkOS JWKS (which also verifies oauth.do-issued JWTs).

const jwksCache = new Map<string, { verifier: jose.JWTVerifyGetKey; expiry: number }>()

function getJwksVerifier(jwksUri: string): jose.JWTVerifyGetKey {
  const now = Date.now()
  const cached = jwksCache.get(jwksUri)
  if (cached && cached.expiry > now) return cached.verifier
  const verifier = jose.createRemoteJWKSet(new URL(jwksUri))
  jwksCache.set(jwksUri, { verifier, expiry: now + 3600 * 1000 })
  return verifier
}

/**
 * What verifyOwnJWT makes of a token: a live sign-in session, a validly signed
 * session that was logged out or frozen, or a token that is not an id.org.ai
 * session at all (the caller then tries the other verifiers).
 */
type OwnJwtVerdict = { kind: 'session'; user: AuthUser; privileged: boolean } | { kind: 'revoked' } | { kind: 'not-ours' }

// ── AuthService (RPC via Service Binding) ────────────────────────────────
// Implements the full AuthRPC interface from oauth.do/rpc.
// Other workers bind to this as `env.AUTH` and call methods like:
//   env.AUTH.verifyToken(token)
//   env.AUTH.authenticate(authorization, cookie)
//   env.AUTH.hasRoles(token, ['admin'])
//
// Supports four token types:
//   1. ses_* session tokens → KV + IdentityDO validation
//   2. oai_*/hly_sk_* API keys → KV + IdentityDO validation
//   3. sk_* WorkOS API keys → validated against WorkOS API
//   4. JWTs → verified against id.org.ai JWKS, then WorkOS JWKS (also covers oauth.do-issued JWTs)

export class AuthService extends WorkerEntrypoint<Env> {
  constructor(ctx: ExecutionContext, env: Env) {
    super(ctx, env)
    configureWorkOSBase(env)
  }

  // ── verifyToken ─────────────────────────────────────────────────────
  // Verify any token type (session, API key, or WorkOS JWT).
  // Results are cached for 5 minutes via Cache API.

  async verifyToken(token: string): Promise<VerifyResult> {
    // Check negative cache first (known-bad tokens)
    if (await isNegativelyCached(token)) return { valid: false, error: 'Invalid token (cached)' }

    // Check positive cache
    const cached = await getCachedUser(token)
    if (cached) return { valid: true, user: cached, cached: true }

    // Session token (ses_*)
    if (token.startsWith('ses_')) {
      const identityId = await this.env.SESSIONS.get(`session:${token}`)
      if (!identityId) return { valid: false, error: 'Invalid or expired session' }

      const id = this.env.IDENTITY.idFromName(identityId)
      const stub = this.env.IDENTITY.get(id) as unknown as IdentityStub
      const session = await stub.getSession(token)
      if (!session?.valid) return { valid: false, error: 'Invalid session' }

      const identity = await stub.getIdentity(identityId)
      const user: AuthUser = {
        id: identityId,
        name: identity?.name,
        email: identity?.email,
        organizationId: identity?.name,
        org: identity?.name,
        permissions: ['read', 'write', 'delete', 'search', 'fetch', 'do', 'try', 'claim'],
      }
      await cacheUser(token, user)
      return { valid: true, user }
    }

    // API key (oai_* or hly_sk_*)
    if (token.startsWith('oai_') || token.startsWith('hly_sk_')) {
      const identityId = await this.env.SESSIONS.get(`apikey:${token}`)
      if (!identityId) return { valid: false, error: 'Invalid API key' }

      const id = this.env.IDENTITY.idFromName(identityId)
      const stub = this.env.IDENTITY.get(id) as unknown as IdentityStub
      const result = await stub.validateApiKey(token)
      if (!result?.valid) return { valid: false, error: 'Invalid or revoked API key' }

      const identity = await stub.getIdentity(identityId)
      const user: AuthUser = {
        id: identityId,
        name: identity?.name,
        email: identity?.email,
        organizationId: identity?.name,
        org: identity?.name,
        permissions: result.scopes || ['read', 'write', 'export', 'webhook'],
      }
      await cacheUser(token, user)
      return { valid: true, user }
    }

    // WorkOS API key (sk_*) — validated against WorkOS API
    if (token.startsWith('sk_') && this.env.WORKOS_API_KEY) {
      const result = await validateWorkOSApiKey(token, this.env.WORKOS_API_KEY)
      if (result.valid) {
        const user: AuthUser = {
          id: result.id || 'workos-key',
          name: result.name,
          organizationId: result.organization_id,
          org: result.organization_id,
          permissions: result.permissions || ['read', 'write'],
        }
        await cacheUser(token, user)
        return { valid: true, user }
      }
      return { valid: false, error: 'Invalid WorkOS API key' }
    }

    // JWT — try our own JWKS first (login flow JWTs), then WorkOS JWKS
    // WorkOS JWKS also covers oauth.do-issued JWTs (signed with WorkOS keys)
    const own = await this.verifyOwnJWT(token)
    if (own.kind === 'revoked') {
      // Ours, validly signed, but its session was logged out or frozen (H4).
      return { valid: false, error: 'Session revoked' }
    }
    if (own.kind === 'session') {
      // Briefly, so a logout or freeze elsewhere lands within seconds; never
      // when it claims privilege, which is re-read from WorkOS every time.
      if (!own.privileged) await cacheUser(token, own.user, SESSION_CACHE_TTL_SECONDS)
      return { valid: true, user: own.user }
    }

    const workosUser = await this.verifyWorkOSJWT(token)
    if (workosUser) {
      await cacheUser(token, workosUser)
      return { valid: true, user: workosUser }
    }

    // Try oauth.do JWKS (tokens issued by oauth.do with iss: 'https://oauth.do')
    const oauthDoUser = await this.verifyOAuthDoJWT(token)
    if (oauthDoUser) {
      await cacheUser(token, oauthDoUser)
      return { valid: true, user: oauthDoUser }
    }

    // Cache negative result to prevent repeated verification of bad tokens
    await cacheNegativeResult(token)
    return { valid: false, error: 'Unrecognized token format. Use ses_* (session), oai_*/hly_sk_* (API key), sk_* (WorkOS key), or a JWT.' }
  }

  // ── getUser ─────────────────────────────────────────────────────────
  // Get user from token. Returns null if invalid.

  async getUser(token: string): Promise<AuthUser | null> {
    const result = await this.verifyToken(token)
    return result.valid ? result.user : null
  }

  // ── authenticate ────────────────────────────────────────────────────
  // Authenticate from Authorization header and/or cookie.
  // Designed for middleware use — returns structured result.
  // Supports: Bearer tokens (ses_*, oai_*, hly_sk_*, WorkOS JWT) and cookies.

  async authenticate(authorization?: string | null, cookie?: string | null): Promise<AuthRPCResult> {
    let token: string | null = null

    // Try Bearer header first
    if (authorization?.startsWith('Bearer ')) {
      token = authorization.slice(7)
    }

    // Try cookie if no bearer token
    if (!token && cookie) {
      // Try 'auth' cookie (oauth.do convention), then 'wos-session' (WorkOS AuthKit)
      token = parseCookieValue(cookie, 'auth') ?? parseCookieValue(cookie, 'wos-session') ?? null
    }

    if (!token) {
      return { ok: false, status: 401, error: 'No credentials provided' }
    }

    const result = await this.verifyToken(token)
    if (result.valid) {
      return { ok: true, user: result.user }
    }
    return { ok: false, status: 401, error: result.error }
  }

  // ── hasRoles ────────────────────────────────────────────────────────
  // Check if token has any of the specified roles.

  async hasRoles(token: string, roles: string[]): Promise<boolean> {
    const user = await this.getUser(token)
    if (!user) return false
    const userRoles = user.roles || []
    return roles.some((r) => userRoles.includes(r))
  }

  // ── hasPermissions ──────────────────────────────────────────────────
  // Check if token has all of the specified permissions.

  async hasPermissions(token: string, permissions: string[]): Promise<boolean> {
    const user = await this.getUser(token)
    if (!user) return false
    const userPerms = user.permissions || []
    return permissions.every((p) => userPerms.includes(p))
  }

  // ── isAdmin ─────────────────────────────────────────────────────────
  // Check if token belongs to an admin user.

  async isAdmin(token: string): Promise<boolean> {
    return this.hasRoles(token, ['admin'])
  }

  // ── isPlatformAdmin ─────────────────────────────────────────────────
  // Check if token belongs to a platform-level superadmin.
  // This is distinct from tenant admin — reads platformRole, not roles[].
  // A session signed in to PLATFORM_ORG_ID carries platformRole: 'superadmin',
  // but verifyOwnJWT keeps it only while the person is still an active member
  // of PLATFORM_ORG_ID in WorkOS (re-read on every check, never cached).

  async isPlatformAdmin(token: string): Promise<boolean> {
    const user = await this.getUser(token)
    return user?.platformRole === 'superadmin'
  }

  // ── invalidate ──────────────────────────────────────────────────────
  // Invalidate cached result for a token.
  // Use when user permissions change or token is revoked.

  async invalidate(token: string): Promise<boolean> {
    // Always clear from Cache API
    await invalidateCachedToken(token)

    // For session tokens: also delete the KV routing entry
    if (token.startsWith('ses_')) {
      await this.env.SESSIONS.delete(`session:${token}`)
      return true
    }

    // For API keys: also delete the KV routing entry
    if (token.startsWith('oai_') || token.startsWith('hly_sk_')) {
      await this.env.SESSIONS.delete(`apikey:${token}`)
      return true
    }

    // For JWTs: cache was already cleared above
    return true
  }

  // ── sendMagicLink ───────────────────────────────────────────────────
  // Magic-link sign-in for a worker in this account (worker/routes/magic-link.ts):
  //   env.OAUTH.sendMagicLink({ email, continue, clientId?, origin? })
  //     → { ok: true, sent, verify_url, expires_in }
  //     | { ok: false, status, error, error_description, retryAfterSec? }
  // An RPC method is reachable only through a service binding to this
  // entrypoint, never from the public internet, so the binding is the
  // credential (POST /api/magic-link, the public door, takes only listed
  // confidential clients). `clientId` (optional) lets `continue` be one of
  // that registered client's redirect_uris, by exact match; `origin` (optional) is the calling
  // worker's own origin, on which `continue` may also land. The magic-link
  // path's per-address send budget (`code-send:ml:<email>`, shared with HTTP)
  // and the hourly caps apply as on HTTP.

  async sendMagicLink(input: { email: string; continue?: string; clientId?: string; origin?: string }): Promise<MagicLinkResult> {
    if (!this.env.WORKOS_API_KEY || !this.env.WORKOS_CLIENT_ID) {
      return { ok: false, status: 503, error: 'temporarily_unavailable', error_description: 'WorkOS is not configured' }
    }
    const str = (v: unknown) => (typeof v === 'string' && v ? v : undefined)
    return startMagicLink(
      this.env,
      { email: str(input?.email) ?? '', continue: str(input?.continue) },
      { kind: 'binding', clientId: str(input?.clientId), origin: str(input?.origin) },
    )
  }

  // ── exchangeToken (RFC 8693) ────────────────────────────────────────
  // For api.sb's agents: a Person's access token for api.sb (the subject)
  // plus the agent acting for them → a narrower api.sb access token (RFC 9068
  // JWT) with sub = the Person and act = { sub: <agent> } (nested when the
  // subject already names an actor). Reachable only through a service binding
  // to this entrypoint, which authenticates the calling Worker; that Worker
  // asserts the actor. See OAuthProvider.exchangeToken for the rules.
  //   env.AUTH_SERVICE.exchangeToken({
  //     subject_token, subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
  //     actor: { sub: 'workers/sextant' }, resource?: 'https://api.sb/mcp', scope?: 'sb:read',
  //   }) → { ok: true, access_token, issued_token_type, token_type, expires_in, scope }
  //      | { ok: false, error, error_description }

  async exchangeToken(input: {
    subject_token: string
    subject_token_type: string
    requested_token_type?: string
    actor: { sub: string }
    resource?: string
    scope?: string
  }) {
    return createOAuthProvider(this.env).exchangeToken(input ?? {})
  }

  // ── JWT Verification (private) ──────────────────────────────────────
  // Two-layer JWT verification:
  //   1. Own JWKS: JWTs issued by /callback (login flow) — signed by us
  //   2. WorkOS JWKS: JWTs issued by WorkOS AuthKit (SSO, social) OR oauth.do (auth.apis.do)

  private async verifyOwnJWT(token: string): Promise<OwnJwtVerdict> {
    // Verify JWTs signed by us using keys from DO storage directly.
    // No HTTP round-trip — avoids circular self-fetch to our own JWKS endpoint.
    let payload: jose.JWTPayload
    try {
      // Only the sign-in session JWT is a Person credential: an id_token
      // issued to any OAuth client, or an access token, is refused here (H2).
      payload = await verifySessionJwt(token, this.env)
    } catch {
      return { kind: 'not-ours' }
    }

    // A browser session must still have a live record (logout, freeze: H4).
    if (!(await checkSessionState(this.env, payload, token))) return { kind: 'revoked' }

    // platformRole and admin/owner roles come from WorkOS now, not the token.
    const privilege = await rereadPrivilege(this.env, payload)
    const org = payload.org as { id?: string; name?: string; domains?: string[] } | undefined
    return {
      kind: 'session',
      privileged: claimsPrivilege(payload),
      user: {
        id: payload.sub || '',
        email: payload.email as string | undefined,
        name: payload.name as string | undefined,
        image: payload.image as string | undefined,
        organizationId: org?.id || (payload.org_id as string | undefined),
        org: org?.id || (payload.org_id as string | undefined),
        roles: privilege.roles,
        permissions: privilege.permissions,
        platformRole: privilege.platformRole,
        metadata: payload.metadata as Record<string, unknown> | undefined,
      },
    }
  }

  private async verifyWorkOSJWT(token: string): Promise<AuthUser | null> {
    // Verifies JWTs signed with WorkOS keys. Accepts two types:
    //   1. WorkOS-issued JWTs (aud === clientId) — SSO, social login
    //   2. Legacy oauth.do bridge JWTs (iss === 'https://auth.apis.do') — signed with WorkOS keys
    // Both are verified against the same WorkOS JWKS endpoint.
    const clientId = this.env.WORKOS_CLIENT_ID
    if (!clientId) return null

    const jwksUri = workosUrl(`/sso/jwks/${clientId}`)

    try {
      const jwks = getJwksVerifier(jwksUri)
      // Verify signature against WorkOS JWKS without audience/issuer constraints,
      // then check either aud === clientId OR iss === 'https://auth.apis.do'
      const { payload } = await jose.jwtVerify(token, jwks)

      const isWorkOSIssued = payload.aud === clientId || (Array.isArray(payload.aud) && payload.aud.includes(clientId))
      const isOAuthDoIssued = payload.iss === LEGACY_WORKOS_BRIDGE_ISSUER

      if (!isWorkOSIssued && !isOAuthDoIssued) return null

      // For oauth.do-issued JWTs, normalize WorkOS scoped permissions
      // (e.g. "admin:write") to platform permissions.
      if (isOAuthDoIssued) {
        const rawPerms = payload.permissions as string[] | undefined
        const roles = payload.roles as string[] | undefined
        const isAdmin = roles?.includes('admin') || rawPerms?.some((p) => p.startsWith('admin:'))
        const permissions = isAdmin
          ? ['read', 'write', 'delete', 'search', 'fetch', 'do', 'try', 'claim', ...(rawPerms || [])]
          : [
              ...(rawPerms || []),
              ...(rawPerms?.some((p) => p.includes(':write')) ? ['write'] : []),
              ...(rawPerms?.some((p) => p.includes(':read')) ? ['read'] : []),
            ]

        return {
          id: payload.sub || '',
          email: payload.email as string | undefined,
          name: payload.name as string | undefined,
          image: payload.picture as string | undefined,
          organizationId: payload.org_id as string | undefined,
          org: payload.org_id as string | undefined,
          roles,
          permissions,
          metadata: payload.metadata as Record<string, unknown> | undefined,
        }
      }

      // WorkOS-issued JWT — pass through permissions as-is
      return {
        id: payload.sub || '',
        email: payload.email as string | undefined,
        name: payload.name as string | undefined,
        image: payload.picture as string | undefined,
        organizationId: payload.org_id as string | undefined,
        org: payload.org_id as string | undefined,
        roles: payload.roles as string[] | undefined,
        permissions: payload.permissions as string[] | undefined,
        metadata: payload.metadata as Record<string, unknown> | undefined,
      }
    } catch {
      return null
    }
  }

  private async verifyOAuthDoJWT(token: string): Promise<AuthUser | null> {
    // Verifies JWTs signed by the legacy oauth.do compatibility surface.
    // oauth.do serves the same published key set as id.org.ai, so the issuer
    // alone does not tell a Person's session from an id_token issued (under
    // the old X-Issuer override) to some OAuth client: as in verifyOwnJWT,
    // only the session class (no `aud`, no `crit`, `typ` JWT) is the Person.
    const jwksUri = LEGACY_JWKS_URL

    try {
      const jwks = getJwksVerifier(jwksUri)
      const { payload, protectedHeader } = await jose.jwtVerify(token, jwks, {
        issuer: LEGACY_AUTH_ORIGIN,
      })
      if (!isIdOrgAiSessionToken(protectedHeader, payload)) return null

      return {
        id: payload.sub || '',
        email: payload.email as string | undefined,
        name: payload.name as string | undefined,
        image: payload.picture as string | undefined,
        organizationId: payload.org_id as string | undefined,
        org: payload.org_id as string | undefined,
        roles: payload.roles as string[] | undefined,
        permissions: payload.permissions as string[] | undefined,
        metadata: payload.metadata as Record<string, unknown> | undefined,
      }
    } catch {
      return null
    }
  }
}

// AuthRPC alias — events.do and other consumers bind with entrypoint: "AuthRPC"
export { AuthService as AuthRPC }

// Opt in only for a trusted first-party ingress already entitled to AuthService.
// No HTTP handler, registration change or new method on existing bindings.
export class StaffAuthService extends WorkerEntrypoint<Env> {
  async verifyPreviewSession(request: Request) {
    return previewSession(request, this.env)
  }
}

// ── AuthIdentity (RPC via Service Binding) ───────────────────────────────
// Stable, narrow token-verification surface for builder.domains and other
// .ax surfaces that project a claimed, owned page onto a custom domain.
//
// A bound Worker declares (in its wrangler config):
//   "services": [{ "binding": "AUTH", "service": "oauth", "entrypoint": "AuthIdentity" }]
// and then calls:
//   const { valid, identity } = await env.AUTH.verifyToken(token)
//
// Unlike AuthService.verifyToken (which resolves opaque ses_*/oai_*/sk_*
// tokens as well and returns { user }), this entrypoint validates ONLY
// id.org.ai-issued JWTs against our live signing keys and returns a verified
// { identity }. It is a thin wrapper over the shipped `verifyToken` primitive
// (src/sdk/auth/verify-token.ts → src/sdk/oauth/jwt-verify.ts).
export class AuthIdentity extends WorkerEntrypoint<Env> {
  constructor(ctx: ExecutionContext, env: Env) {
    super(ctx, env)
    configureWorkOSBase(env)
  }

  /**
   * Verify an id.org.ai-issued JWT and return the projected identity.
   * Never throws — a malformed/expired/tampered/wrong-issuer token yields
   * `{ valid: false, error }`.
   *
   * Without options only the sign-in session JWT verifies. A relying party
   * checking the id_token it received at its callback passes its own
   * client_id as `audience`; an id_token issued to any other client is refused.
   */
  async verifyToken(token: string, options?: VerifyIdentityOptions): Promise<VerifyTokenResult> {
    // Only `audience` is taken from the caller: nothing else it sends over RPC
    // may reach the verifier's own options.
    return verifyIdentityTokenWithEnv(token, this.env, undefined, { audience: options?.audience })
  }
}

const app = new Hono<{ Bindings: Env; Variables: Variables }>()

// ── Request IDs ─────────────────────────────────────────────────────────────
// First, so every response (HTML and JSON) carries X-Request-Id.

app.use('*', requestIdMiddleware)

// ── Error pages for browsers ─────────────────────────────────────────────────
// A JSON error answered to a browser navigation on a browser-facing route (or
// the catch-all 404) becomes the error template; API callers keep the JSON
// (worker/middleware/html-errors.ts).

app.use('*', htmlErrorsMiddleware)

// ── WorkOS base (test seam) ─────────────────────────────────────────────────
// Production leaves WORKOS_API_BASE unset (https://api.workos.com). wrangler dev
// points it at test-visual/workos-stub.mjs (src/sdk/workos/base.ts).

app.use('*', async (c, next) => {
  configureWorkOSBase(c.env)
  await next()
})

// ── Auth UI assets and design gallery ────────────────────────────────────────
// Hashed /auth/*.css|js and /fonts/geist/* get an immutable cache header
// (worker/routes/static-ui.ts). /__design is dev only (DESIGN_GALLERY=1).
// Both fall through when they have nothing to serve.

app.route('', staticUiRoutes)
app.route('', galleryRoutes)

// ── CORS ──────────────────────────────────────────────────────────────────
// Tightened CORS: only allow specific origins (*.headless.ly, *.org.ai, localhost for dev).
// The origin callback dynamically checks against the allowlist.

app.use('*', corsMiddleware)

// ── Origin Validation for Mutating Requests ──────────────────────────────
// Validates Origin header on POST/PUT/DELETE to prevent cross-origin attacks
// from unlisted origins. Requests without an Origin header are allowed
// (same-origin, non-browser clients like curl/agents).

app.use('*', originValidationMiddleware)

// ── Identity Stub Middleware ──────────────────────────────────────────────
// Resolves the shard key from auth credentials and injects the correct
// IdentityDO stub into context. Each identity gets its own DO instance.

app.use('*', identityStubMiddleware)

// ── Health (no auth required) ─────────────────────────────────────────────

app.get('/health', (c) =>
  c.json({
    status: 'ok',
    service: 'id.org.ai',
    tagline: 'Humans. Agents. Identity.',
  }),
)

// ── Auth Config for @mdxui/auth SPA (no auth required) ───────────────────

app.get('/auth-config.json', (c) => {
  return c.json({
    clientId: 'id_org_ai_dash',
    apiHostname: 'https://id.org.ai',
    redirectUri: 'https://id.org.ai/dash/profile',
    basePath: '/dash',
    // id.org.ai's own look for the dashboard (Geist, the auth UI's tokens, dark only). Remove this
    // line to go back to the package's default look; nothing else changes.
    theme: 'id',
    appName: c.env.APP_NAME || 'id.org.ai',
    tagline: c.env.APP_TAGLINE || 'Humans. Agents. Identity.',
    onUnauthenticated: 'redirect',
    redirectUrl: 'https://id.org.ai/login',
    signOutRedirectUri: 'https://id.org.ai/',
    loginUrl: 'https://id.org.ai/login',
  })
})

// ── Dashboard SPA ────────────────────────────────────────────────────────
// Requires authentication. Unauthenticated users get redirected to /login.
// /dash/assets/* is served by ASSETS binding. All other /dash/* routes serve
// the SPA index.html so client-side routing works.

// Auth gate middleware — verifies JWT before serving any /dash/* SPA route.
// Static assets (js, css, fonts, etc.) are exempted so the ASSETS binding
// can serve them without a valid session cookie.
app.use('/dash/*', async (c, next) => {
  const pathname = new URL(c.req.url).pathname

  // Let static asset requests and OAuth callback through unguarded.
  // Assets are identified by having a file extension (e.g. .js, .css, .woff2).
  // /dash/callback must load the SPA so IdProvider can exchange the ?code= param.
  if (/\.[a-zA-Z0-9]+$/.test(pathname) || new URL(c.req.url).searchParams.has('code')) {
    return next()
  }

  const cookie = c.req.header('cookie')
  if (!cookie) {
    return c.redirect('/', 302)
  }

  const jwt = parseCookieValue(cookie, 'auth')
  if (!jwt) {
    return c.redirect('/', 302)
  }

  if (!(await verifySessionCookie(c.req.raw, c.env))) {
    return c.redirect('/', 302)
  }

  await next()
})

app.get('/dash', (c) => {
  // Already authenticated by middleware above
  return c.redirect('/dash/profile', 302)
})

app.get('/dash/*', async (c) => {
  // Serve static assets (js, css, etc.) — auth middleware exempts these
  if (c.env.ASSETS) {
    const assetResponse = await c.env.ASSETS.fetch(c.req.raw)
    if (assetResponse.status !== 404) return assetResponse
  }

  // Serve SPA index.html for all authenticated non-asset routes
  if (c.env.ASSETS) {
    const indexUrl = new URL('/dash/index.html', c.req.url)
    const indexReq = new Request(indexUrl, c.req.raw)
    return c.env.ASSETS.fetch(indexReq)
  }
  return errorResponse(c, 404, ErrorCode.NotFound, 'Dashboard not available')
})

// ── User Info (GET /me) ──────────────────────────────────────────────────
// Returns the authenticated user's profile. Compatible with oauth.do SDK's getUser().

app.get('/me', async (c) => {
  const authorization = c.req.header('Authorization')
  const cookie = c.req.header('Cookie')

  // Extract token: Bearer header first, then auth cookie
  let token: string | null = null
  if (authorization?.startsWith('Bearer ')) {
    token = authorization.slice(7)
  }
  if (!token && cookie) {
    token = parseCookieValue(cookie, 'auth') ?? parseCookieValue(cookie, 'wos-session') ?? null
  }
  if (!token) {
    return c.json({ error: 'Unauthorized' }, 401)
  }

  // Session token (ses_*) → KV lookup → DO
  if (token.startsWith('ses_')) {
    const identityId = await c.env.SESSIONS.get(`session:${token}`)
    if (!identityId) return c.json({ error: 'Unauthorized' }, 401)
    const stub = getStubForIdentity(c.env, identityId)
    const session = await stub.getSession(token)
    if (!session?.valid) return c.json({ error: 'Unauthorized' }, 401)
    const identity = await stub.getIdentity(identityId)
    return c.json({
      id: identityId,
      name: identity?.name,
      email: identity?.email,
      organizationId: identity?.name,
      org: identity?.name,
    })
  }

  // API key (oai_* or hly_sk_*) → KV lookup → DO
  if (token.startsWith('oai_') || token.startsWith('hly_sk_')) {
    const identityId = await c.env.SESSIONS.get(`apikey:${token}`)
    if (!identityId) return c.json({ error: 'Unauthorized' }, 401)
    const stub = getStubForIdentity(c.env, identityId)
    const result = await stub.validateApiKey(token)
    if (!result?.valid) return c.json({ error: 'Unauthorized' }, 401)
    const identity = await stub.getIdentity(identityId)
    return c.json({
      id: identityId,
      name: identity?.name,
      email: identity?.email,
      organizationId: identity?.name,
      org: identity?.name,
      permissions: result.scopes || ['read', 'write', 'export', 'webhook'],
    })
  }

  // JWT — verify against our own JWKS (id.org.ai-signed)
  try {
    // Only the sign-in session JWT (H2), and only while its session is live (H4).
    const payload = await verifySessionJwt(token, c.env)
    if (!(await checkSessionState(c.env, payload, token))) return c.json({ error: 'Unauthorized' }, 401)
    const org = payload.org as { id?: string } | undefined
    return c.json({
      id: payload.sub || '',
      email: payload.email as string | undefined,
      name: payload.name as string | undefined,
      image: payload.image as string | undefined,
      organizationId: org?.id || (payload.org_id as string | undefined),
      org: org?.id || (payload.org_id as string | undefined),
      roles: payload.roles as string[] | undefined,
      permissions: payload.permissions as string[] | undefined,
    })
  } catch {
    /* not our JWT, try next */
  }

  // JWT — verify against WorkOS JWKS
  const clientId = c.env.WORKOS_CLIENT_ID
  if (clientId) {
    try {
      const jwks = getJwksVerifier(workosUrl(`/sso/jwks/${clientId}`))
      const { payload } = await jose.jwtVerify(token, jwks)
      return c.json({
        id: payload.sub || '',
        email: payload.email as string | undefined,
        name: (payload.name || payload.first_name) as string | undefined,
        image: payload.picture as string | undefined,
        organizationId: payload.org_id as string | undefined,
        org: payload.org_id as string | undefined,
        roles: payload.roles as string[] | undefined,
        permissions: payload.permissions as string[] | undefined,
      })
    } catch {
      /* not a WorkOS JWT */
    }
  }

  return c.json({ error: 'Unauthorized' }, 401)
})

// ── OIDC Discovery (no auth required) ─────────────────────────────────────

app.get('/.well-known/openid-configuration', (c) => {
  const provider = getOAuthProvider(c)
  // Pinned: no request header names the issuer (it would be echoed into
  // publicly cached metadata and point clients at a foreign token endpoint).
  const issuer = provider.issuer
  return c.json({
    issuer,
    authorization_endpoint: `${issuer}/oauth/authorize`,
    token_endpoint: `${issuer}/oauth/token`,
    registration_endpoint: `${issuer}/oauth/register`,
    revocation_endpoint: `${issuer}/oauth/revoke`,
    userinfo_endpoint: `${issuer}/oauth/userinfo`,
    introspection_endpoint: `${issuer}/oauth/introspect`,
    jwks_uri: `${issuer}/.well-known/jwks.json`,
    device_authorization_endpoint: `${issuer}/oauth/device`,
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code', 'refresh_token', 'client_credentials', 'urn:ietf:params:oauth:grant-type:device_code'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: ['RS256', 'ES256'],
    scopes_supported: SCOPES_SUPPORTED,
    token_endpoint_auth_methods_supported: ['none', 'client_secret_basic', 'client_secret_post'],
    code_challenge_methods_supported: ['S256'],
    // RFC 9207: every authorization response (code or error) carries `iss`.
    authorization_response_iss_parameter_supported: true,
    // An https client_id is a Client ID Metadata Document (src/sdk/oauth/cimd.ts).
    client_id_metadata_document_supported: true,
    claims_supported: ['sub', 'name', 'preferred_username', 'picture', 'email', 'email_verified', 'tier', 'amr', 'idp', 'auth_time', 'org_id', 'org_name'],
  }, 200, { 'Cache-Control': 'public, max-age=3600' })
})

// ── OAuth Authorization Server Metadata (RFC 8414) ────────────────────────

app.get('/.well-known/oauth-authorization-server', (c) => {
  const provider = getOAuthProvider(c)
  // Pinned: no request header names the issuer (it would be echoed into
  // publicly cached metadata and point clients at a foreign token endpoint).
  const issuer = provider.issuer
  return c.json(
    {
      issuer,
      authorization_endpoint: `${issuer}/oauth/authorize`,
      token_endpoint: `${issuer}/oauth/token`,
      registration_endpoint: `${issuer}/oauth/register`,
      revocation_endpoint: `${issuer}/oauth/revoke`,
      jwks_uri: `${issuer}/.well-known/jwks.json`,
      introspection_endpoint: `${issuer}/oauth/introspect`,
      userinfo_endpoint: `${issuer}/oauth/userinfo`,
      device_authorization_endpoint: `${issuer}/oauth/device`,
      // sb:read / sb:do delegate a Person's authority on api.sb; they are only
      // granted for an api.sb resource (src/sdk/oauth/delegation.ts).
      scopes_supported: SCOPES_SUPPORTED,
      response_types_supported: ['code'],
      grant_types_supported: [
        'authorization_code',
        'refresh_token',
        'client_credentials',
        'urn:ietf:params:oauth:grant-type:device_code',
      ],
      token_endpoint_auth_methods_supported: ['none', 'client_secret_basic', 'client_secret_post'],
      code_challenge_methods_supported: ['S256'],
      // RFC 9207: every authorization response (code or error) carries `iss`.
      authorization_response_iss_parameter_supported: true,
      // An https client_id is a Client ID Metadata Document (src/sdk/oauth/cimd.ts).
      // DCR (registration_endpoint) stays: OpenCode and Cursor need it.
      client_id_metadata_document_supported: true,
      // NOT standard RFC 8414 metadata, and NOT about this token endpoint: the
      // token endpoint does not accept grant_type token-exchange over HTTP.
      // It describes the agent_auth identity_endpoint (POST /agent/identity),
      // which resolves an ID-JAG assertion; the auth.md agent-identity check
      // reads it here, so it stays. RFC 8693 token exchange for agents is the
      // AuthService.exchangeToken RPC (service binding only), whose
      // subject_token_type is the standard
      // urn:ietf:params:oauth:token-type:access_token.
      subject_token_types_supported: ['urn:ietf:params:oauth:token-type:id-jag'],
      // auth.md agent-identity provider block. These are REAL, resolvable
      // endpoints (worker/routes/aap.ts): identity verifies an ID-JAG, events
      // verifies a SET (RFC 8417) for revocation, claim is the native
      // claim-by-commit ceremony (worker/routes/claim.ts POST /api/claim).
      agent_auth: {
        identity_endpoint: `${issuer}/agent/identity`,
        claim_endpoint: `${issuer}/api/claim`,
        events_endpoint: `${issuer}/agent/events`,
        subject_token_types_supported: ['urn:ietf:params:oauth:token-type:id-jag'],
      },
    },
    200,
    {
      'Cache-Control': 'public, max-age=3600',
    }
  )
})

// ── OAuth Protected Resource Metadata (RFC 9728) ──────────────────────────────
// Tells MCP clients which authorization server protects this resource.

// The protected resource is the MCP endpoint (RFC 8707 audience), not the
// origin as a whole — `resource` is the canonical `<origin>/mcp` URI so the
// token audience-binding and the RFC 9728 discovery chain line up. The
// authorization server is this origin's issuer.
function protectedResourceMetadata(c: any) {
  const provider = getOAuthProvider(c)
  // Pinned: no request header names the issuer (it would be echoed into
  // publicly cached metadata and point clients at a foreign token endpoint).
  const issuer = provider.issuer
  const origin = requestOriginOf(c.req.url)
  return c.json({
    resource: mcpResourceUri(origin),
    authorization_servers: [issuer],
    scopes_supported: ['openid', 'profile', 'email'],
    bearer_methods_supported: ['header'],
  }, 200, { 'Cache-Control': 'public, max-age=3600' })
}

// RFC 9728 default location (root well-known) — what api.qa and most MCP
// clients resolve, and what the WWW-Authenticate challenge references.
app.get('/.well-known/oauth-protected-resource', protectedResourceMetadata)
// Path-scoped variant (RFC 9728 §3.1) — same document, keyed to the /mcp path.
app.get('/.well-known/oauth-protected-resource/mcp', protectedResourceMetadata)

// ── JWKS Endpoint (no auth required) ────────────────────────────────────────
// Serves the public signing keys for JWT verification by other workers.
// Other workers verify our JWTs by fetching this endpoint.

app.get('/.well-known/jwks.json', async (c) => {
  const manager = getSigningKeyManager(c.env)
  const jwks = await manager.getJWKS()
  return c.json(jwks, 200, {
    'Cache-Control': 'public, max-age=3600',
  })
})

// ── Token Verification Endpoint (no auth required) ───────────────────────────
// POST /auth/verify — cross-origin / non-binding counterpart to the
// AuthIdentity RPC entrypoint. builder.domains and other .ax surfaces that
// cannot service-bind POST the token here to project a claimed, owned page onto
// a custom domain. Handler + shared core live in ./routes/auth-verify.
//   200 { valid: true, identity: {...} }   — verified
//   401 { valid: false, error }            — malformed/expired/tampered/wrong-issuer
app.route('', authVerifyRoutes)

// ── Auth Routes (login, callback, logout, session, widget-token) ─────────────
// Mounted before authenticateRequest — these routes handle their own auth.
app.route('', authRoutes)
// Magic-link sign-in for relying parties (POST /api/magic-link, /magic-link/:flow).
// Mounted before the /api/* authenticateRequest middleware: the caller
// authenticates as an OAuth client (client_secret) or a service binding.
app.route('', magicLinkRoutes)
app.route('', loginEmailRoutes)
app.route('', oauthRoutes)
app.route('', claimRoutes)

// ── Resolver Door (ADR 0001 stage 1) ─────────────────────────────────────────
// Public, anonymous-first GS1 Digital Link resolver: GET /vin/{vin},
// GET /01/{gtin}[/21/{serial}]. Mounted here — AFTER the public/self-authing
// block and BEFORE authenticateRequest — so the door stays keyless-first-value
// and every OAuth/authenticated route below is untouched.
app.route('', resolveRoutes)

// ── DLVP Consent Handshake (Phase-5; SYNTHESIS §3) ───────────────────────────
// The symmetric verifiable-presentation surface (POST /dlvp/session, /dlvp/settle,
// GET+POST /dlvp/receipt/:grai[/revoke]). Same keyless-first-value zone as the
// resolver — /dlvp/* matches no authenticated prefix, so every route below stays
// untouched. Empty registry + empty issuer-trust default (RAILS: settle
// fail-closes honestly until a real trust list is wired).
app.route('', dlvpRoutes)

// ── Validate API Key Endpoint ────────────────────────────────────────────────
// Validates WorkOS API keys (sk_*) — mirrors oauth.do's POST /validate-api-key

app.post('/validate-api-key', async (c) => {
  if (!c.env.WORKOS_API_KEY) {
    return errorResponse(c, 503, ErrorCode.ServiceUnavailable, 'WorkOS is not configured')
  }

  const body = (await c.req.json().catch(() => ({}))) as { api_key?: string }
  if (!body.api_key) {
    return errorResponse(c, 400, ErrorCode.InvalidRequest, 'api_key is required')
  }

  const result = await validateWorkOSApiKey(body.api_key, c.env.WORKOS_API_KEY)
  return c.json(result)
})

// ── MCP Auth Middleware ───────────────────────────────────────────────────
// Authenticates every request below this point. The auth result is always
app.use('/api/*', authenticateRequest)
app.use('/mcp', authenticateRequest)
app.use('/mcp/*', authenticateRequest)
app.use('/agent/*', authenticateRequest)
// WorkOS Vault is tenant-scoped: every /vault/* route reads c.get('auth') to
// resolve the caller's tenant (worker/routes/workos.ts:resolveVaultTenant). The
// vault is NOT the anonymous/no-ask zone — it must be gated by authenticateRequest
// (L1+; anonymous → authenticated:false → 401) exactly like /api/*. Scoped to
// /vault/* ONLY so the other workosRoutes (org/portal/FGA/pipes) that authenticate
// themselves on bare paths are unaffected.
app.use('/vault/*', authenticateRequest)
// /admin-portal, /fga/* and /pipes/* authenticate like every other protected
// route (B13.2); each handler then authorises against the organization or user
// (worker/utils/org-authz.ts). LEGACY_OPEN_WORKOS_ROUTES=1 restores the old
// open routes if an unknown estate caller breaks.
const authenticateWorkOSRoutes: typeof authenticateRequest = async (c, next) =>
  c.env.LEGACY_OPEN_WORKOS_ROUTES === '1' ? next() : authenticateRequest(c, next)
app.use('/admin-portal', authenticateWorkOSRoutes)
app.use('/fga/*', authenticateWorkOSRoutes)
app.use('/pipes/*', authenticateWorkOSRoutes)
app.route('', auditRoutes)
app.route('', grantRoutes)
app.route('', mcpRoutes)
app.route('', apiKeyRoutes)
app.route('', workosRoutes)
app.route('', githubRoutes)
app.route('', aapRoutes)
app.route('', credentialRoutes)

// ── Fallback: serve @mdxui/auth SPA or 404 ───────────────────────────────

// Authenticated users on the landing page → redirect to dashboard
app.get('/', async (c) => {
  const cookie = c.req.header('cookie')
  if (cookie) {
    const jwt = parseCookieValue(cookie, 'auth')
    // A live session (not just a validly signed one) goes to the dashboard.
    if (jwt && (await verifySessionCookie(c.req.raw, c.env))) {
      return c.redirect('/dash/profile', 302)
    }
  }
  // Not authenticated — serve landing page
  if (c.env.ASSETS) {
    return c.env.ASSETS.fetch(c.req.raw)
  }
  return c.text('id.org.ai', 200)
})

app.all('*', async (c) => {
  // If ASSETS binding exists, serve static SPA files
  if (c.env.ASSETS) {
    const response = await c.env.ASSETS.fetch(c.req.raw)
    if (response.status !== 404) return response
  }
  return errorResponse(c, 404, ErrorCode.NotFound, 'The requested endpoint does not exist')
})

// Signing key rotation cadence. Daily cron triggers a check; actual rotation
// only fires when the current key exceeds this age. With at-most-2-keys
// retention, the retired key stays in JWKS until the next rotation — ~90 days
// of overlap, which exceeds the 30-day auth-cookie TTL so no live sessions
// are invalidated mid-flight.
const SIGNING_KEY_ROTATION_MS = 90 * 24 * 3600 * 1000

// Synthetic auth self-check (monitored since 2026-07-23). The "*/5 * * * *"
// cron probes the auth surface; any non-200 (or handler failure) emits a
// structured console.error line with the stable AUTH_SYNTHETIC_FAIL_PREFIX so
// Cloudflare observability alerts can filter on it.
//
// The probe runs in-process via app.fetch rather than a network fetch:
// Cloudflare same-zone subrequests bypass the worker's own route and hit the
// (nonexistent) origin — observed as constant 522 false positives in
// production on 2026-07-23. In-process still exercises the real handlers,
// including the IdentityDO signing-key path behind /.well-known/jwks.json.
const AUTH_SYNTHETIC_FAIL_PREFIX = '[AUTH-SYNTHETIC-FAIL]'
const AUTH_SYNTHETIC_CRON = '*/5 * * * *'
const AUTH_SYNTHETIC_URLS = ['https://id.org.ai/.well-known/jwks.json', 'https://id.org.ai/login'] as const

async function runSyntheticAuthCheck(env: Env, ctx: ExecutionContext): Promise<void> {
  for (const url of AUTH_SYNTHETIC_URLS) {
    try {
      const res = await app.fetch(new Request(url), env, ctx)
      if (res.status !== 200) {
        console.error(`${AUTH_SYNTHETIC_FAIL_PREFIX} ${JSON.stringify({ url, status: res.status, at: new Date().toISOString() })}`)
      }
    } catch (err) {
      console.error(`${AUTH_SYNTHETIC_FAIL_PREFIX} ${JSON.stringify({ url, error: errorMessage(err), at: new Date().toISOString() })}`)
    }
  }
}

export default {
  fetch: app.fetch.bind(app),
  async scheduled(event: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    configureWorkOSBase(env)
    // Every-5-minutes cron: synthetic auth self-check only.
    if (event.cron === AUTH_SYNTHETIC_CRON) {
      ctx.waitUntil(runSyntheticAuthCheck(env, ctx))
      return
    }
    // Daily cron: signing-key rotation check.
    ctx.waitUntil(
      (async () => {
        try {
          const manager = getSigningKeyManager(env)
          const rotated = await manager.rotateIfOlderThan(SIGNING_KEY_ROTATION_MS)
          if (rotated) console.log('[scheduled] Signing key rotated (90-day cadence)')
        } catch (err) {
          console.error('[scheduled] Rotation check failed:', errorMessage(err))
        }
      })(),
    )
  },
}
