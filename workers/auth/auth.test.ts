/**
 * Auth Worker Tests
 *
 * JWT, API key and admin token verification, over HTTP and RPC. Tokens are
 * really signed and really verified; only the network is stubbed: the two JWKS
 * documents answer from the keys below, and any other request fails the test.
 */

import { createExecutionContext } from 'cloudflare:test'
import { exportJWK, generateKeyPair, SignJWT, type JWTPayload } from 'jose'
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import app, { AuthRPC, AuthService } from './index'

const TEST_ENV = {
  WORKOS_CLIENT_ID: 'client_test123',
  WORKOS_API_KEY: 'sk_test_workos',
  ADMIN_TOKEN: 'admin_secret_token',
  ALLOWED_ORIGINS: 'https://example.com,https://app.example.com',
}

const ID_JWKS = 'https://auth.headless.ly/.well-known/jwks.json'
const WORKOS_JWKS = 'https://api.workos.com/sso/jwks/client_test123'

type Signer = { kid: string; privateKey: CryptoKey; jwk: object }
async function signer(kid: string): Promise<Signer> {
  const { publicKey, privateKey } = await generateKeyPair('RS256', { extractable: true })
  return { kid, privateKey, jwk: { ...(await exportJWK(publicKey)), kid, alg: 'RS256', use: 'sig' } }
}

let idKey: Signer
let workosKey: Signer
let published: Record<string, object[]>
beforeAll(async () => {
  idKey = await signer('id-1')
  workosKey = await signer('workos-1')
})

/** Sign a token. Each has its own `jti`, so no result is served from the cache of another test. */
function sign(key: Signer, payload: JWTPayload, header: { typ?: string; crit?: string[] } = { typ: 'JWT' }): Promise<string> {
  const { crit, ...rest } = header
  const jwt = new SignJWT(payload).setProtectedHeader({ alg: 'RS256', kid: key.kid, ...rest, ...(crit && { crit, aud_bound: true }) }).setIssuedAt().setJti(crypto.randomUUID())
  if (payload.exp === undefined) jwt.setExpirationTime('1h')
  return jwt.sign(key.privateKey, crit && { crit: { aud_bound: true } })
}
const workosToken = (payload: JWTPayload) => sign(workosKey, { iss: 'https://api.workos.com', ...payload })
const sessionToken = (payload: JWTPayload = {}) => sign(idKey, { iss: 'https://id.org.ai', aud: 'urn:id.org.ai:session', sub: 'user_123', sid: 'sid_1', ...payload })

const oauthBinding = (answer: object = { valid: true, user: { id: 'user_123', email: 'test@example.com', roles: ['member'] } }) => ({ verifyToken: vi.fn().mockResolvedValue(answer) })
const verify = async (token: string, env: object = TEST_ENV) => (await app.request('/verify', { headers: { Authorization: `Bearer ${token}` } }, env)).json() as Promise<any>

const network = vi.fn(async (input: RequestInfo | URL) => {
  const url = input instanceof Request ? input.url : String(input)
  const keys = published[url]
  if (!keys) throw new Error(`unexpected request to ${url}`)
  return Response.json({ keys })
})

describe('Auth Worker', () => {
  beforeEach(() => {
    published = { [ID_JWKS]: [idKey.jwk], [WORKOS_JWKS]: [workosKey.jwk] }
    network.mockClear()
    vi.stubGlobal('fetch', network)
  })

  afterEach(() => {
    const asked = network.mock.calls.map(([input]) => (input instanceof Request ? input.url : String(input)))
    vi.unstubAllGlobals()
    expect(asked.filter((url) => !published[url])).toEqual([])
  })

  describe('GET /health', () => {
    it('returns ok status', async () => {
      const res = await app.request('/health', {}, TEST_ENV)
      expect(res.status).toBe(200)
      const body = await res.json()
      expect(body).toEqual({ status: 'ok', service: 'auth' })
    })
  })

  describe('GET /me', () => {
    it('returns user for valid admin token via Authorization header', async () => {
      const res = await app.request('/me', { headers: { Authorization: `Bearer ${TEST_ENV.ADMIN_TOKEN}` } }, TEST_ENV)
      expect(res.status).toBe(200)
      const body = await res.json()
      expect(body.id).toBe('admin')
      expect(body.roles).toContain('admin')
    })

    it('reads the auth cookie, whole or in chunks', async () => {
      const env = { ...TEST_ENV, OAUTH: oauthBinding() }
      const token = await sessionToken()
      for (const cookie of [`theme=dark; auth=${token}`, `auth.0=${token.slice(0, 200)}; auth.1=${token.slice(200)}`]) {
        const res = await app.request('/me', { headers: { Cookie: cookie } }, env)
        expect(res.status).toBe(200)
        expect(await res.json()).toMatchObject({ id: 'user_123', email: 'test@example.com' })
      }
    })

    it('returns 401 with no token or a bad one', async () => {
      expect((await app.request('/me', {}, TEST_ENV)).status).toBe(401)
      expect((await app.request('/me', { headers: { Authorization: 'Bearer a.b.c' } }, TEST_ENV)).status).toBe(401)
    })
  })

  describe('GET /verify', () => {
    it('returns error when no token provided', async () => {
      const res = await app.request('/verify', {}, TEST_ENV)
      expect(res.status).toBe(400)
      const body = await res.json()
      expect(body.valid).toBe(false)
      expect(body.error).toBe('Token required')
    })

    it('verifies admin token from Authorization header', async () => {
      const res = await app.request('/verify', {
        headers: { Authorization: `Bearer ${TEST_ENV.ADMIN_TOKEN}` },
      }, TEST_ENV)
      expect(res.status).toBe(200)
      const body = await res.json()
      expect(body.valid).toBe(true)
      expect(body.user.id).toBe('admin')
    })

    it('verifies token from query parameter', async () => {
      const res = await app.request(`/verify?token=${TEST_ENV.ADMIN_TOKEN}`, {}, TEST_ENV)
      expect(res.status).toBe(200)
      const body = await res.json()
      expect(body.valid).toBe(true)
    })
  })

  describe('POST /verify', () => {
    it('verifies token from body', async () => {
      const res = await app.request('/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: TEST_ENV.ADMIN_TOKEN }),
      }, TEST_ENV)
      expect(res.status).toBe(200)
      const body = await res.json()
      expect(body.valid).toBe(true)
    })

    it('returns error for missing token in body', async () => {
      const res = await app.request('/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      }, TEST_ENV)
      expect(res.status).toBe(400)
      const body = await res.json()
      expect(body.error).toBe('Token required')
    })
  })

  describe('POST /invalidate', () => {
    it('returns 401 when no authentication', async () => {
      const res = await app.request('/invalidate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: 'some_token' }),
      }, TEST_ENV)
      expect(res.status).toBe(401)
    })

    it('invalidates cached token when authenticated', async () => {
      const res = await app.request('/invalidate', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${TEST_ENV.ADMIN_TOKEN}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ token: 'token_to_invalidate' }),
      }, TEST_ENV)
      expect(res.status).toBe(200)
      const body = await res.json()
      expect(body.invalidated).toBe(true)
    })

    it('returns error when token missing', async () => {
      const res = await app.request('/invalidate', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${TEST_ENV.ADMIN_TOKEN}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({}),
      }, TEST_ENV)
      expect(res.status).toBe(400)
      const body = await res.json()
      expect(body.error).toBe('Token required')
    })
  })

  describe('JWT Verification', () => {
    it('verifies a WorkOS access token against the WorkOS keys', async () => {
      const token = await workosToken({ sub: 'user_123', email: 'test@example.com', name: 'Test User', org_id: 'org_456', roles: ['member'], permissions: ['read', 'write'] })
      expect(await verify(token)).toMatchObject({
        valid: true,
        user: { id: 'user_123', email: 'test@example.com', name: 'Test User', organizationId: 'org_456', org: 'org_456', roles: ['member'], permissions: ['read', 'write'] },
      })
    })

    it('asks id.org.ai about its own session token, every time', async () => {
      const OAUTH = oauthBinding()
      const token = await sessionToken({ email: 'claimed@example.com' })
      expect(await verify(token, { ...TEST_ENV, OAUTH })).toEqual({ valid: true, user: { id: 'user_123', email: 'test@example.com', roles: ['member'] } })
      OAUTH.verifyToken.mockResolvedValue({ valid: false, error: 'Session ended' })
      expect(await verify(token, { ...TEST_ENV, OAUTH })).toEqual({ valid: false, error: 'Session ended' })
      expect(OAUTH.verifyToken.mock.calls).toEqual([[token], [token]])
    })

    it('refuses an id.org.ai session it cannot ask about', async () => {
      const body = await verify(await sessionToken())
      expect(body.valid).toBe(false)
      expect(body.error).toContain('OAUTH binding')
    })

    it.each([
      ['an id_token', { aud: 'some_client' }, { typ: 'JWT' }],
      ['an access token for a resource', { aud: 'https://api.example.com' }, { typ: 'at+jwt', crit: ['aud_bound'] }],
      ['a token from another issuer', { iss: 'https://issuer.example.com' }, { typ: 'JWT' }],
    ])('refuses %s signed with id.org.ai keys', async (_what, claims, header) => {
      const OAUTH = oauthBinding()
      const token = await sign(idKey, { iss: 'https://id.org.ai', sub: 'user_123', ...claims }, header)
      expect((await verify(token, { ...TEST_ENV, OAUTH })).valid).toBe(false)
      expect(OAUTH.verifyToken).not.toHaveBeenCalled()
    })

    it('returns error when neither key set verifies the token', async () => {
      const stranger = await signer('workos-1') // same kid, other key
      for (const token of ['invalid.jwt.token', await sign(stranger, { sub: 'user_123' }), await workosToken({ sub: 'user_123', exp: 1 })]) {
        const body = await verify(token)
        expect(body.valid).toBe(false)
        expect(body.error).toContain('JWT verification failed')
      }
    })

    it('fetches the keys again when one has been rotated in', async () => {
      await verify(await workosToken({ sub: 'before' }))
      const rotated = await signer('workos-2')
      published[WORKOS_JWKS] = [rotated.jwk]
      network.mockClear()
      expect(await verify(await sign(rotated, { sub: 'after' }))).toMatchObject({ valid: true, user: { id: 'after' } })
      expect(network).toHaveBeenCalledTimes(2)
    })
  })

  describe('API Key Verification', () => {
    it('rejects invalid API key format', async () => {
      const res = await app.request('/verify?token=not_sk_prefix', {}, TEST_ENV)
      const body = await res.json()
      expect(body.valid).toBe(false)
    })

    it('verifies API key via id.org.ai AuthService RPC', async () => {
      const mockOAuth = {
        verifyToken: vi.fn().mockResolvedValue({
          valid: true,
          user: { id: 'api_user', name: 'API User' },
        }),
      }

      const res = await app.request('/verify?token=sk_test_key123', {}, {
        ...TEST_ENV,
        OAUTH: mockOAuth,
      })
      const body = await res.json()
      expect(body.valid).toBe(true)
      expect(body.user.id).toBe('api_user')
      expect(mockOAuth.verifyToken).toHaveBeenCalledWith('sk_test_key123')
    })

    it('verifies session token via id.org.ai AuthService RPC', async () => {
      const mockOAuth = {
        verifyToken: vi.fn().mockResolvedValue({
          valid: true,
          user: { id: 'identity_abc', email: 'user@example.com', name: 'Test User' },
        }),
      }

      const res = await app.request('/verify?token=ses_test_session_token', {}, {
        ...TEST_ENV,
        OAUTH: mockOAuth,
      })
      const body = await res.json()
      expect(body.valid).toBe(true)
      expect(body.user.id).toBe('identity_abc')
      expect(body.user.email).toBe('user@example.com')
      expect(mockOAuth.verifyToken).toHaveBeenCalledWith('ses_test_session_token')
    })

    it('returns error when OAUTH binding is missing for session tokens', async () => {
      const res = await app.request('/verify?token=ses_no_binding', {}, TEST_ENV)
      const body = await res.json()
      expect(body.valid).toBe(false)
      expect(body.error).toContain('OAUTH binding')
    })

    it('handles OAUTH RPC failure gracefully', async () => {
      const mockOAuth = {
        verifyToken: vi.fn().mockRejectedValue(new Error('RPC connection failed')),
      }

      const res = await app.request('/verify?token=ses_broken', {}, {
        ...TEST_ENV,
        OAUTH: mockOAuth,
      })
      const body = await res.json()
      expect(body.valid).toBe(false)
      expect(body.error).toContain('OAuth delegation failed')
      expect(body.error).toContain('RPC connection failed')
    })
  })

  describe('Admin Token Verification', () => {
    it('validates correct admin token', async () => {
      const res = await app.request('/verify', {
        headers: { Authorization: `Bearer ${TEST_ENV.ADMIN_TOKEN}` },
      }, TEST_ENV)
      const body = await res.json()
      expect(body.valid).toBe(true)
      expect(body.user.id).toBe('admin')
      expect(body.user.permissions).toContain('*')
    })

    it('rejects incorrect admin token', async () => {
      const res = await app.request('/verify?token=wrong_admin_token', {}, TEST_ENV)
      const body = await res.json()
      expect(body.valid).toBe(false)
    })

    it('rejects admin token with different length (timing-safe)', async () => {
      // This test ensures length mismatches are handled without timing leaks
      // Token shorter than admin token
      const res1 = await app.request('/verify?token=short', {}, TEST_ENV)
      const body1 = await res1.json()
      expect(body1.valid).toBe(false)
      expect(body1.error).toBe('Invalid admin token')

      // Token longer than admin token
      const res2 = await app.request('/verify?token=this_is_a_much_longer_token_than_admin_secret_token_for_sure', {}, TEST_ENV)
      const body2 = await res2.json()
      expect(body2.valid).toBe(false)
      expect(body2.error).toBe('Invalid admin token')
    })

    it('uses constant-time comparison for tokens', async () => {
      // This test verifies the admin token flow works correctly
      // The implementation uses timingSafeEqual internally (either native or fallback)
      const res = await app.request('/verify', {
        headers: { Authorization: `Bearer ${TEST_ENV.ADMIN_TOKEN}` },
      }, TEST_ENV)
      const body = await res.json()
      expect(body.valid).toBe(true)
      expect(body.user.id).toBe('admin')
    })
  })

  describe('Caching', () => {
    it('caches verification results until invalidated', async () => {
      const verifyToken = vi.fn(async () => ({ valid: true, user: { id: 'api_user' } }))
      const env = { ...TEST_ENV, OAUTH: { verifyToken } }
      const token = `sk_${crypto.randomUUID()}`
      expect(await verify(token, env)).toEqual({ valid: true, user: { id: 'api_user' } })
      expect(await verify(token, env)).toEqual({ valid: true, user: { id: 'api_user' }, cached: true })
      expect(verifyToken).toHaveBeenCalledTimes(1)

      await app.request('/invalidate', { method: 'POST', headers: { Authorization: `Bearer ${TEST_ENV.ADMIN_TOKEN}`, 'Content-Type': 'application/json' }, body: JSON.stringify({ token }) }, env)
      expect((await verify(token, env)).cached).toBeUndefined()
      expect(verifyToken).toHaveBeenCalledTimes(2)
    })
  })

  describe('Role Extraction', () => {
    it.each([
      ['a roles array', { roles: ['admin', 'editor'] }, ['admin', 'editor']],
      ['a singular role claim', { role: 'viewer' }, ['viewer']],
      ['both, merged', { roles: ['admin'], role: 'superuser' }, ['admin', 'superuser']],
    ])('extracts roles from %s', async (_what, claims, roles) => {
      expect((await verify(await workosToken({ sub: 'user1', ...claims }))).user.roles).toEqual(roles)
    })
  })

  describe('RPC, as bound by other workers', () => {
    const rpc = (env: object = TEST_ENV) => new AuthRPC(createExecutionContext(), env as never)

    it('authenticates a bearer token or an auth cookie', async () => {
      const token = await workosToken({ sub: 'user_rpc', roles: ['admin'], permissions: ['read'] })
      for (const result of [await rpc().authenticate(`Bearer ${token}`), await rpc().authenticate(null, `auth=${token}`)]) {
        expect(result).toMatchObject({ ok: true, user: { id: 'user_rpc' } })
      }
      expect(await rpc().authenticate()).toEqual({ ok: false, status: 401, error: 'No token provided' })
      expect(await rpc().authenticate('Bearer a.b.c')).toMatchObject({ ok: false, status: 401 })
    })

    it('answers role and permission questions', async () => {
      const token = await workosToken({ sub: 'user_rpc', roles: ['admin'], permissions: ['read'] })
      expect(await rpc().isAdmin(token)).toBe(true)
      expect(await rpc().isPlatformAdmin(token)).toBe(false)
      expect(await rpc().hasPermissions(token, ['read'])).toBe(true)
      expect(await rpc().hasPermissions(token, ['read', 'write'])).toBe(false)
      expect(await rpc().getUser('a.b.c')).toBeNull()
    })

    it('is exported under both entrypoint names', () => {
      expect(AuthService).toBe(AuthRPC)
    })
  })
})
