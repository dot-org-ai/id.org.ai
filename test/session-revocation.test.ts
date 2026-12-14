/**
 * H4 (security review 2026-10): the 30-day session JWT in the `auth` cookie
 * could not be revoked, carried `platformRole: superadmin` for its whole life,
 * and was scoped to whole parent domains.
 *
 * Now every session JWT carries a `sid` and `aud`, backed by a session record
 * in the Person's IdentityDO. Logout and freeze revoke the record, every
 * verification checks it, and privileged roles are re-read from WorkOS at
 * verification instead of trusted from the token. Sessions minted before the
 * change (no `sid`) are accepted until they expire, but logout and freeze
 * revoke them too and their privileged claims are re-read the same way.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest'
import { SELF, fetchMock, env } from 'cloudflare:test'
import type { Env } from '../worker/types'
import { getStubForIdentity, getSigningKeyManager, resolveIdentityId } from '../worker/middleware/tenant'
import { getRootDomain } from '../worker/utils/cookies'
import { SESSION_AUDIENCE, mintSessionJwt, settleOrgSwitch } from '../worker/utils/session'
import { clearLastKnownMemberships } from '../worker/utils/workos-memberships'
import authWorker from '../workers/auth/index'
import { Hono } from 'hono'
import { workosRoutes } from '../worker/routes/workos'
import type { Variables } from '../worker/types'
import { authService } from './helpers/auth-service'

const BASE = 'https://id.org.ai'
const WORKOS = 'https://api.workos.com'
const PLATFORM_ORG = (env as unknown as Env).PLATFORM_ORG_ID!

function decodeJwt(jwt: string): Record<string, any> {
  const part = jwt.split('.')[1]!.replace(/-/g, '+').replace(/_/g, '/')
  return JSON.parse(atob(part + '='.repeat((4 - (part.length % 4)) % 4)))
}

function setCookieLines(res: Response): string[] {
  return res.headers.getSetCookie()
}

function authCookie(res: Response): string {
  for (const line of setCookieLines(res)) {
    const [pair] = line.split(';')
    if (pair!.startsWith('auth=') && pair!.length > 'auth='.length) return pair!.slice('auth='.length)
  }
  throw new Error('no auth cookie')
}

let seq = 0
function mockWorkOSAuthenticate(orgId: string): string {
  const id = `user_01H4SESSION${++seq}`
  fetchMock
    .get(WORKOS)
    .intercept({ method: 'POST', path: '/user_management/authenticate' })
    .reply(
      200,
      JSON.stringify({
        access_token: 'at_opaque_workos',
        user: { id, email: `${id.toLowerCase()}@example.com`, first_name: 'Ada', last_name: 'Lovelace' },
        organization_id: orgId,
        authentication_method: 'GitHubOAuth',
      }),
      { headers: { 'content-type': 'application/json' } },
    )
  return id
}

function mockMemberships(userId: string, rows: Array<{ org: string; role: string; status?: string }>) {
  fetchMock
    .get(WORKOS)
    .intercept({ method: 'GET', path: '/user_management/organization_memberships', query: { user_id: userId, limit: '100' } })
    .reply(
      200,
      JSON.stringify({
        data: rows.map((r, i) => ({
          id: `om_${i}`,
          user_id: userId,
          organization_id: r.org,
          role: { slug: r.role },
          status: r.status ?? 'active',
          created_at: 't',
          updated_at: 't',
        })),
      }),
      { headers: { 'content-type': 'application/json' } },
    )
}

/** Sign in through /login → WorkOS → /api/callback on id.org.ai; return the session cookie JWT. */
async function signIn(orgId = 'org_01H4TENANT'): Promise<{ userId: string; jwt: string }> {
  const login = await SELF.fetch(`${BASE}/login?provider=GitHubOAuth`, { redirect: 'manual' })
  expect(login.status).toBe(302)
  const state = new URL(login.headers.get('location')!).searchParams.get('state')!
  const userId = mockWorkOSAuthenticate(orgId)
  const cb = await SELF.fetch(`${BASE}/api/callback?code=wos_code&state=${encodeURIComponent(state)}`, { redirect: 'manual' })
  expect(cb.status).toBe(302)
  return { userId, jwt: authCookie(cb) }
}

/** A session JWT as /api/callback signed it before H4: no sid, no aud. */
async function legacySession(claims: Record<string, unknown>): Promise<string> {
  await (await SELF.fetch(`${BASE}/.well-known/jwks.json`)).arrayBuffer()
  return getSigningKeyManager(env as never).sign(claims as never, { issuer: 'https://id.org.ai', expiresIn: 3600 })
}

async function verify(jwt: string): Promise<boolean> {
  return (await authService().verifyToken(jwt)).valid
}

beforeAll(() => {
  fetchMock.activate()
  fetchMock.disableNetConnect()
  fetchMock.get(WORKOS).intercept({ path: /^\/user_management\/users\// }).reply(500, '').persist()
  fetchMock.get(WORKOS).intercept({ path: /^\/organizations\// }).reply(500, '').persist()
})

afterAll(() => {
  fetchMock.deactivate()
})

describe('a sign-in mints a revocable session', () => {
  it('the session JWT carries a sid and the session audience', async () => {
    const { jwt } = await signIn()
    const claims = decodeJwt(jwt)
    expect(typeof claims.sid).toBe('string')
    expect(claims.sid.length).toBeGreaterThan(16)
    expect(claims.aud).toBe(SESSION_AUDIENCE)
    expect(await verify(jwt)).toBe(true)
  })

  it('every sign-in gets its own sid', async () => {
    const a = decodeJwt((await signIn()).jwt)
    const b = decodeJwt((await signIn()).jwt)
    expect(a.sid).not.toBe(b.sid)
  })

  it('a signed JWT with the session audience but no record is refused', async () => {
    const forged = await legacySession({ sub: 'user_01H4NORECORD', aud: SESSION_AUDIENCE, sid: 'bs_never_minted' })
    expect(await verify(forged)).toBe(false)
  })
})

describe('logout revokes the session, not just the cookie', () => {
  for (const [label, path, method] of [
    ['GET /logout', '/logout', 'GET'],
    ['POST /logout', '/logout', 'POST'],
    ['POST /api/logout', '/api/logout', 'POST'],
  ] as const) {
    it(`${label}: the same JWT is refused everywhere afterwards`, async () => {
      const { jwt } = await signIn()
      expect(await verify(jwt)).toBe(true)

      const out = await SELF.fetch(`${BASE}${path}`, { method, headers: { cookie: `auth=${jwt}` }, redirect: 'manual' })
      expect([200, 302]).toContain(out.status)

      expect(await verify(jwt)).toBe(false)
      const wire = await SELF.fetch(`${BASE}/auth/verify`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ token: jwt }) })
      expect(wire.status).toBe(401)
      const session = await SELF.fetch(`${BASE}/api/session`, { headers: { cookie: `auth=${jwt}` } })
      expect(session.status).toBe(401)
      const me = await SELF.fetch(`${BASE}/api/me`, { headers: { cookie: `auth=${jwt}` } })
      expect(((await me.json()) as { authenticated: boolean }).authenticated).toBe(false)
      expect(await resolveIdentityId(new Request(`${BASE}/x`, { headers: { cookie: `auth=${jwt}` } }), env as unknown as Env)).toBeNull()
    })
  }

  it('logging out one session leaves the other sessions of that person signed in', async () => {
    const first = await signIn()
    // A second device: same person, its own sid.
    const second = await legacySession({ sub: first.userId })
    await SELF.fetch(`${BASE}/logout`, { method: 'POST', headers: { cookie: `auth=${first.jwt}` } })
    expect(await verify(first.jwt)).toBe(false)
    expect(await verify(second)).toBe(true)
  })

  it('a session minted before sids existed is revoked by logout too', async () => {
    const jwt = await legacySession({ sub: 'user_01H4LEGACYLOGOUT', email: 'legacy@example.com' })
    expect(await verify(jwt)).toBe(true)
    await SELF.fetch(`${BASE}/api/logout`, { method: 'POST', headers: { cookie: `auth=${jwt}` } })
    expect(await verify(jwt)).toBe(false)
  })
})

describe('logout reaches the bearer and auth-worker paths too', () => {
  const AUTH_ENV = { WORKOS_CLIENT_ID: 'client_h4' }
  const authWorkerVerify = async (token: string, bindings: Record<string, unknown>) =>
    (await (await authWorker.request('/verify', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ token }) }, bindings)).json()) as { valid: boolean }

  beforeAll(async () => {
    // The auth worker reads id.org.ai's published JWKS (served at auth.headless.ly) and WorkOS's.
    const published = await (await SELF.fetch(`${BASE}/.well-known/jwks.json`)).text()
    fetchMock.get('https://auth.headless.ly').intercept({ path: '/.well-known/jwks.json' }).reply(200, published, { headers: { 'content-type': 'application/json' } }).persist()
    fetchMock.get(WORKOS).intercept({ path: '/sso/jwks/client_h4' }).reply(200, JSON.stringify({ keys: [] }), { headers: { 'content-type': 'application/json' } }).persist()
  })

  it('GET /me with the JWT as a bearer: 200 before logout, 401 after', async () => {
    const { jwt } = await signIn()
    const me = () => SELF.fetch(`${BASE}/me`, { headers: { authorization: `Bearer ${jwt}` } })
    expect((await me()).status).toBe(200)
    await SELF.fetch(`${BASE}/logout`, { method: 'POST', headers: { cookie: `auth=${jwt}` } })
    expect((await me()).status).toBe(401)
  })

  it('the auth worker asks id.org.ai every time: valid before logout, refused after', async () => {
    const { jwt } = await signIn()
    const bound = { ...AUTH_ENV, OAUTH: authService() }
    expect((await authWorkerVerify(jwt, bound)).valid).toBe(true)
    await SELF.fetch(`${BASE}/logout`, { method: 'POST', headers: { cookie: `auth=${jwt}` } })
    expect((await authWorkerVerify(jwt, bound)).valid).toBe(false)
  })

  it('the auth worker without the OAUTH binding refuses a session, live or not, with or without a sid', async () => {
    const { userId, jwt } = await signIn()
    const legacy = await legacySession({ sub: userId, roles: ['member'], permissions: ['org:admin'] })
    for (const token of [jwt, legacy]) expect((await authWorkerVerify(token, AUTH_ENV)).valid).toBe(false)
  })
})

describe('an org switch on a session from before sids', () => {
  const switchOrg = (jwt: string, organizationId: string) =>
    SELF.fetch(`${BASE}/api/session/organization`, {
      method: 'POST',
      headers: { cookie: `auth=${jwt}`, 'content-type': 'application/json' },
      body: JSON.stringify({ organizationId }),
    })

  it('starts a session with a sid and ends the old JWT, so a later logout leaves nothing behind', async () => {
    const userId = 'user_01H4LEGACYSWITCH'
    const legacy = await legacySession({ sub: userId, email: 'switch@example.com', org: { id: 'org_01H4TENANT' } })
    expect(await sessionStatus(legacy)).toBe(200)

    mockMemberships(userId, [{ org: 'org_01H4OTHER', role: 'member' }])
    const res = await switchOrg(legacy, 'org_01H4OTHER')
    expect(res.status).toBe(200)
    const renewed = authCookie(res)
    expect(decodeJwt(renewed).sid).toMatch(/^bs_/)
    expect(decodeJwt(renewed).org.id).toBe('org_01H4OTHER')

    // The old JWT is dead at once, everywhere; the new session is live.
    expect(await sessionStatus(legacy)).toBe(401)
    expect(await verify(legacy)).toBe(false)
    expect(await sessionStatus(renewed)).toBe(200)

    await SELF.fetch(`${BASE}/logout`, { method: 'POST', headers: { cookie: `auth=${renewed}` } })
    expect(await sessionStatus(renewed)).toBe(401)
    expect(await sessionStatus(legacy)).toBe(401)
  })

  it('a revoke-all that lands mid-switch ends the session the switch minted for a pre-sid JWT', async () => {
    const E = env as unknown as Env
    const userId = 'user_01H4RACELEGACY'
    const identityId = `human:${userId}`
    const legacy = await legacySession({ sub: userId })
    expect(await sessionStatus(legacy)).toBe(200)

    // The route has checked `legacy` and is asking WorkOS; revoke-all runs; then the mint.
    await getStubForIdentity(E, identityId).revokeAllBrowserSessions(identityId)
    const minted = await mintSessionJwt(E, { sub: userId } as never)
    expect(await sessionStatus(minted)).toBe(200)

    expect(await settleOrgSwitch(E, legacy, minted, { hadSid: false })).toBe(false)
    expect(await sessionStatus(minted)).toBe(401)
    expect(await sessionStatus(legacy)).toBe(401)
  })

  it('a logout that lands mid-switch leaves a sid session no live JWT', async () => {
    const E = env as unknown as Env
    const { userId, jwt } = await signIn()
    await SELF.fetch(`${BASE}/logout`, { method: 'POST', headers: { cookie: `auth=${jwt}` } })
    // Re-signed on the same, now revoked, record.
    const resigned = await mintSessionJwt(E, { sub: userId } as never, { sid: decodeJwt(jwt).sid })
    expect(await settleOrgSwitch(E, jwt, resigned, { hadSid: true })).toBe(false)
    expect(await sessionStatus(resigned)).toBe(401)
  })

  it('a session that has a sid keeps it across the switch', async () => {
    const { userId, jwt } = await signIn()
    mockMemberships(userId, [{ org: 'org_01H4OTHER', role: 'member' }])
    const res = await switchOrg(jwt, 'org_01H4OTHER')
    expect(res.status).toBe(200)
    expect(decodeJwt(authCookie(res)).sid).toBe(decodeJwt(jwt).sid)
    expect(await sessionStatus(jwt)).toBe(200)
  })
})

describe('SESSION_JWT_AUDIENCE=off signs the session without aud', () => {
  it('the JWT has a sid and no aud, verifies, and is still revocable', async () => {
    const off = { ...(env as unknown as Env), SESSION_JWT_AUDIENCE: 'off' }
    const jwt = await mintSessionJwt(off, { sub: 'user_01H4NOAUD' } as never)
    const claims = decodeJwt(jwt)
    expect(claims.sid).toMatch(/^bs_/)
    expect('aud' in claims).toBe(false)
    expect(await sessionStatus(jwt)).toBe(200)

    await SELF.fetch(`${BASE}/logout`, { method: 'POST', headers: { cookie: `auth=${jwt}` } })
    expect(await sessionStatus(jwt)).toBe(401)
    expect(await verify(jwt)).toBe(false)
  })
})

describe('freezing an identity revokes its sessions', () => {
  it('every session of a frozen identity is refused, with or without a sid', async () => {
    const { userId, jwt } = await signIn()
    const legacy = await legacySession({ sub: userId })
    // Checked before the freeze without going through AuthService, whose
    // cache would hold the answer for SESSION_CACHE_TTL_SECONDS: freeze can't
    // name the tokens to evict, so that brief window is the accepted bound.
    for (const token of [jwt, legacy]) {
      expect((await SELF.fetch(`${BASE}/api/session`, { headers: { cookie: `auth=${token}` } })).status).toBe(200)
    }

    await getStubForIdentity(env as unknown as Env, `human:${userId}`).freezeIdentity(`human:${userId}`)

    expect(await verify(jwt)).toBe(false)
    expect(await verify(legacy)).toBe(false)
    for (const token of [jwt, legacy]) {
      expect((await SELF.fetch(`${BASE}/api/session`, { headers: { cookie: `auth=${token}` } })).status).toBe(401)
    }
    expect(await resolveIdentityId(new Request(`${BASE}/x`, { headers: { cookie: `auth=${jwt}` } }), env as unknown as Env)).toBeNull()
  })
})

/** POST the admin route as a WorkOS-validated platform key, a signed-in person, or nobody. */
function revokeAllAs(who: { key: true } | { user: string } | null, userId: string): Promise<Response> {
  const app = new Hono<{ Bindings: Env; Variables: Variables }>()
  app.use('*', async (c, next) => {
    if (who && 'key' in who) {
      c.set('auth', { authenticated: true, identityId: 'apik_platform', level: 2, scopes: [], capabilities: [] } as never)
      c.set('identity', { id: 'apik_platform', type: 'service', name: 'k', verified: true, level: 2, claimStatus: 'claimed', credential: 'workos-key' } as never)
    } else if (who) {
      c.set('auth', { authenticated: true, identityId: `human:${who.user}`, level: 2, scopes: [], capabilities: [] } as never)
      c.set('identityStub', { oauthStorageOp: async () => ({ value: { workosUserId: who.user } }) } as never)
    } else {
      c.set('auth', { authenticated: false, level: 0, scopes: [], capabilities: [] } as never)
    }
    await next()
  })
  app.route('', workosRoutes)
  return Promise.resolve(app.fetch(new Request(`${BASE}/api/users/${userId}/sessions/revoke`, { method: 'POST' }), { ...(env as unknown as Env), WORKOS_API_KEY: 'sk_test_platform' }))
}

async function sessionStatus(jwt: string): Promise<number> {
  return (await SELF.fetch(`${BASE}/api/session`, { headers: { cookie: `auth=${jwt}` } })).status
}

describe('an admin can end every session of one person (GHSA-f9gp-qjm8-vj82)', () => {
  it('a platform caller revokes them all, with or without a sid; the person can sign in again', async () => {
    const { userId, jwt } = await signIn()
    const legacy = await legacySession({ sub: userId })
    const bystander = await signIn()
    for (const token of [jwt, legacy]) expect(await sessionStatus(token)).toBe(200)

    const res = await revokeAllAs({ key: true }, userId)
    expect(res.status).toBe(200)
    expect(await res.json()).toMatchObject({ ok: true, userId, revoked: 1 })

    for (const token of [jwt, legacy]) {
      expect(await sessionStatus(token)).toBe(401)
      expect(await verify(token)).toBe(false)
    }
    // Nobody else is signed out, and the account is not frozen.
    expect(await verify(bystander.jwt)).toBe(true)
    const again = await mintSessionJwt(env as unknown as Env, { sub: userId } as never)
    expect(await verify(again)).toBe(true)
  })

  it('a revoked session cannot renew itself through the org switch', async () => {
    const { userId, jwt } = await signIn()
    expect((await revokeAllAs({ key: true }, userId)).status).toBe(200)
    const renew = await SELF.fetch(`${BASE}/api/session/organization`, {
      method: 'POST',
      headers: { cookie: `auth=${jwt}`, 'content-type': 'application/json' },
      body: JSON.stringify({ organizationId: 'org_01H4TENANT' }),
    })
    expect(renew.status).toBe(401)
    expect(renew.headers.getSetCookie().some((l) => l.startsWith('auth=') && l.length > 'auth=;'.length && !/Max-Age=0/i.test(l))).toBe(false)
  })

  it('a person may end their own sessions; another person may not; anonymous is 401', async () => {
    const { userId, jwt } = await signIn()

    expect((await revokeAllAs(null, userId)).status).toBe(401)
    mockMemberships('user_01H4SOMEONEELSE', [{ org: 'org_01H4TENANT', role: 'admin' }])
    expect((await revokeAllAs({ user: 'user_01H4SOMEONEELSE' }, userId)).status).toBe(403)
    expect(await sessionStatus(jwt)).toBe(200)

    mockMemberships(userId, [{ org: 'org_01H4TENANT', role: 'member' }])
    expect((await revokeAllAs({ user: userId }, userId)).status).toBe(200)
    expect(await sessionStatus(jwt)).toBe(401)
  })

  it('a platform-org admin is a platform caller; a malformed user id is refused', async () => {
    const { userId, jwt } = await signIn()
    mockMemberships('user_01H4PLATFORMADMIN', [{ org: PLATFORM_ORG, role: 'admin' }])
    expect((await revokeAllAs({ user: 'user_01H4PLATFORMADMIN' }, userId)).status).toBe(200)
    expect(await sessionStatus(jwt)).toBe(401)
    expect((await revokeAllAs({ key: true }, 'human:x')).status).toBe(400)
  })
})

describe('privileged roles are re-read, not trusted from the token', () => {
  it('a superadmin removed from the platform org loses platformRole on the very next check', async () => {
    const { userId, jwt } = await signIn(PLATFORM_ORG)
    expect(decodeJwt(jwt).platformRole).toBe('superadmin')

    mockMemberships(userId, [{ org: PLATFORM_ORG, role: 'admin' }])
    expect(await authService().isPlatformAdmin(jwt)).toBe(true)

    mockMemberships(userId, [{ org: 'org_01H4ELSEWHERE', role: 'member' }])
    expect(await authService().isPlatformAdmin(jwt)).toBe(false)
  })

  it('an inactive platform membership is not superadmin', async () => {
    const { userId, jwt } = await signIn(PLATFORM_ORG)
    mockMemberships(userId, [{ org: PLATFORM_ORG, role: 'admin', status: 'inactive' }])
    expect(await authService().isPlatformAdmin(jwt)).toBe(false)
  })

  it('a pre-sid session claiming superadmin is re-read the same way', async () => {
    const jwt = await legacySession({ sub: 'user_01H4LEGACYADMIN', org: { id: PLATFORM_ORG }, platformRole: 'superadmin' })
    mockMemberships('user_01H4LEGACYADMIN', [])
    expect(await authService().isPlatformAdmin(jwt)).toBe(false)
  })

  function mockMembershipsFailure(userId: string, status: number) {
    fetchMock
      .get(WORKOS)
      .intercept({ method: 'GET', path: '/user_management/organization_memberships', query: { user_id: userId, limit: '100' } })
      .reply(status, '')
  }

  it('a WorkOS error does not strip a superadmin whose membership was just read', async () => {
    const { userId, jwt } = await signIn(PLATFORM_ORG)
    mockMemberships(userId, [{ org: PLATFORM_ORG, role: 'admin' }])
    expect(await authService().isPlatformAdmin(jwt)).toBe(true)

    for (const status of [429, 500]) {
      mockMembershipsFailure(userId, status)
      expect(await authService().isPlatformAdmin(jwt)).toBe(true)
    }

    // WorkOS answers again: its answer wins over the remembered one.
    mockMemberships(userId, [{ org: 'org_01H4ELSEWHERE', role: 'member' }])
    expect(await authService().isPlatformAdmin(jwt)).toBe(false)
    mockMembershipsFailure(userId, 500)
    expect(await authService().isPlatformAdmin(jwt)).toBe(false)
  })

  it('a WorkOS error keeps a tenant admin their role and permissions for the same window', async () => {
    const userId = 'user_01H4STALEADMIN'
    const jwt = await legacySession({ sub: userId, org: { id: 'org_01H4TENANTADMIN' }, roles: ['admin'], permissions: ['org:admin'] })
    mockMemberships(userId, [{ org: 'org_01H4TENANTADMIN', role: 'admin' }])
    expect((await authService().verifyToken(jwt)).valid).toBe(true)

    mockMembershipsFailure(userId, 429)
    const result = await authService().verifyToken(jwt)
    expect(result.valid).toBe(true)
    if (result.valid) {
      expect(result.user.roles).toEqual(['admin'])
      expect(result.user.permissions).toEqual(['org:admin'])
    }
  })

  it('with no recent answer a WorkOS error drops the privilege (fails closed)', async () => {
    const { userId, jwt } = await signIn(PLATFORM_ORG)
    mockMembershipsFailure(userId, 500)
    expect(await authService().isPlatformAdmin(jwt)).toBe(false)

    // A remembered answer that is forgotten (or too old) no longer stands in.
    mockMemberships(userId, [{ org: PLATFORM_ORG, role: 'admin' }])
    expect(await authService().isPlatformAdmin(jwt)).toBe(true)
    clearLastKnownMemberships()
    mockMembershipsFailure(userId, 500)
    expect(await authService().isPlatformAdmin(jwt)).toBe(false)
  })

  it('a tenant admin demoted to member loses the admin role', async () => {
    const { userId, jwt } = await signIn('org_01H4TENANTADMIN')
    const legacy = await legacySession({ sub: userId, org: { id: 'org_01H4TENANTADMIN' }, roles: ['admin'], permissions: ['org:admin'] })
    mockMemberships(userId, [{ org: 'org_01H4TENANTADMIN', role: 'member' }])
    const result = await authService().verifyToken(legacy)
    expect(result.valid).toBe(true)
    if (result.valid) {
      expect(result.user.roles).toEqual(['member'])
      expect(result.user.permissions).toEqual([])
    }
    expect(decodeJwt(jwt).sub).toBe(userId)
  })
})

describe('the session cookie is not shared with tenant hosts', () => {
  it('hosts on shared base zones and multi-tenant platform zones get a host-only cookie', () => {
    expect(getRootDomain('acme.svc.st')).toBeNull()
    expect(getRootDomain('svc.st')).toBeNull()
    expect(getRootDomain('api.sb')).toBeNull()
    expect(getRootDomain('acme.api.sb')).toBeNull()
    expect(getRootDomain('acme.hq.com.ai')).toBeNull()
    expect(getRootDomain('foo.workers.do')).toBeNull()
    expect(getRootDomain('dotdo.workers.dev')).toBeNull()
    // workers.dev is a public suffix: one account's scripts share its subdomain, as browsers already enforce.
    expect(getRootDomain('preview.dotdo.workers.dev')).toBe('.dotdo.workers.dev')
    // A Startup's own subdomains still share its cookie, never its neighbours'.
    expect(getRootDomain('auth.acme.svc.st')).toBe('.acme.svc.st')
  })

  it('estate apexes keep their shared cookie (auth.<apex> to apex)', () => {
    expect(getRootDomain('auth.headless.ly')).toBe('.headless.ly')
    expect(getRootDomain('auth.startups.new')).toBe('.startups.new')
    expect(getRootDomain('oauth.do')).toBe('.oauth.do')
    expect(getRootDomain('id.org.ai')).toBeNull()
    expect(getRootDomain('auth.org.ai')).toBeNull()
  })

  it('a sign-in completed on a tenant host sets a host-only cookie and clears the old parent-domain one', async () => {
    const origin = 'https://acme.svc.st'
    const login = await SELF.fetch(`${origin}/login?provider=GitHubOAuth&continue=%2Fapp`, { redirect: 'manual' })
    expect(login.status).toBe(302)
    const state = new URL(login.headers.get('location')!).searchParams.get('state')!
    mockWorkOSAuthenticate('org_01H4TENANT')
    const cb = await SELF.fetch(`${BASE}/api/callback?code=wos_code&state=${encodeURIComponent(state)}`, { redirect: 'manual' })
    const bounce = new URL(cb.headers.get('location')!)
    expect(bounce.origin).toBe(origin)
    const redeem = await SELF.fetch(`${origin}/callback?_auth_code=${bounce.searchParams.get('_auth_code')}`, { redirect: 'manual' })
    expect(redeem.status).toBe(302)
    const lines = setCookieLines(redeem)
    const set = lines.find((l) => /^auth=[^;]+;/.test(l) && !/Max-Age=0/.test(l))!
    expect(set).toBeTruthy()
    expect(set).not.toMatch(/Domain=/i)
    expect(lines.some((l) => l.startsWith('auth=;') && /Domain=\.svc\.st/.test(l) && /Max-Age=0/.test(l))).toBe(true)
  })
})
