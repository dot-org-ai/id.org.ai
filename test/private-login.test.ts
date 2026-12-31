import { describe, it, expect, beforeAll, afterAll, beforeEach, vi } from 'vitest'
import { createExecutionContext, env, fetchMock } from 'cloudflare:test'
import { generateSigningKey, serializeSigningKey } from '../src/sdk/jwt/signing'
import { privateLogin, type TestLoginApproval } from '../worker/private-login'
import { AuthRPC } from '../workers/auth/private'
import type { Env } from '../worker/types'
import { getStubForIdentity } from '../worker/middleware/tenant'
import { verifyLiveSessionJwt } from '../worker/utils/session'

const owner = env as unknown as Env
const origin = 'https://buyer.private.test'
const issuer = 'https://issuer.private.test'
const organization = 'org_private'
const subject = 'user_private'
const clientId = 'client_private'
const provider = { testClientId: clientId, testApiKey: 'sk_test_offline' }
const approved = (): TestLoginApproval => ({
  issuer, origin, organization, clientId, registeredCallback: issuer + '/api/callback',
  environment: 'test', providerEnvironment: 'test', privateIngress: true,
  binding: JSON.stringify(['sandbox', 'account', 'buyer.private.test', 'patent-click-test', 'legal', 'site', 'v1', null]),
  validUntil: Date.now() + 600_000,
})

function mockProvider(org = organization) {
  fetchMock.get('https://api.workos.com')
    .intercept({ method: 'POST', path: '/user_management/authenticate' })
    .reply(200, JSON.stringify({ user: { id: subject, email: 'test@example.invalid' }, organization_id: org,
      access_token: 'test_only', authentication_method: 'GitHubOAuth' }),
    { headers: { 'content-type': 'application/json' } })
}

function fixture() {
  const approval = approved()
  const instance = () => privateLogin(owner, () => approval, provider)
  // Recreate the adapter at every step. Only IdentityDO persists.
  const get = (url: string, cookie = '') => instance().fetch(new Request(url, { headers: { cookie } }))
  const logout = (cookie: string, from = origin) => instance().fetch(new Request(origin + '/logout', {
    method: 'POST', headers: { cookie, origin: from },
  }))
  async function login() {
    const res = await get(origin + '/login')
    expect(res.status).toBe(302)
    const destination = new URL(res.headers.get('location')!)
    expect(destination.origin + destination.pathname).toBe('https://api.workos.com/user_management/authorize')
    expect(destination.searchParams.get('redirect_uri')).toBe(issuer + '/api/callback')
    expect(destination.searchParams.get('client_id')).toBe(clientId)
    const marker = res.headers.getSetCookie()[0]!.split(';')[0]!
    const state = destination.searchParams.get('state')!
    return { marker, state, callback: issuer + '/api/callback?code=example&state=' + state }
  }
  async function exchange() {
    const attempt = await login()
    mockProvider()
    const res = await get(attempt.callback)
    expect(res.status).toBe(302)
    expect(res.headers.get('set-cookie')).toBeNull()
    const url = res.headers.get('location')!
    expect(url.startsWith(origin + '/callback?_auth_code=')).toBe(true)
    return { ...attempt, url }
  }
  async function signIn() {
    const { url, marker } = await exchange()
    const res = await get(url, marker)
    expect(res.status).toBe(302)
    expect(res.headers.get('location')).toBe(origin + '/account')
    const header = res.headers.getSetCookie().find(value => value.startsWith('auth='))!
    expect(header).not.toContain('Domain=')
    for (const flag of ['Secure', 'SameSite=Lax', 'HttpOnly', 'Path=/']) expect(header.includes(flag)).toBe(true)
    return header.split(';')[0]!
  }
  return { approval, instance, get, logout, login, exchange, signIn }
}

beforeEach(async () => {
  await getStubForIdentity(owner, 'private-login').oauthStorageOp({
    op: 'put', key: 'private-test-signing-keys', value: [await serializeSigningKey(await generateSigningKey())],
  })
})

beforeAll(() => { fetchMock.activate(); fetchMock.disableNetConnect() })
afterAll(() => { fetchMock.deactivate() })

describe('one isolated Test issuer for a registered host', () => {
  it('matches Platform AuthRPC and API session, then denies both after same-origin logout', async () => {
    const { get, logout, instance, signIn } = fixture()
    const cookie = await signIn()
    const token = cookie.slice(5)
    const rpc = new AuthRPC(createExecutionContext(), { OAUTH: instance(), WORKOS_CLIENT_ID: clientId } as never)
    const user = { id: subject, organizationId: organization }
    const account = await get(origin + '/api/session', cookie)
    expect(account.status).toBe(200)
    expect(await account.json()).toEqual({ user, organizationId: organization })
    expect(await rpc.authenticate(null, cookie)).toEqual({ ok: true, user })
    expect((await rpc.authenticate('Bearer ignored', cookie)).ok).toBe(false)
    expect((await rpc.authenticate(null, cookie + '; ' + cookie)).ok).toBe(false)
    expect(await verifyLiveSessionJwt(owner, token)).toBeNull()
    expect((await logout(cookie, issuer)).status).toBe(403)
    expect((await get(origin + '/logout', cookie)).status).toBe(403)
    expect((await logout(cookie)).status).toBe(200)
    expect((await get(origin + '/api/session', cookie)).status).toBe(401)
    expect((await rpc.authenticate(null, cookie)).ok).toBe(false)
  })

  it('requires a prior Test registration, exact audience and matching private provider', async () => {
    const { get } = fixture()
    const run = (a: TestLoginApproval | null, credentials = provider) =>
      privateLogin(owner, () => a, credentials).fetch(new Request(origin + '/login'))
    expect((await run(null)).status).toBe(403)
    for (const patch of [{ privateIngress: false }, { environment: 'live' }, { providerEnvironment: 'live' },
      { validUntil: 0 }, { binding: '' }, { organization: '' }, { clientId: 'client_other' },
      { registeredCallback: 'https://id.org.ai/api/callback' }]) {
      expect((await run({ ...approved(), ...patch } as TestLoginApproval)).status).toBe(403)
    }
    for (const other of ['https://id.org.ai', 'https://oauth.dotdo.workers.dev', origin, 'http://issuer.private.test',
      issuer + '.', issuer + '/', issuer + ':8443', issuer + '/other']) {
      expect((await run({ ...approved(), issuer: other, registeredCallback: other + '/api/callback' })).status).toBe(403)
    }
    expect((await run(approved(), { ...provider, testApiKey: 'invalid' })).status).toBe(403)
    for (const url of [origin + '/login?continue=/other', 'https://other.private.test/login', issuer + '/login'])
      expect((await get(url)).status).toBe(403)
  })

  it('accepts each provider state and return exactly once in the initiating browser', async () => {
    const { exchange, get } = fixture()
    const { marker, url, callback } = await exchange()
    expect((await get(callback)).status).toBe(403)
    expect((await get(url)).status).toBe(403)
    expect((await get(url, marker + '; ' + marker)).status).toBe(403)
    expect((await get(url.replace(origin, issuer), marker)).status).toBe(403)
    const outcomes = await Promise.all([get(url, marker), get(url, marker)])
    expect(outcomes.map(r => r.status).sort()).toEqual([302, 403])
    const another = await exchange()
    expect((await get(another.url, marker)).status).toBe(403)
    expect((await get(another.url, another.marker)).status).toBe(403)
  })

  it('rejects another provider organization, expired login state, and expired return', async () => {
    const { login, exchange, get } = fixture()
    const store = getStubForIdentity(owner, 'private-login')
    async function expire(key: string) {
      const { value } = await store.oauthStorageOp({ op: 'get', key })
      await store.oauthStorageOp({ op: 'put', key, value: { ...value as object, until: Date.now() - 1 } })
    }
    const expired = await login()
    await expire('login:' + expired.state)
    expect((await get(expired.callback)).status).toBe(403)
    const other = await login()
    mockProvider('org_other')
    expect((await get(other.callback)).status).toBe(403)
    const { marker, url } = await exchange()
    await expire('return:' + new URL(url).searchParams.get('_auth_code'))
    expect((await get(url, marker)).status).toBe(403)
  })

  it('rechecks assignment on provider exchange, redemption and every protected read', async () => {
    const { get, login, exchange, signIn, instance, approval } = fixture()
    const first = await login()
    expect((await get(first.callback.replace(issuer, origin))).status).toBe(403)
    approval.binding = 'revision-2'
    expect((await get(first.callback)).status).toBe(403)
    const second = await exchange()
    approval.binding = 'revision-3'
    expect((await get(second.url, second.marker)).status).toBe(403)
    const cookie = await signIn()
    expect((await get(origin + '/api/session', cookie)).status).toBe(200)
    approval.binding = 'revision-4'
    expect((await get(origin + '/api/session', cookie)).status).toBe(401)
    expect((await instance().verifyToken(cookie.slice(5))).valid).toBe(false)
  })

  it('does not acknowledge uncertain revocation or consult another key when Test material is missing', async () => {
    const { signIn, get, approval, instance } = fixture()
    const cookie = await signIn()
    for (const mode of ['write', 'read', 'unknown']) {
      let pending = false
      const faulty = { IDENTITY: {
        idFromName: (name: string) => name,
        get(name: string) {
          const actual = getStubForIdentity(owner, name)
          if (name === 'private-login') return actual
          return {
            revokeBrowserSession() {
              pending = true
              if (mode === 'write') throw Error('Write unavailable')
            },
            checkBrowserSession(input: Parameters<typeof actual.checkBrowserSession>[0]) {
              if (!pending) return actual.checkBrowserSession(input)
              if (mode === 'unknown') return { valid: false, reason: 'unknown' }
              throw Error('Read unavailable')
            },
          }
        },
      } } as unknown as Env
      const logout = await privateLogin(faulty, () => approval, provider).fetch(new Request(origin + '/logout', {
        method: 'POST', headers: { cookie, origin },
      }))
      expect(pending).toBe(true)
      expect(logout.status).toBe(403)
      expect(logout.headers.get('set-cookie')).toBeNull()
      expect((await get(origin + '/api/session', cookie)).status).toBe(200)
    }
    const store = getStubForIdentity(owner, 'private-login')
    const key = 'private-test-signing-keys'
    await store.oauthStorageOp({ op: 'delete', key })
    expect((await instance().verifyToken(cookie.slice(5))).valid).toBe(false)
    expect((await get(origin + '/api/session', cookie)).status).toBe(401)
    expect((await store.oauthStorageOp({ op: 'get', key })).value).toBeUndefined()
  })

  it('sweeps abandoned Test state, bounds queued work and reads one key across simultaneous sign-ins', async () => {
    const { exchange, get, login } = fixture()
    const store = getStubForIdentity(owner, 'private-login')
    const key = 'login:abandoned'
    await store.oauthStorageOp({ op: 'put', key, value: { until: 1 } })
    const a = await exchange()
    expect((await store.oauthStorageOp({ op: 'get', key })).value).toBeUndefined()
    const b = await exchange()
    const res = await Promise.all([get(a.url, a.marker), get(b.url, b.marker)])
    for (const r of res) {
      expect(r.status).toBe(302)
      const cookie = r.headers.getSetCookie().find(pair => pair.startsWith('auth='))!.split(';')[0]!
      expect((await get(origin + '/api/session', cookie)).status).toBe(200)
    }
    await login()
    await Promise.all(Array.from({ length: 63 }, (_, i) => store.oauthStorageOp({
      op: 'put', key: 'login:other-' + i, value: { until: Date.now() + 60000 },
    })))
    expect((await get(origin + '/login')).status).toBe(403)
  })

  it('fails closed if an asynchronous registry round trip outlasts the login, return or JWT', async () => {
    const { approval, login, exchange, signIn } = fixture()
    approval.validUntil = Date.now() + 1800_000
    async function delayed(request: Request, at: number, advance: number) {
      const start = Date.now()
      let n = 0
      const clock = vi.spyOn(Date, 'now').mockReturnValue(start)
      try {
        const service = privateLogin(owner, async () => {
          if (++n === at) clock.mockReturnValue(start + advance)
          return approval
        }, provider)
        const res = await service.fetch(request)
        expect(n).toBe(at)
        return res
      } finally { clock.mockRestore() }
    }
    const first = await login()
    expect((await delayed(new Request(first.callback), 2, 301000)).status).toBe(403)
    const { marker, url } = await exchange()
    expect((await delayed(new Request(url, { headers: { cookie: marker } }), 2, 61000)).status).toBe(403)
    const cookie = await signIn()
    const account = new Request(origin + '/api/session', { headers: { cookie } })
    expect((await delayed(account, 3, 901000)).status).toBe(401)
  })
})
