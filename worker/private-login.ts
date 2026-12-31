/**
 * Unmounted, private Test only. One isolated IDENTITY namespace and one
 * operator-approved buyer Host per deployment. No production login fallback.
 */
import { buildWorkOSAuthUrl, exchangeWorkOSCode } from '../src/sdk/workos/upstream'
import { SigningKeyManager } from '../src/sdk/jwt/signing'
import { getStubForIdentity } from './middleware/tenant'
import { mintSessionJwt, verifyLiveSessionJwt, sessionIdentityId } from './utils/session'
import { buildAuthCookieHeaders, buildClearAuthCookieHeaders } from './utils/cookies'
import type { Env } from './types'
import { linkedCookie, linkedURL } from './linked-request'

export interface TestLoginApproval {
  environment: 'test'
  privateIngress: true
  issuer: string
  origin: string
  // Exact Platform assignment key, including account, tenant, namespace and revision.
  binding: string
  organization: string
  validUntil: number
  providerEnvironment: 'test'
  clientId: string
  registeredCallback: string
}

export type LinkedApproval = Omit<TestLoginApproval, 'binding' | 'origin' | 'organization'> & { generation: string }
type Approval = Omit<LinkedApproval, 'generation'> & { generation?: string } & Partial<Pick<TestLoginApproval, 'binding' | 'origin' | 'organization'>>
type Provider = { testClientId: string; testApiKey: string }

interface Flow {
  origin: string
  assignment: string
  browser: string
  until: number
}
interface ReturnTicket extends Flow {
  organization?: string
  subject: string
}

const flags = 'Path=/; Secure; HttpOnly; SameSite=Lax'
const marker = '__Host-id-test'
const hidden = { 'cache-control': 'private, no-store', 'referrer-policy': 'no-referrer' }
const deny = (status = 403) => new Response(null, { status, headers: hidden })
const opaque = /^[0-9a-f-]{36}$/
const tokenPattern = /^[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+$/
const originPattern = /^https:\/\/(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/
function testOrigin(value: string) {
  return originPattern.test(value) && new URL(value).origin === value &&
    !['https://id.org.ai', 'https://oauth.dotdo.workers.dev'].includes(value)
}

function response(status: number, location?: string, cookies: string[] = []) {
  const headers = new Headers(hidden)
  if (location) headers.set('location', location)
  for (const cookie of cookies) headers.append('set-cookie', cookie)
  return new Response(null, { status, headers })
}

function onlyCookie(request: Request, name: string) {
  const parts = request.headers.get('cookie')?.split(/;\s*/).filter(pair =>
    pair.startsWith(name + '=') || pair.startsWith(name + '.'))
  return parts?.length === 1 && parts[0]!.startsWith(name + '=') ? parts[0]!.slice(name.length + 1) : ''
}

function key(approval: Approval) {
  return JSON.stringify([approval.issuer, approval.origin, approval.binding, approval.organization,
    approval.clientId, approval.validUntil])
}

// A trusted host owner supplies the current registration and assignment.
// The caller must not take these or provider credentials from HTTP.
export function privateLogin(env: Env, read: () => TestLoginApproval | null | Promise<TestLoginApproval | null>,
  provider: Provider) {
  return login(env, read, provider)
}

// For the linked build only, derive browser origin from the actual inbound
// Request. Service-level configuration supplies no origin, actor or tenant.
export function linkedLogin(env: Env, read: () => Promise<LinkedApproval | null>,
  provider: Provider, request: Request) {
  const url = linkedURL(request)
  if (!url) throw Error('Invalid linked request')
  const handler = login(env, read, provider, url)
  return {
    fetch: (input: Request) => input === request ? handler.fetch(request) : deny(),
    verifyRequest: () => handler.verifyToken(linkedCookie(request, '__Host-auth')),
  }
}

function login(env: Env, read: () => Approval | null | Promise<Approval | null>, provider: Provider, linked?: URL) {
  const cookieName = linked ? '__Host-auth' : 'auth'
  const cookie = linked ? linkedCookie : onlyCookie
  const prefix = linked ? 'linked:' : ''
  async function approved() {
    const a = await read()
    if (!a || a.environment !== 'test' || a.privateIngress !== true || a.providerEnvironment !== 'test' ||
        !Number.isSafeInteger(a.validUntil) || a.validUntil <= Date.now() ||
        !testOrigin(a.issuer) ||
        a.registeredCallback !== a.issuer + '/api/callback' ||
        !/^client_[a-zA-Z0-9_-]+$/.test(a.clientId) || a.clientId !== provider.testClientId ||
        !provider.testApiKey?.startsWith('sk_test_')) throw Error('No Test approval')
    if (linked) {
      if (Object.keys(a).sort().join(',') !== 'clientId,environment,generation,issuer,privateIngress,providerEnvironment,registeredCallback,validUntil' ||
          typeof a.generation !== 'string' || !/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(a.generation) ||
          (linked.origin === a.issuer && linked.pathname !== '/api/callback')) throw Error('Invalid linked service')
      return { ...a, origin: linked.origin }
    }
    if (!a.origin || !testOrigin(a.origin) || a.origin === a.issuer ||
        !a.organization || !/^org_[a-zA-Z0-9_-]+$/.test(a.organization) ||
        typeof a.binding !== 'string' || !a.binding.trim() || a.binding.length > 512) throw Error('No Test approval')
    return { ...a, origin: a.origin }
  }

  async function context() {
    const a = { ...await approved() }
    // The provider callback runs on the issuer, not on the initiating
    // host. State carries the server-recorded origin, while the service
    // policy (including expiry) must still match at every step.
    const scope = (approval: Approval) => linked
      ? JSON.stringify(['linked-v1', approval.issuer, approval.clientId, approval.generation, approval.validUntil])
      : key(approval)
    const assignment = scope(a)
    const sessionScope = linked ? JSON.stringify([assignment, a.origin]) : assignment
    const current = async () => scope(await approved()) === assignment
    const store = getStubForIdentity(env, 'private-login')
    // A separate operator provisions one Test key set before opening ingress.
    // Never initialize or rotate it from a login or a verification request.
    const keys = new SigningKeyManager(async op => {
      if (op.op !== 'get') throw Error('Read-only Test signing keys')
      const result = await store.oauthStorageOp(op)
      if (!Array.isArray(result.value) || !result.value.length) throw Error('Missing Test signing keys')
      return result
    }, 'private-test-signing-keys')
    // IdentityDO storage has no TTL. Sweep a bounded batch of abandoned
    // records on the next admission and reject an overflowing queue.
    async function remember(prefix: string, id: string, value: Flow) {
      const { entries } = await store.oauthStorageOp({ op: 'list', options: { prefix, limit: 65 } })
      let active = 0
      for (const [key, row] of entries as Array<[string, Flow]>) {
        if (row.until > Date.now()) active++
        else await store.oauthStorageOp({ op: 'delete', key })
      }
      if (active >= 64 || !await current()) throw Error('Test login unavailable')
      await store.oauthStorageOp({ op: 'put', key: prefix + id, value })
    }
    const isolated = { issuer: a.issuer, keys, lifetime: Math.min(900, Math.floor((a.validUntil - Date.now()) / 1000)) }
    async function session(token: string) {
      if (!tokenPattern.test(token) || !await current()) return null
      const p = await verifyLiveSessionJwt(env, token, isolated)
      if (!p?.sub || !p.sid || p.assignment !== sessionScope || (!linked && p.org_id !== a.organization) ||
          (p.org_id !== undefined && (typeof p.org_id !== 'string' || !/^org_[a-zA-Z0-9_-]+$/.test(p.org_id))) ||
          !await current()) return null
      if (typeof p.sid !== 'string' || typeof p.exp !== 'number' || p.exp * 1000 <= Date.now()) return null
      return { user: { id: p.sub, ...(p.org_id ? { organizationId: p.org_id } : {}) }, sid: p.sid }
    }
    async function revoke(live: { user: { id: string }; sid: string }) {
      const identityId = sessionIdentityId(live.user.id)
      const identity = getStubForIdentity(env, identityId)
      const input = { identityId, sid: live.sid }
      await identity.revokeBrowserSession(input)
      const check = await identity.checkBrowserSession(input)
      return check.valid === false && check.reason === 'revoked'
    }
    return { a, assignment, sessionScope, current, store, isolated, session, remember, revoke }
  }

  // Bind as AuthService.verifyToken on the private issuer only.
  async function verifyToken(token: string) {
    try {
      const { session } = await context()
      const user = (await session(token))?.user
      if (user) return { valid: true, user } as const
    } catch { /* unavailable issuer or registry */ }
    return { valid: false } as const
  }

  async function fetch(request: Request) {
    try {
      const { a, assignment, sessionScope, current, store, isolated, session, remember, revoke } = await context()
      const url = new URL(request.url)
      if (request.headers.has('authorization') || url.username || url.password || url.hash ||
          (request.headers.has('host') && request.headers.get('host') !== url.host)) return deny()
      const get = request.method === 'GET'
      if (get && (url.href === a.origin + '/login' || (linked && url.href === a.origin + '/auth'))) {
        const state = crypto.randomUUID()
        const browser = crypto.randomUUID()
        const flow: Flow = { origin: a.origin, assignment, browser, until: Date.now() + 300_000 }
        const destination = buildWorkOSAuthUrl(a.clientId, a.registeredCallback, state)
        await remember(prefix + 'login:', state, flow)
        return await current() ? response(302, destination, [marker + '=' + browser + '; ' + flags + '; Max-Age=300']) : deny()
      }
      const params = url.searchParams
      if (get && url.origin + url.pathname === a.registeredCallback) {
        const state = params.get('state') ?? ''
        const code = params.get('code')
        if (!opaque.test(state) || !code || params.size !== 2) return deny()
        const flow = (await store.takeOnce({ key: prefix + 'login:' + state })).value as Flow | undefined
        if (!flow || flow.assignment !== assignment || (linked ? !flow.origin || flow.origin === a.issuer ||
            new URL(flow.origin).origin !== flow.origin || !flow.origin.startsWith('https://') : flow.origin !== a.origin) ||
            !await current() || !(flow.until > Date.now())) return deny()
        const result = await exchangeWorkOSCode(a.clientId, provider.testApiKey, code)
        const organization = result.user.organization_id
        if (!await current() || flow.until <= Date.now() || !result.access_token ||
            (!linked && organization !== a.organization) ||
            (organization !== undefined && (typeof organization !== 'string' || !/^org_[a-zA-Z0-9_-]+$/.test(organization))) ||
            (result.organization_id !== undefined && result.organization_id !== organization) ||
            !/^user_[a-zA-Z0-9_-]+$/.test(result.user.id)) return deny()
        // Never persist a WorkOS token, profile or signed session in the ticket.
        const ticket = crypto.randomUUID()
        const value: ReturnTicket = { ...flow, organization, subject: result.user.id, until: Math.min(flow.until, Date.now() + 60_000) }
        await remember(prefix + 'return:', ticket, value)
        return await current() ? response(302, flow.origin + '/callback?_auth_code=' + ticket) : deny()
      }
      if (get && url.origin === a.origin && url.pathname === '/callback') {
        const ticket = params.get('_auth_code') ?? ''
        const browser = cookie(request, marker)
        if (!opaque.test(ticket) || params.size !== 1 || !opaque.test(browser)) return deny()
        const value = (await store.takeOnce({ key: prefix + 'return:' + ticket })).value as ReturnTicket | undefined
        if (!value || value.assignment !== assignment || value.origin !== a.origin || value.browser !== browser ||
            !await current() || !(value.until > Date.now()) || isolated.lifetime <= 0) return deny()
        const token = await mintSessionJwt(env, { sub: value.subject, org_id: value.organization, assignment: sessionScope }, { isolated })
        const cookies = linked ? [cookieName + '=' + token + '; ' + flags + '; Max-Age=' + isolated.lifetime] :
          buildAuthCookieHeaders(token, { secure: true, domain: null, maxAge: isolated.lifetime })
        const live = await session(token)
        if (cookies.length !== 1 || !live || value.until <= Date.now()) {
          if (live) await revoke(live)
          return deny()
        }
        return response(302, a.origin + '/account', [marker + '=; ' + flags + '; Max-Age=0', ...cookies])
      }
      const token = cookie(request, cookieName)
      if (get && url.href === a.origin + '/api/session') {
        const user = (await session(token))?.user
        return user ? Response.json({ user, organizationId: user.organizationId }, { headers: hidden }) : deny(401)
      }
      if (request.method === 'POST' && url.href === a.origin + '/logout' &&
          request.headers.get('origin') === a.origin) {
        const live = await session(token)
        if (!live || !await revoke(live) || !await current()) return deny()
        return response(200, undefined, linked ? [cookieName + '=; ' + flags + '; Max-Age=0'] :
          buildClearAuthCookieHeaders({ secure: true, domain: null }))
      }
      return deny()
    } catch { return deny() }
  }

  return { fetch, verifyToken }
}
