/**
 * Another Worker in the account, with real service bindings to the real Worker
 * (harness/consumer.mjs): AuthService.authenticate over RPC, and the sign-in
 * pages proxied over fetch.
 */
import { beforeAll, describe, expect, inject, it } from 'vitest'
import { Browser } from './harness/browser'
import { deviceGrant, issuerUrl, newOrg, newPerson, signedIn } from './harness/issuer'

/** What the consumer gets. A throw reaches it as an exception, so it fails the test. */
async function authenticate(...args: Array<string | null>): Promise<unknown> {
  const res = await fetch(new URL('/__consumer/authenticate', inject('consumer')), { method: 'POST', body: JSON.stringify({ args }) })
  const { answer, threw } = (await res.json()) as { answer?: unknown; threw?: string }
  if (threw) throw new Error(`authenticate threw: ${threw}`)
  return answer
}
const bearer = (token: string) => authenticate(`Bearer ${token}`, null)
const cookie = (header: string) => authenticate(null, header)

const testRoute = (path: string, body: object) => fetch(issuerUrl(path), { method: 'POST', body: JSON.stringify(body) })
const apiKey = async (identityId: string) => (await (await testRoute('/__test/admin-key', { identityId })).json()) as { id: string; key: string }

let person: Awaited<ReturnType<typeof newPerson>>
let org: string
let browser: Browser
let session: string
beforeAll(async () => {
  person = await newPerson('bound', ['Bea', 'Bound'])
  org = await newOrg('Bound Inc', person, 'admin')
  browser = await signedIn(person.email)
  session = browser.cookie('auth')!
})

describe('authenticate, for a caller who is signed in', () => {
  const signedInAs = () => ({
    ok: true,
    user: { id: person.id, email: person.email, name: 'Bea Bound', organizationId: org, org, roles: ['admin'], permissions: [] },
  })

  it('accepts the browser session as a bearer token or in the auth cookie', async () => {
    expect(await bearer(session)).toEqual(signedInAs())
    expect(await cookie(`auth=${session}`)).toEqual(signedInAs())
    expect(await cookie(`theme=dark; auth=${session}; lang=en`)).toEqual(signedInAs())
  })

  it('accepts a cookie split into auth.0, auth.1, …, also when one part is enough', async () => {
    expect(await cookie(`auth.0=${session}`)).toEqual(signedInAs())
    expect(await cookie(`auth.0=${session.slice(0, 300)}; auth.1=${session.slice(300)}`)).toEqual(signedInAs())
  })

  it('uses the bearer token when there are both', async () => {
    const other = await newPerson('bound-other')
    const theirs = (await signedIn(other.email)).cookie('auth')!
    expect(await authenticate(`Bearer ${session}`, `auth=${theirs}`)).toEqual(signedInAs())
  })

  it('answers the role held in the session’s organization', async () => {
    const member = await newPerson('bound-member', ['Mel', 'Member'])
    const theirs = await newOrg('Member Inc', member, 'member')
    expect(await bearer((await signedIn(member.email)).cookie('auth')!)).toEqual({
      ok: true,
      user: { id: member.id, email: member.email, name: 'Mel Member', organizationId: theirs, org: theirs, roles: ['member'] },
    })
  })

  it('accepts an API key, as the person it belongs to, with its scopes', async () => {
    const { key } = await apiKey(`human:${person.id}`)
    expect(await bearer(key)).toEqual({
      ok: true,
      user: { id: `human:${person.id}`, email: person.email, name: 'Bea Bound', organizationId: 'Bea Bound', org: 'Bea Bound', permissions: ['read', 'write', 'admin'] },
    })
  })

  it('accepts the session token of an anonymous sandbox', async () => {
    const sandbox = (await (await fetch(issuerUrl('/api/provision'), { method: 'POST' })).json()) as { identityId: string; tenantId: string; sessionToken: string }
    const answer = (await bearer(sandbox.sessionToken)) as { user: Record<string, unknown> }
    expect(answer).toMatchObject({ ok: true, user: { id: sandbox.identityId, name: expect.any(String), permissions: expect.arrayContaining(['read', 'write', 'claim']) } })
    expect(answer.user.email).toBeUndefined()
  })
})

describe('authenticate, for a caller who is not', () => {
  const refused = (error: unknown = expect.any(String)) => ({ ok: false, status: 401, error })

  it('answers the same for every way of sending nothing', async () => {
    for (const args of [[], [null, null], ['', ''], [null, 'theme=dark'], ['Basic dXNlcjpwYXNz', null], ['Bearer ', null], [null, 'auth=']]) {
      expect(await authenticate(...args)).toEqual(refused('No credentials provided'))
    }
  })

  it.each(['nonsense', 'a.b.c', 'ses_unknown', 'hly_sk_unknown', 'oai_unknown', 'sk_unknown', 'at_unknown'])('refuses the malformed or unknown token %s, twice', async (token) => {
    // The second answer can come from a cache. It is a refusal too.
    for (const _ of [1, 2]) {
      expect(await bearer(token)).toEqual(refused())
      expect(await cookie(`auth=${token}`)).toEqual(refused())
    }
  })

  it('refuses a session whose signature or claims were changed', async () => {
    const [header, payload, signature] = session.split('.') as [string, string, string]
    const claims = JSON.parse(Buffer.from(payload, 'base64url').toString())
    const altered = Buffer.from(JSON.stringify({ ...claims, sub: 'user_other' })).toString('base64url')
    expect(await bearer(`${header}.${altered}.${signature}`)).toEqual(refused())
    expect(await bearer(`${header}.${payload}.${signature.slice(4)}`)).toEqual(refused())
  })

  it('refuses an expired session', async () => {
    const expired = await (await testRoute('/__test/expired-session', { jwt: session })).text()
    expect(expired.split('.')).toHaveLength(3)
    expect(await bearer(expired)).toEqual(refused())
    expect(await cookie(`auth=${expired}`)).toEqual(refused())
  })

  it('refuses a session that was signed out, as a bearer token and as a cookie', async () => {
    const leaving = await signedIn(person.email)
    const copy = leaving.cookie('auth')!
    expect((await leaving.request(issuerUrl('/api/logout'), { method: 'POST' })).status).toBe(200)
    expect(await bearer(copy)).toEqual(refused('Session revoked'))
    expect(await cookie(`auth=${copy}`)).toEqual(refused('Session revoked'))
  })

  it('refuses a revoked API key', async () => {
    const { id, key } = await apiKey(`human:${person.id}`)
    const gone = await fetch(issuerUrl(`/api/keys/${id}`), { method: 'DELETE', headers: { authorization: `Bearer ${key}`, 'x-test-native-keys': '1' } })
    expect(gone.status).toBe(200)
    expect(await bearer(key)).toEqual(refused())
  })

  it('refuses an OAuth client’s access token and id_token: they are not the person’s session', async () => {
    const { access_token, id_token } = await deviceGrant('auto_dev_cli', browser)
    expect(await bearer(access_token)).toEqual(refused())
    expect(id_token!.split('.')).toHaveLength(3)
    expect(await bearer(id_token!)).toEqual(refused())
  })
})

/** A request a visitor makes to the consumer's own host, which proxies it. */
const visit = (path: string, headers: Record<string, string> = {}, init: RequestInit = {}) => fetch(new URL(path, inject('consumer')), { ...init, redirect: 'manual', headers })

describe('proxying to the Worker with the visitor’s cookie', () => {
  it('/me answers who the cookie belongs to, or 401', async () => {
    for (const sent of [`auth=${session}`, `auth.0=${session}`]) {
      const me = await visit('/me', { cookie: sent })
      expect(me.status).toBe(200)
      expect(await me.json()).toMatchObject({ id: person.id, email: person.email, name: 'Bea Bound', organizationId: org, org, roles: ['admin'] })
    }
    for (const sent of ['', 'auth=nonsense', 'auth=a.b.c']) expect((await visit('/me', { cookie: sent })).status).toBe(401)
  })

  it('/login sends someone already signed in straight back to the consumer', async () => {
    const res = await visit('/login?continue=%2Fapp', { cookie: `auth=${session}`, 'x-visited-host': 'app.example.com' })
    expect([res.status, res.headers.get('location')]).toEqual([302, 'https://app.example.com/app'])
  })

  it('/login shows the sign-in page to anyone else', async () => {
    const res = await visit('/login?continue=%2Fapp', { accept: 'text/html', 'x-visited-host': 'app.example.com' })
    expect(res.status).toBe(200)
    expect(await res.text()).toContain('<title>Sign in')
  })

  it('a sign-in started on the consumer’s host ends there, with its own session cookie', async () => {
    const host = { 'x-visited-host': 'app.example.com' }
    const jar = new Map<string, string>()
    const keep = (res: Response) => {
      for (const line of res.headers.getSetCookie()) {
        const pair = line.split(';')[0]!
        jar.set(pair.slice(0, pair.indexOf('=')), pair.slice(pair.indexOf('=') + 1))
      }
      return new URL(res.headers.get('location')!)
    }
    const sent = () => ({ ...host, cookie: [...jar].map(([k, v]) => `${k}=${v}`).join('; ') })

    const toWorkOS = keep(await visit(`/login?${new URLSearchParams({ provider: 'GoogleOAuth', login_hint: person.email, continue: 'https://app.example.com/app' })}`, host))
    expect(toWorkOS.searchParams.get('redirect_uri')).toBe('https://id.org.ai/api/callback')
    // id.org.ai is this issuer here.
    toWorkOS.searchParams.set('redirect_uri', issuerUrl('/api/callback'))
    const { left } = await new Browser().visit(toWorkOS.href)
    expect(left!.origin + left!.pathname).toBe('https://app.example.com/callback')

    const landed = keep(await visit(left!.pathname + left!.search, sent()))
    expect(landed.href).toBe('https://app.example.com/app')
    expect(await cookie(`auth=${jar.get('auth')}`)).toMatchObject({ ok: true, user: { id: person.id, email: person.email } })
    // The code in the link worked once.
    jar.delete('auth')
    await visit(left!.pathname + left!.search, sent()).then(async (res) => expect(res.headers.getSetCookie().some((c) => /^auth(\.0)?=ey/.test(c))).toBe(false))
  })
})
