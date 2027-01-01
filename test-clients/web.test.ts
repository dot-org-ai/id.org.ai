/**
 * auto_dev_web: a website's "sign in with id.org.ai", run by Auth.js, the OIDC
 * client library, with the redirect URIs the issuer is seeded with.
 */
import { Auth, type AuthConfig } from '@auth/core'
import { createLocalJWKSet, jwtVerify } from 'jose'
import { describe, expect, inject, it } from 'vitest'
import { Browser } from './harness/browser'
import { issuerUrl, newPerson, post, signedIn, userinfo } from './harness/issuer'

const CLIENT = 'auto_dev_web'
const CALLBACK = '/api/v2/auth/callback/id-org-ai'
const SITES = ['https://auto.dev', 'http://localhost:3000']
const VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'
const CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM'

/** The website: Auth.js behind a cookie jar, as one visitor's browser sees it. */
class Website {
  private readonly cookies = new Map<string, string>()
  profile?: Record<string, unknown>

  constructor(private readonly site: string) {}

  private config(): AuthConfig {
    return {
      basePath: '/api/v2/auth',
      secret: 'test-only-secret',
      trustHost: true,
      logger: { error() {}, warn() {}, debug() {} },
      providers: [
        {
          id: 'id-org-ai',
          name: 'id.org.ai',
          type: 'oidc',
          issuer: inject('issuer'),
          clientId: CLIENT,
          client: { token_endpoint_auth_method: 'none' },
          checks: ['pkce', 'state'],
          profile: (profile) => {
            this.profile = { ...profile }
            return { id: profile.sub, name: profile.name, email: profile.email }
          },
        },
      ],
    }
  }

  async request(url: string, init: RequestInit = {}): Promise<Response> {
    const headers = new Headers(init.headers)
    headers.set('cookie', [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; '))
    const res = (await Auth(new Request(new URL(url, this.site), { ...init, headers }), this.config())) as Response
    for (const line of res.headers.getSetCookie()) {
      const pair = line.split(';')[0]!
      this.cookies.set(pair.slice(0, pair.indexOf('=')), pair.slice(pair.indexOf('=') + 1))
    }
    return res
  }

  /** Press "sign in": the address the site sends the browser to. */
  async startSignIn(): Promise<URL> {
    const { csrfToken } = (await (await this.request('/api/v2/auth/csrf')).json()) as { csrfToken: string }
    const res = await this.request('/api/v2/auth/signin/id-org-ai', { method: 'POST', body: new URLSearchParams({ csrfToken }) })
    return new URL(res.headers.get('location')!)
  }

  async session() {
    return (await (await this.request('/api/v2/auth/session')).json()) as { user?: { name: string; email: string } } | null
  }
}

describe.each(SITES)('Auth.js on %s', (site) => {
  it('signs a person in with code and PKCE, without a consent screen', async () => {
    const person = await newPerson('web', ['Wanda', 'Webb'])
    const web = new Website(site)
    const link = await web.startSignIn()
    expect(Object.fromEntries(link.searchParams)).toMatchObject({ client_id: CLIENT, redirect_uri: site + CALLBACK, response_type: 'code', code_challenge_method: 'S256' })

    const { callback, asked } = await (await signedIn(person.email)).authorize(link.href)
    expect(asked).toBe(false)
    expect(callback.origin + callback.pathname).toBe(site + CALLBACK)
    expect(callback.searchParams.get('state')).toBe(link.searchParams.get('state'))

    const done = await web.request(callback.href)
    expect(done.status).toBe(302)
    expect(done.headers.get('location')).not.toContain('error')
    expect(web.profile).toMatchObject({ sub: `human:${person.id}`, name: 'Wanda Webb', email: person.email, email_verified: true })
    expect((await web.session())!.user).toMatchObject({ name: 'Wanda Webb', email: person.email })
  })
})

/** The protocol underneath, for what a library would hide. */
const authorizeUrl = (params: Record<string, string> = {}) =>
  issuerUrl(`/oauth/authorize?${new URLSearchParams({ response_type: 'code', client_id: CLIENT, redirect_uri: SITES[0]! + CALLBACK, scope: 'openid profile email', state: 'kept-as-sent', code_challenge: CHALLENGE, code_challenge_method: 'S256', ...params })}`)
const redeem = (code: string, more: Record<string, string> = {}) => post('/oauth/token', { grant_type: 'authorization_code', client_id: CLIENT, code, redirect_uri: SITES[0]! + CALLBACK, code_verifier: VERIFIER, ...more })

describe('auto_dev_web', () => {
  it('a signed-out visitor signs in first and lands back on the site', async () => {
    const person = await newPerson('web-first')
    const browser = new Browser()
    const page = await browser.visit(authorizeUrl())
    expect(new URL(page.url).pathname).toBe('/login')
    const google = page.html.match(/href="(\/login\?provider=GoogleOAuth[^"]*)"/)![1]!.replaceAll('&amp;', '&')
    const { left } = await browser.visit(`${issuerUrl(google)}&login_hint=${encodeURIComponent(person.email)}`)
    expect(left!.origin + left!.pathname).toBe(SITES[0]! + CALLBACK)
    expect(left!.searchParams.get('state')).toBe('kept-as-sent')
    const { body } = await redeem(left!.searchParams.get('code')!)
    expect((await userinfo(body.access_token)).body).toMatchObject({ sub: `human:${person.id}`, email: person.email, email_verified: true })
  })

  it('gets an id_token that verifies against the published keys', async () => {
    const person = await newPerson('web-idtoken')
    const { callback } = await (await signedIn(person.email)).authorize(authorizeUrl({ nonce: 'n-123' }))
    const { body } = await redeem(callback.searchParams.get('code')!)
    const jwks = (await (await fetch(issuerUrl('/.well-known/jwks.json'))).json()) as Parameters<typeof createLocalJWKSet>[0]
    const { payload } = await jwtVerify(body.id_token, createLocalJWKSet(jwks), { issuer: inject('issuer'), audience: CLIENT })
    expect(payload).toMatchObject({ sub: `human:${person.id}`, email: person.email, email_verified: true, name: person.name, nonce: 'n-123' })
    expect(payload.exp! - payload.iat!).toBe(3600)
  })

  it('a code works once, only with its verifier and its redirect URI', async () => {
    const browser = await signedIn((await newPerson('web-code')).email)
    const code = async () => (await browser.authorize(authorizeUrl())).callback.searchParams.get('code')!
    const refused = { status: 400, body: { error: 'invalid_grant' } }
    expect(await redeem(await code(), { code_verifier: 'x'.repeat(43) })).toMatchObject(refused)
    expect(await redeem(await code(), { redirect_uri: SITES[1]! + CALLBACK })).toMatchObject(refused)
    const good = await code()
    expect((await redeem(good)).status).toBe(200)
    expect(await redeem(good)).toMatchObject(refused)
  })

  it('PKCE is required: without a challenge the site gets an error, not a code', async () => {
    const browser = await signedIn((await newPerson('web-pkce')).email)
    const { left } = await browser.visit(authorizeUrl({ code_challenge: '' }))
    expect(left!.origin + left!.pathname).toBe(SITES[0]! + CALLBACK)
    expect(Object.fromEntries(left!.searchParams)).toMatchObject({ error: 'invalid_request', state: 'kept-as-sent' })
  })

  it.each(['https://auto.dev/elsewhere', 'https://auto.dev.example.com/api/v2/auth/callback/id-org-ai'])('never redirects to %s, which is not registered', async (redirect_uri) => {
    const browser = await signedIn((await newPerson('web-redirect')).email)
    const page = await browser.visit(authorizeUrl({ redirect_uri }))
    expect(page.left).toBeUndefined()
    expect(page.status).toBe(400)
  })
})
