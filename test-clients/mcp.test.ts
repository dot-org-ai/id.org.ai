/**
 * The official MCP TypeScript client (the code inside most MCP hosts) signing
 * in to a resource server that trusts the local issuer, from the first 401.
 */
import { Client } from '@modelcontextprotocol/sdk/client/index.js'
import type { OAuthClientProvider } from '@modelcontextprotocol/sdk/client/auth.js'
import { UnauthorizedError } from '@modelcontextprotocol/sdk/client/auth.js'
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js'
import type { OAuthClientInformationMixed, OAuthTokens } from '@modelcontextprotocol/sdk/shared/auth.js'
import { afterAll, beforeAll, describe, expect, inject, it, vi } from 'vitest'
import { Browser } from './harness/browser'
import { CIMD_CLIENT } from './harness/fixtures'
import { expire, introspect, issuerUrl, newPerson, post, refresh, revoke, signedIn, userinfo } from './harness/issuer'
import { ResourceServer } from './harness/resource-server'

let server: ResourceServer
beforeAll(async () => {
  server = await new ResourceServer(inject('issuer')).start()
})
afterAll(() => server.stop())

/** An MCP host's stored sign-in. Keeps whatever the SDK gives it, as hosts do. */
class Host implements OAuthClientProvider {
  client?: OAuthClientInformationMixed
  saved?: OAuthTokens
  asked?: URL
  invalidated: string[] = []
  private verifier = ''
  private readonly sentState = crypto.randomUUID()

  constructor(
    readonly redirectUrl: string,
    readonly clientMetadataUrl?: string,
  ) {}
  get clientMetadata() {
    return { client_name: 'Regression host', redirect_uris: [this.redirectUrl], grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'], token_endpoint_auth_method: 'none' }
  }
  state = () => this.sentState
  clientInformation = () => this.client
  saveClientInformation = (c: OAuthClientInformationMixed) => void (this.client = c)
  tokens = () => this.saved
  saveTokens = (t: OAuthTokens) => void (this.saved = t)
  redirectToAuthorization = (url: URL) => void (this.asked = url)
  saveCodeVerifier = (v: string) => void (this.verifier = v)
  codeVerifier = () => this.verifier
  invalidateCredentials = (scope: string) => {
    this.invalidated.push(scope)
    if (scope === 'all' || scope === 'tokens') this.saved = undefined
    if (scope === 'all' || scope === 'client') this.client = undefined
  }

  /** Connect with what is stored. Throws UnauthorizedError when the person must sign in. */
  async connect(at: ResourceServer | string = server): Promise<Client> {
    const client = new Client({ name: 'regression', version: '1.0.0' })
    const from = typeof at === 'string' ? 0 : at.statuses.length
    await client.connect(new StreamableHTTPClientTransport(new URL(typeof at === 'string' ? at : at.url), { authProvider: this }))
    // The SDK then opens its event stream in the background, which this server
    // does not offer (405). Wait for that, so no test races it.
    if (typeof at !== 'string') await vi.waitFor(() => expect(at.statuses.slice(from)).toContain(405), { timeout: 10_000 })
    return client
  }

  /** Have the person sign in at the link the SDK asked for, and redeem the code. */
  async finish(browser: Browser, url = server.url): Promise<{ asked: boolean }> {
    const { callback, asked } = await browser.authorize(this.asked!.href)
    expect(`${callback.protocol}//${callback.host}${callback.pathname}`).toBe(this.redirectUrl)
    expect(callback.searchParams.get('state')).toBe(this.sentState)
    expect(callback.searchParams.get('iss')).toBe(inject('issuer'))
    await new StreamableHTTPClientTransport(new URL(url), { authProvider: this }).finishAuth(callback.searchParams.get('code')!)
    return { asked }
  }

  async signIn(browser: Browser) {
    await expect(this.connect()).rejects.toThrow(UnauthorizedError)
    return this.finish(browser)
  }
}

const whoami = async (client: Client) => {
  const result = (await client.callTool({ name: 'whoami' })) as { isError?: boolean; content: Array<{ text: string }> }
  return { error: result.isError ?? false, text: result.content[0]!.text }
}

const HOSTED = 'https://host.example.com/oauth/callback'
const KINDS = [
  { kind: 'a registered client (DCR)', host: () => new Host(HOSTED) },
  { kind: 'a Client ID Metadata Document client (CIMD)', host: () => new Host(CIMD_CLIENT.redirect_uris[0]!, CIMD_CLIENT.client_id) },
]

describe.each(KINDS)('$kind', ({ host: newHost }) => {
  it('discovers the issuer from a 401, signs in and calls a tool', async () => {
    const person = await newPerson('mcp')
    const browser = await signedIn(person.email)
    const host = newHost()
    const { asked } = await host.signIn(browser)
    expect(asked).toBe(true)

    const link = host.asked!
    expect(link.origin + link.pathname).toBe(issuerUrl('/oauth/authorize'))
    expect(link.searchParams.get('resource')).toBe(server.url)
    expect(link.searchParams.get('code_challenge_method')).toBe('S256')
    if (host.clientMetadataUrl) expect(host.client!.client_id).toBe(CIMD_CLIENT.client_id)
    else expect(host.client!.client_id).toMatch(/^cid_/)

    expect(host.saved).toMatchObject({ token_type: 'Bearer', expires_in: 3600, access_token: expect.stringMatching(/^at_/), refresh_token: expect.stringMatching(/^rt_/) })
    expect(await introspect(host.saved!.access_token)).toMatchObject({ active: true, aud: server.url, client_id: host.client!.client_id, sub: `human:${person.id}` })
    expect(await whoami(await host.connect())).toEqual({ error: false, text: person.email })
  })

  it('refreshes by itself when the access token expires: new tokens, same audience, no new sign-in', async () => {
    const person = await newPerson('mcp-refresh')
    const host = newHost()
    await host.signIn(await signedIn(person.email))
    const client = await host.connect()
    host.asked = undefined

    for (let hour = 1; hour <= 3; hour++) {
      const old = host.saved!
      await expire(old.access_token)
      expect(await whoami(client)).toEqual({ error: false, text: person.email })
      expect(host.saved!.access_token).not.toBe(old.access_token)
      expect(host.saved!.refresh_token).not.toBe(old.refresh_token)
      expect(await introspect(host.saved!.access_token)).toMatchObject({ active: true, aud: server.url })
      expect(await introspect(old.refresh_token!)).toEqual({ active: false })
    }
    expect(host.asked).toBeUndefined()
    expect(host.invalidated).toEqual([])
  })

  it('is signed out after a revoke, and can sign in again without a new consent', async () => {
    const person = await newPerson('mcp-revoke')
    const browser = await signedIn(person.email)
    const host = newHost()
    await host.signIn(browser)
    const client = await host.connect()
    const { client_id } = host.client!
    const ended = host.saved!
    host.asked = undefined

    await revoke(client_id, ended.refresh_token!)
    expect((await userinfo(ended.access_token)).status).toBe(401)
    await expect(whoami(client)).rejects.toThrow(UnauthorizedError)
    expect(host.invalidated).toEqual(['tokens'])
    expect(host.saved).toBeUndefined()
    expect(host.asked).toBeDefined()

    expect(await host.finish(browser)).toEqual({ asked: false })
    expect(host.client!.client_id).toBe(client_id)
    expect(await whoami(await host.connect())).toEqual({ error: false, text: person.email })
  })

  it.each(['unreachable', 'error-page'] as const)('stays signed in through an issuer outage (%s)', async (outage) => {
    const person = await newPerson('mcp-outage')
    const host = newHost()
    await host.signIn(await signedIn(person.email))
    const client = await host.connect()
    const kept = host.saved
    host.asked = undefined
    const from = server.statuses.length
    server.outage = outage
    try {
      expect((await whoami(client)).error).toBe(true)
    } finally {
      server.outage = undefined
    }
    expect(server.statuses.slice(from)).not.toContain(401)
    expect(host.saved).toEqual(kept)
    expect(host.invalidated).toEqual([])
    expect(host.asked).toBeUndefined()
    expect(await whoami(client)).toEqual({ error: false, text: person.email })
  })
})

describe('the audience of an MCP sign-in', () => {
  it('a token for another resource is refused, and a refresh cannot move it', async () => {
    const other = await new ResourceServer(inject('issuer')).start()
    try {
      const host = new Host(HOSTED)
      await expect(host.connect(other)).rejects.toThrow(UnauthorizedError)
      await host.finish(await signedIn((await newPerson('mcp-aud')).email), other.url)
      const { access_token, refresh_token } = host.saved!
      const call = (url: string) => fetch(url, { method: 'POST', headers: { authorization: `Bearer ${access_token}` } }).then((r) => r.status)
      expect(await call(server.url)).toBe(401)
      expect(await call(other.url)).not.toBe(401)

      const moved = await post('/oauth/token', { grant_type: 'refresh_token', client_id: host.client!.client_id, refresh_token: refresh_token!, resource: server.url })
      expect(moved).toMatchObject({ status: 400, body: { error: 'invalid_target' } })
      // The refusal did not spend the refresh token.
      const next = await refresh(host.client!.client_id, refresh_token!)
      expect(await introspect(next.body.access_token)).toMatchObject({ active: true, aud: other.url })
    } finally {
      await other.stop()
    }
  })

  it.each([
    { how: 'straight to the issuer', proxy: false },
    { how: 'through an OAuth proxy on the resource server', proxy: true },
  ])('a resource named by its bare origin: signs in and refreshes $how', async ({ proxy }) => {
    const bare = await new ResourceServer(inject('issuer'), { audience: 'origin', proxy }).start()
    try {
      const person = await newPerson('mcp-origin')
      const host = new Host(HOSTED)
      await expect(host.connect(bare)).rejects.toThrow(UnauthorizedError)
      expect(host.asked!.origin).toBe(proxy ? bare.origin : inject('issuer'))
      if (proxy) host.asked = new URL((await fetch(host.asked!, { redirect: 'manual' })).headers.get('location')!)
      await host.finish(await signedIn(person.email), bare.url)
      const client = await host.connect(bare)
      expect(await whoami(client)).toEqual({ error: false, text: person.email })

      const { aud } = await introspect(host.saved!.access_token)
      expect(aud).toBe(bare.origin) // exactly: no trailing slash
      const old = host.saved!
      await expire(old.access_token)
      expect(await whoami(client)).toEqual({ error: false, text: person.email })
      expect(host.saved!.refresh_token).not.toBe(old.refresh_token)
      expect(await introspect(host.saved!.access_token)).toMatchObject({ active: true, aud })
      expect(host.invalidated).toEqual([])
    } finally {
      await bare.stop()
    }
  })

  it('signs in to the issuer’s own /mcp the same way', async () => {
    const own = issuerUrl('/mcp')
    const host = new Host(HOSTED)
    await expect(host.connect(own)).rejects.toThrow(UnauthorizedError)
    await host.finish(await signedIn((await newPerson('mcp-own')).email), own)
    expect(await introspect(host.saved!.access_token)).toMatchObject({ active: true, aud: own })
  })
})

describe('registration, as MCP hosts send it', () => {
  it.each(['https://host.example.com/oauth/callback', 'http://localhost:33418/callback', 'http://127.0.0.1:33418/', 'cursor://anysphere.cursor-mcp/oauth/callback'])(
    'a public client with the callback %s signs in and gets its state back',
    async (redirect) => {
      const host = new Host(redirect)
      const { asked } = await host.signIn(await signedIn((await newPerson('mcp-dcr')).email))
      expect(asked).toBe(true)
      expect(host.saved!.refresh_token).toMatch(/^rt_/)
    },
  )

  it('tells the client when the person declines', async () => {
    const host = new Host(HOSTED)
    const browser = await signedIn((await newPerson('mcp-decline')).email)
    await expect(host.connect()).rejects.toThrow(UnauthorizedError)
    const { callback } = await browser.authorize(host.asked!.href, 'false')
    expect(Object.fromEntries(callback.searchParams)).toMatchObject({ error: 'access_denied', state: host.state(), iss: inject('issuer') })
    expect(callback.searchParams.has('code')).toBe(false)
  })
})

describe('discovery documents', () => {
  it.each(['/.well-known/oauth-authorization-server', '/.well-known/openid-configuration'])('%s names every endpoint clients use, on the issuer', async (path) => {
    const doc = (await (await fetch(issuerUrl(path))).json()) as Record<string, any>
    expect(doc).toMatchObject({
      issuer: inject('issuer'),
      authorization_endpoint: issuerUrl('/oauth/authorize'),
      token_endpoint: issuerUrl('/oauth/token'),
      registration_endpoint: issuerUrl('/oauth/register'),
      revocation_endpoint: issuerUrl('/oauth/revoke'),
      introspection_endpoint: issuerUrl('/oauth/introspect'),
      userinfo_endpoint: issuerUrl('/oauth/userinfo'),
      device_authorization_endpoint: issuerUrl('/oauth/device'),
      jwks_uri: issuerUrl('/.well-known/jwks.json'),
      client_id_metadata_document_supported: true,
      authorization_response_iss_parameter_supported: true,
    })
    expect(doc.code_challenge_methods_supported).toEqual(['S256'])
    expect(doc.token_endpoint_auth_methods_supported).toContain('none')
    expect(doc.grant_types_supported).toEqual(expect.arrayContaining(['authorization_code', 'refresh_token', 'urn:ietf:params:oauth:grant-type:device_code']))
  })
})
