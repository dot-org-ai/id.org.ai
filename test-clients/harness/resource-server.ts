/**
 * A small MCP server that trusts the local issuer the way mcp.auto.dev does:
 * it publishes RFC 9728 metadata naming the issuer, hands the bearer token to
 * an API that checks it with userinfo, and only tells the client it is signed
 * out (401 invalid_token) when the API refused the token AND the issuer itself
 * says the token is no good. An issuer it cannot reach proves nothing.
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js'
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js'

export type Outage = 'unreachable' | 'error-page'

export class ResourceServer {
  /** The issuer's state as this server sees it. */
  outage: Outage | undefined
  /** Every answer given at /mcp, by HTTP status. */
  readonly statuses: number[] = []
  private http!: Server
  origin!: string

  constructor(private readonly issuer: string) {}

  get url() {
    return `${this.origin}/mcp`
  }

  async start(): Promise<this> {
    this.http = createServer((req, res) => {
      this.handle(req, res).catch((err) => {
        if (!res.headersSent) res.writeHead(500)
        res.end(String(err))
      })
    })
    await new Promise<void>((resolve) => this.http.listen(0, '127.0.0.1', resolve))
    this.origin = `http://localhost:${(this.http.address() as AddressInfo).port}`
    return this
  }

  async stop(): Promise<void> {
    this.http.closeAllConnections()
    await new Promise((resolve) => this.http.close(resolve))
  }

  private async ask(path: string, init: RequestInit): Promise<Response> {
    if (this.outage === 'unreachable') throw new TypeError('fetch failed')
    if (this.outage === 'error-page') return new Response('<h1>522</h1>', { status: 522 })
    return fetch(new URL(path, this.issuer), init)
  }

  private userinfo(token: string) {
    return this.ask('/oauth/userinfo', { headers: { authorization: `Bearer ${token}` } })
  }

  /** The API behind the tool: any failure to check a token is its 401. */
  private async api(token: string): Promise<{ status: number; email?: string }> {
    try {
      const res = await this.userinfo(token)
      if (!res.ok) return { status: 401 }
      const who = (await res.json()) as { sub?: string; email?: string; email_verified?: boolean }
      return who.sub && who.email && who.email_verified === true ? { status: 200, email: who.email } : { status: 401 }
    } catch {
      return { status: 401 }
    }
  }

  /** True only when the issuer answered, and its answer was no. */
  private async signedOut(token: string): Promise<boolean> {
    if ((await this.api(token)).status !== 401) return false
    return this.userinfo(token).then((r) => r.status === 401, () => false)
  }

  /** RFC 8707: a token bound to some other resource is not for this one. */
  private async forSomeoneElse(token: string): Promise<boolean> {
    const res = await this.ask('/oauth/introspect', { method: 'POST', body: new URLSearchParams({ token }) }).catch(() => undefined)
    if (!res?.ok) return false
    const { active, aud } = (await res.json()) as { active: boolean; aud?: string }
    return active && aud !== this.url
  }

  private async handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const { pathname } = new URL(req.url!, this.origin)
    if (pathname.startsWith('/.well-known/oauth-protected-resource')) {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ resource: this.url, authorization_servers: [this.issuer], scopes_supported: ['openid', 'profile', 'email', 'offline_access'], bearer_methods_supported: ['header'] }))
      return
    }
    if (pathname !== '/mcp') {
      res.writeHead(404).end()
      return
    }
    res.once('finish', () => this.statuses.push(res.statusCode))
    const token = req.headers.authorization?.match(/^Bearer (.+)$/)?.[1]
    if (!token || (await this.forSomeoneElse(token)) || (await this.signedOut(token))) {
      const error = token ? 'error="invalid_token", ' : ''
      res.writeHead(401, { 'www-authenticate': `Bearer ${error}resource_metadata="${this.origin}/.well-known/oauth-protected-resource/mcp"` }).end()
      return
    }
    if (req.method !== 'POST') {
      res.writeHead(405).end()
      return
    }
    const mcp = new McpServer({ name: 'resource-server', version: '1.0.0' })
    mcp.registerTool('whoami', { description: 'The signed-in person' }, async () => {
      const { email } = await this.api(token)
      return email ? { content: [{ type: 'text', text: email }] } : { isError: true, content: [{ type: 'text', text: 'The API is not available right now' }] }
    })
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true })
    res.once('close', () => void mcp.close())
    await mcp.connect(transport)
    await transport.handleRequest(req, res)
  }
}
