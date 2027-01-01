/**
 * The product's worker, unmodified, plus what a client test cannot do from
 * outside: let an hour pass for one token, or a week for a browser session, make one stored record unreadable,
 * run without WorkOS, and hold an admin key (which no HTTP route hands out;
 * Workers in the account mint it over RPC).
 *
 * Only harness/servers.mjs uses this entry point.
 */
import './outbound'
import { decodeJwt } from 'jose'
import { getSigningKeyManager } from '../../worker/middleware/tenant'
import worker, { IdentityDO as ProductIdentityDO } from '../../worker/index'

export * from '../../worker/index'

/** The product's Durable Object, on storage that can fail for chosen keys. */
export class IdentityDO extends ProductIdentityDO {
  private unreadable!: Set<string>

  constructor(ctx: DurableObjectState, env: never) {
    const unreadable = new Set<string>()
    const { storage } = ctx
    const get = storage.get.bind(storage) as (...args: unknown[]) => Promise<unknown>
    storage.get = (async (key: string | string[], ...rest: unknown[]) => {
      if ([key].flat().some((k) => unreadable.has(k))) throw new Error('test: storage is not available')
      return get(key, ...rest)
    }) as typeof storage.get
    super(ctx, env)
    this.unreadable = unreadable
  }

  async breakRead(key: string): Promise<void> {
    this.unreadable.add(key)
  }
}

interface TestEnv {
  IDENTITY: DurableObjectNamespace
  SESSIONS: KVNamespace
  WORKOS_API_KEY?: string
}
type Shard = {
  breakRead(key: string): Promise<void>
  createApiKey(data: { name: string; identityId: string; scopes: string[] }): Promise<{ id: string; key: string }>
  oauthStorageOp(op: { op: string; key?: string; value?: unknown }): Promise<{ value?: unknown }>
}
const shardOf = (env: TestEnv, name: string) => env.IDENTITY.get(env.IDENTITY.idFromName(name)) as unknown as Shard

/** Move a stored access or refresh token's expiry into the past, as time would. */
async function expireToken(request: Request, env: TestEnv): Promise<Response> {
  const { token } = (await request.json()) as { token: string }
  const key = `${token.startsWith('rt_') ? 'refresh' : 'access'}:${token}`
  const shard = shardOf(env, 'oauth')
  const { value } = await shard.oauthStorageOp({ op: 'get', key })
  if (!value) return new Response('no such token', { status: 404 })
  await shard.oauthStorageOp({ op: 'put', key, value: { ...(value as object), expiresAt: Date.now() - 1000 } })
  return new Response('ok')
}

/** The same browser session, signed as if its time were up. */
async function expiredSession(request: Request, env: TestEnv): Promise<Response> {
  const { iss, aud, iat: _iat, exp: _exp, ...claims } = decodeJwt(((await request.json()) as { jwt: string }).jwt)
  return new Response(await getSigningKeyManager(env as never).sign(claims as never, { issuer: iss!, audience: aud as string, expiresIn: -60 }))
}

/** Make one of the records userinfo needs for an access token unreadable. */
async function breakStorage(request: Request, env: TestEnv): Promise<Response> {
  const { token, record } = (await request.json()) as { token: string; record: 'token' | 'revocation' | 'person' }
  const oauth = shardOf(env, 'oauth')
  const { identityId, family } = (await oauth.oauthStorageOp({ op: 'get', key: `access:${token}` })).value as { identityId: string; family: string }
  if (record === 'token') await oauth.breakRead(`access:${token}`)
  if (record === 'revocation') await oauth.breakRead(`fam-revoked:${family}`)
  if (record === 'person') await shardOf(env, identityId).breakRead(`identity:${identityId}`)
  return new Response('ok')
}

async function adminKey(request: Request, env: TestEnv): Promise<Response> {
  const { identityId } = (await request.json()) as { identityId: string }
  const key = await shardOf(env, identityId).createApiKey({ name: 'operator', identityId, scopes: ['read', 'write', 'admin'] })
  await env.SESSIONS.put(`apikey:${key.key}`, identityId) // as the worker's own route does
  return Response.json(key)
}

export default {
  ...worker,
  async fetch(request: Request, env: TestEnv, ctx: ExecutionContext): Promise<Response> {
    // Read the whole request first, as Cloudflare's edge does. Left unread (a
    // refusal needs no body), it makes workerd close the connection, and a
    // client's next request can land on it.
    if (request.body) request = new Request(request, { body: await request.arrayBuffer() })
    if (new URL(request.url).pathname === '/__test/expire') return expireToken(request, env)
    if (new URL(request.url).pathname === '/__test/expired-session') return expiredSession(request, env)
    if (new URL(request.url).pathname === '/__test/break-storage') return breakStorage(request, env)
    if (new URL(request.url).pathname === '/__test/admin-key') return adminKey(request, env)
    // A deployment without WorkOS issues its own hly_sk_ keys.
    if (request.headers.get('x-test-native-keys') === '1') env = { ...env, WORKOS_API_KEY: undefined }
    // Locally everyone is 127.0.0.1; a test browser says which address it has.
    const ip = request.headers.get('x-test-ip')
    if (ip) {
      request = new Request(request)
      request.headers.set('cf-connecting-ip', ip)
    }
    return worker.fetch(request, env as never, ctx)
  },
}
