/**
 * The product's worker, unmodified, plus what a client test cannot do from
 * outside: let an hour pass for one token, run without WorkOS, and hold an
 * admin key (which no HTTP route hands out; Workers in the account mint it
 * over RPC).
 *
 * Only `wrangler dev` in this folder's harness uses this entry point.
 */
import './outbound'
import worker from '../../worker/index'

export * from '../../worker/index'

interface TestEnv {
  IDENTITY: DurableObjectNamespace
  SESSIONS: KVNamespace
  WORKOS_API_KEY?: string
}
type Shard = {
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

/** Move a refresh token's rotation into the past. */
async function rotatedAgo(request: Request, env: TestEnv): Promise<Response> {
  const { token, ms } = (await request.json()) as { token: string; ms: number }
  const shard = shardOf(env, 'oauth')
  const value = (await shard.oauthStorageOp({ op: 'get', key: `refresh:${token}` })).value as { rotated?: object } | undefined
  if (!value?.rotated) return new Response('not rotated', { status: 404 })
  await shard.oauthStorageOp({ op: 'put', key: `refresh:${token}`, value: { ...value, rotated: { ...value.rotated, at: Date.now() - ms } } })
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
    if (new URL(request.url).pathname === '/__test/expire') return expireToken(request, env)
    if (new URL(request.url).pathname === '/__test/rotated-ago') return rotatedAgo(request, env)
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
