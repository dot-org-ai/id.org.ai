/**
 * Repeating a refresh token just after it was rotated: two processes sharing a
 * sign-in, or a client whose answer was lost. Over HTTP, against the real
 * Durable Object.
 */
import { describe, it, expect, vi } from 'vitest'
import { SELF, env } from 'cloudflare:test'
import { MAX_REPEATS, rotateRefreshToken } from '../src/sdk/oauth/refresh-rotation'
import { createOAuthProvider } from '../worker/routes/oauth'
import type { IdentityStub } from '../src/sdk/types'

const CLIENT = 'auto_dev_cli'
const shard = (name: string) => (env as any).IDENTITY.get((env as any).IDENTITY.idFromName(name)) as IdentityStub
const oauth = () => shard('oauth')
const read = async (key: string) => (await oauth().oauthStorageOp({ op: 'get', key })).value as any
const write = (key: string, value: unknown) => oauth().oauthStorageOp({ op: 'put', key, value })

/** A sign-in's refresh token, stored as builds before the grace stored it. */
async function signIn(grant: Record<string, unknown> = {}) {
  const id = `rt_${crypto.randomUUID().replaceAll('-', '')}`
  const family = crypto.randomUUID()
  const identityId = `human:${family}`
  await shard(identityId).oauthStorageOp({ op: 'put', key: `identity:${identityId}`, value: { id: identityId, type: 'human', name: 'Ada', email: 'ada@example.com', level: 2 } })
  const now = Date.now()
  await write(`refresh:${id}`, { id, clientId: CLIENT, identityId, scopes: ['openid', 'email', 'profile'], family, revoked: false, expiresAt: now + 86_400_000, createdAt: now, grantedAt: now, ...grant })
  return { id, family, identityId }
}

async function refresh(refresh_token: string, extra: Record<string, string> = {}) {
  const res = await SELF.fetch('https://id.org.ai/oauth/token', { method: 'POST', body: new URLSearchParams({ grant_type: 'refresh_token', client_id: CLIENT, refresh_token, ...extra }) })
  return { status: res.status, body: (await res.json()) as Record<string, string> }
}
const revoke = (token: string) => SELF.fetch('https://id.org.ai/oauth/revoke', { method: 'POST', body: new URLSearchParams({ client_id: CLIENT, token }) })
const signedIn = async (access: string) => (await SELF.fetch('https://id.org.ai/oauth/userinfo', { headers: { authorization: `Bearer ${access}` } })).status === 200

/** Move a token's rotation into the past. */
async function rotatedAgo(id: string, ms: number) {
  const token = await read(`refresh:${id}`)
  await write(`refresh:${id}`, { ...token, rotated: { ...token.rotated, at: Date.now() - ms } })
}
const REFUSED = { status: 400, body: { error: 'invalid_grant' } }

describe('a refresh token repeated within the grace', () => {
  it.each([2, 5])('%i parallel refreshes: everyone is signed in, on one successor', async (n) => {
    const { id, family } = await signIn()
    const answers = await Promise.all(Array.from({ length: n }, () => refresh(id)))
    expect(answers.map((a) => a.status)).toEqual(Array(n).fill(200))
    expect(new Set(answers.map((a) => a.body.refresh_token)).size).toBe(1)
    expect(new Set(answers.map((a) => a.body.access_token)).size).toBe(n)
    for (const a of answers) expect(await signedIn(a.body.access_token!)).toBe(true)
    const stored = (await oauth().oauthStorageOp({ op: 'list', options: { prefix: 'refresh:' } })).entries as Array<[string, any]>
    expect(stored.filter(([, t]) => t.family === family && !t.revoked).map(([, t]) => t.id)).toEqual([answers[0]!.body.refresh_token])
    expect((await refresh(answers[0]!.body.refresh_token!)).status).toBe(200)
  })

  it('a lost reply: asking again answers the same successor, its expiry unchanged', async () => {
    const { id } = await signIn()
    const lost = await refresh(id)
    const stored = await read(`refresh:${lost.body.refresh_token}`)
    const again = await refresh(id)
    expect(again).toMatchObject({ status: 200, body: { refresh_token: lost.body.refresh_token, scope: lost.body.scope, token_type: 'Bearer' } })
    expect(await read(`refresh:${lost.body.refresh_token}`)).toEqual(stored)
  })

  it('works 8, 23 and 29 s after the rotation; at 31 s it ends the sign-in, and repeats do not extend it', async () => {
    const { id } = await signIn()
    const { body: first } = await refresh(id)
    for (const seconds of [8, 23, 29]) {
      await rotatedAgo(id, seconds * 1000)
      const { at } = (await read(`refresh:${id}`)).rotated
      expect((await refresh(id)).body.refresh_token).toBe(first.refresh_token)
      expect((await read(`refresh:${id}`)).rotated.at).toBe(at)
    }
    await rotatedAgo(id, 31_000)
    expect(await refresh(id)).toMatchObject(REFUSED)
    expect(await signedIn(first.access_token!)).toBe(false)
    expect(await refresh(first.refresh_token!)).toMatchObject(REFUSED)
  })

  it('once the successor was used, it ends the sign-in', async () => {
    const { id } = await signIn()
    const { body: first } = await refresh(id)
    const { body: second } = await refresh(first.refresh_token!)
    expect(await refresh(id)).toMatchObject(REFUSED)
    expect(await signedIn(second.access_token!)).toBe(false)
    expect(await refresh(second.refresh_token!)).toMatchObject(REFUSED)
  })

  it('another client is refused, and the sign-in goes on', async () => {
    const { id } = await signIn()
    const { body: first } = await refresh(id)
    expect(await refresh(id, { client_id: 'auto_dev_web' })).toMatchObject(REFUSED)
    expect((await refresh(first.refresh_token!)).status).toBe(200)
  })

  it('asking for another resource or scope is not a repeat: it ends the sign-in', async () => {
    const grant = { scopes: ['sb:read'], resource: 'https://api.sb' }
    for (const other of [{ resource: 'https://api.sb/mcp' }, { scope: 'openid' }, { scope: 'sb:read openid' }]) {
      const { id } = await signIn(grant)
      const { body: first } = await refresh(id)
      expect((await refresh(id, { resource: 'https://api.sb', scope: 'sb:read' })).body.refresh_token).toBe(first.refresh_token) // the same, spelled out
      expect(await refresh(id, other)).toMatchObject(REFUSED)
      expect(await refresh(first.refresh_token!)).toMatchObject(REFUSED)
    }
  })

  it('the same scopes, however they are written, are the same request', async () => {
    for (const scope of ['', ' ', 'profile openid email', 'openid openid email  profile']) {
      const { id } = await signIn()
      const { body: first } = await refresh(id)
      expect([scope, (await refresh(id, { scope })).body.refresh_token]).toEqual([scope, first.refresh_token])
    }
  })

  it('a rotation stamped in the future has no grace', async () => {
    const { id } = await signIn()
    const { body: first } = await refresh(id)
    await rotatedAgo(id, -60_000)
    expect(await refresh(id)).toMatchObject(REFUSED)
    expect(await refresh(first.refresh_token!)).toMatchObject(REFUSED)
  })

  it('is answered 10 times; then refused, and the sign-in goes on', async () => {
    const { id, family } = await signIn()
    const answers = await Promise.all(Array.from({ length: 40 }, () => refresh(id)))
    const served = answers.filter((a) => a.status === 200)
    expect(served).toHaveLength(1 + MAX_REPEATS)
    expect(new Set(served.map((a) => a.body.refresh_token)).size).toBe(1)
    for (const a of answers.filter((a) => a.status !== 200)) expect(a).toMatchObject(REFUSED)
    expect(await read(`fam-revoked:${family}`)).toBeUndefined()
    expect((await refresh(served[0]!.body.refresh_token!)).status).toBe(200)
  })

  it('a sign-out during the grace is final, whichever token was revoked', async () => {
    for (const which of ['old', 'new']) {
      const { id } = await signIn()
      const { body: first } = await refresh(id)
      await revoke(which === 'old' ? id : first.refresh_token!)
      expect(await refresh(id)).toMatchObject(REFUSED)
      expect(await refresh(first.refresh_token!)).toMatchObject(REFUSED)
      expect(await signedIn(first.access_token!)).toBe(false)
    }
  })

  it('is recorded in the audit log, without the token; an ordinary refresh is not', async () => {
    const { id, family, identityId } = await signIn()
    const logged = async () => ((await oauth().queryAuditLog({ limit: 1000 })) as { events: any[] }).events.filter((e) => e.target === family)
    await refresh(id)
    expect(await logged()).toEqual([])
    for (let i = 0; i < 15; i++) await refresh(id)
    // One when it is first repeated and one when the limit is passed, not one each.
    const event = (repeats: number, refused: boolean) => ({ event: 'oauth.refresh.repeated', actor: identityId, metadata: { clientId: CLIENT, identityId, afterMs: expect.any(Number), repeats, refused } })
    expect(await logged()).toHaveLength(2)
    expect(await logged()).toEqual(expect.arrayContaining([expect.objectContaining(event(1, false)), expect.objectContaining(event(MAX_REPEATS + 1, true))]))
    expect(JSON.stringify(await logged())).not.toContain('rt_')
  })
})

describe('introspection agrees with the token endpoint during the grace period', () => {
  const send = async (path: string, body: Record<string, string>, headers: Record<string, string> = {}) => {
    const res = await SELF.fetch(`https://id.org.ai${path}`, { method: 'POST', headers, body: new URLSearchParams(body) })
    return answer(res)
  }
  /** All of an answer but its random request id. */
  const answer = async (res: Response) => JSON.parse(JSON.stringify({ status: res.status, headers: [...res.headers], body: await res.text() }).replace(/req_[\w-]+/g, 'req')) as { status: number; headers: string[][]; body: string }
  const introspect = async (token: string) => JSON.parse((await send('/oauth/introspect', { token })).body)

  it('active until the grace ends, then not; not after a sign-out', async () => {
    const { id } = await signIn()
    const before = await introspect(id)
    expect(before.active).toBe(true)
    await refresh(id)
    for (const seconds of [0, 8, 23, 29]) {
      await rotatedAgo(id, seconds * 1000)
      expect(await introspect(id)).toEqual(before)
    }
    await rotatedAgo(id, 31_000)
    expect(await introspect(id)).toEqual({ active: false })

    const other = await signIn()
    await refresh(other.id)
    await revoke(other.id)
    expect(await introspect(other.id)).toEqual({ active: false })
  })

  it('no request that leaves a token unspent answers differently after a rotation', async () => {
    const { id, family } = await signIn({ scopes: ['sb:read'], resource: 'https://api.sb' })
    const token = { grant_type: 'refresh_token', refresh_token: id, client_id: CLIENT }
    const probes = () =>
      Promise.all([
        send('/oauth/introspect', { token: id }),
        send('/oauth/introspect', { token: id, token_type_hint: 'refresh_token' }),
        send('/oauth/token', { ...token, client_id: 'auto_dev_web' }),
        send('/oauth/token', { grant_type: 'refresh_token', refresh_token: id }),
        send('/oauth/token', { ...token, resource: 'https://elsewhere.example' }),
        send('/oauth/token', { ...token, resource: 'not a url' }),
        send('/oauth/token', { ...token, grant_type: 'authorization_code', code: id }),
        send('/oauth/token', { client_id: CLIENT, grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange', subject_token: id, subject_token_type: 'urn:ietf:params:oauth:token-type:refresh_token' }),
        send('/oauth/userinfo', {}, { authorization: `Bearer ${id}` }),
        SELF.fetch('https://id.org.ai/oauth/userinfo', { headers: { authorization: `Bearer ${id}` } }).then(answer),
        SELF.fetch('https://id.org.ai/me', { headers: { authorization: `Bearer ${id}` } }).then(answer),
      ])
    const before = await probes()
    expect((await refresh(id)).status).toBe(200)
    for (const seconds of [0, 8, 23, 29]) {
      await rotatedAgo(id, seconds * 1000)
      expect(await probes()).toEqual(before)
    }
    expect(await read(`fam-revoked:${family}`)).toBeUndefined()

    // Revoking answers the same too, and ends the sign-in either way.
    const unrotated = await signIn()
    expect(await send('/oauth/revoke', { token: id })).toEqual(await send('/oauth/revoke', { token: unrotated.id }))
  })
})

describe('a Durable Object still on the build without rotateRefreshToken', () => {
  /** refresh(), with the real shard failing only that call. */
  function refreshWhere(error: Error) {
    const real = oauth() as any
    const stub = new Proxy({}, { get: (_, method) => (method === 'rotateRefreshToken' ? () => Promise.reject(error) : (...args: unknown[]) => real[method](...args)) })
    const IDENTITY = { idFromName: (name: string) => name, get: (name: string) => (name === 'oauth' ? stub : shard(name)) }
    const provider = createOAuthProvider({ ...(env as any), IDENTITY })
    return async (refresh_token: string) => {
      const res = await provider.handleToken(new Request('https://id.org.ai/oauth/token', { method: 'POST', body: new URLSearchParams({ grant_type: 'refresh_token', client_id: CLIENT, refresh_token }) }))
      return { status: res.status, body: (await res.json()) as Record<string, string> }
    }
  }
  const missing = new TypeError('The RPC receiver does not implement the method "rotateRefreshToken".') // workerd's words

  it('refreshes as that build does: a repeat ends the sign-in', async () => {
    const { id, family } = await signIn()
    const there = refreshWhere(missing)
    const { status, body } = await there(id)
    expect(status).toBe(200)
    expect(await signedIn(body.access_token!)).toBe(true)
    expect(await read(`refresh:${body.refresh_token}`)).toMatchObject({ revoked: false, family })
    expect((await there(body.refresh_token!)).status).toBe(200)
    expect(await there(id)).toMatchObject(REFUSED)
    expect(await read(`fam-revoked:${family}`)).toBeTruthy()
  })

  it('of several at once, one wins', async () => {
    const { id } = await signIn()
    const there = refreshWhere(missing)
    const answers = await Promise.all([there(id), there(id), there(id), there(id)])
    expect(answers.map((a) => a.status).sort()).toEqual([200, 400, 400, 400])
  })

  it('a token rotated with a grace is spent there, and its successor goes on', async () => {
    const { id } = await signIn()
    const { body } = await refresh(id)
    const there = refreshWhere(missing)
    expect((await there(body.refresh_token!)).status).toBe(200)
    expect(await there(id)).toMatchObject(REFUSED)
  })

  it('any other failure is thrown, and the token is unspent', async () => {
    for (const message of ['Network connection lost.', 'The RPC receiver does not implement the method "other".', `failed: ${missing.message}`]) {
      const { id } = await signIn()
      await expect(refreshWhere(new Error(message))(id)).rejects.toThrow(message)
      expect((await refresh(id)).status).toBe(200)
    }
  })
})

describe('a process that dies while refreshing', () => {
  const next = (t: { family: string; identityId: string }) => ({ id: `rt_${crypto.randomUUID()}`, clientId: CLIENT, ...t, scopes: ['openid', 'email', 'profile'], revoked: false, expiresAt: Date.now() + 1e6, createdAt: Date.now(), grantedAt: Date.now() })

  it('after the rotation: asking again gets the successor', async () => {
    const { id, ...rest } = await signIn()
    const successor = next(rest)
    expect(await oauth().rotateRefreshToken({ id, request: '[null,["email","openid","profile"]]', successor, index: {} })).toEqual({ outcome: 'rotated' })
    const again = await refresh(id)
    expect(again).toMatchObject({ status: 200, body: { refresh_token: successor.id } })
    expect(await signedIn(again.body.access_token!)).toBe(true)
  })

  it('during it: everything is one write, so the old token still works', async () => {
    const token = { id: 'rt_old', revoked: false }
    const put = vi.fn(async (_entries: Record<string, unknown>) => {
      throw new Error('killed')
    })
    const input = { id: 'rt_old', request: 'r', successor: { id: 'rt_new', revoked: false }, index: { 'fam:f:rt:rt_new': 1 } }
    await expect(rotateRefreshToken({ get: async (key) => (key === 'refresh:rt_old' ? token : undefined), put }, input)).rejects.toThrow('killed')
    expect(put).toHaveBeenCalledTimes(1)
    expect(Object.keys(put.mock.calls[0]![0]).sort()).toEqual(['fam:f:rt:rt_new', 'refresh:rt_new', 'refresh:rt_old', 'rt-rotation:rt_old'])
    expect(token).toEqual({ id: 'rt_old', revoked: false })
  })
})

describe('alongside the build before the grace', () => {
  it('a token that build rotated has no grace', async () => {
    const { id } = await signIn({ revoked: true })
    expect(await refresh(id)).toMatchObject(REFUSED)
  })

  it('a token that build is rotating right now is refused, and the sign-in goes on', async () => {
    const { id, family } = await signIn()
    await oauth().consumeBudget({ key: `rt-rotation:${id}`, max: 1, windowMs: 60_000 })
    expect(await refresh(id)).toMatchObject(REFUSED)
    expect(await read(`fam-revoked:${family}`)).toBeUndefined()
  })

  it('that build sees a token rotated here as spent', async () => {
    const { id } = await signIn()
    const { body } = await refresh(id)
    expect((await read(`refresh:${id}`)).revoked).toBe(true)
    expect((await oauth().consumeBudget({ key: `rt-rotation:${id}`, max: 1, windowMs: 60_000 })).allowed).toBe(false)
    expect(await read(`refresh:${body.refresh_token}`)).toMatchObject({ id: body.refresh_token, clientId: CLIENT, revoked: false, family: expect.any(String), grantedAt: expect.any(Number) })
  })
})
