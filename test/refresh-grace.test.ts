/**
 * Repeating a refresh token just after it was rotated: two processes sharing a
 * sign-in, or a client whose answer was lost. Over HTTP, against the real
 * Durable Object.
 */
import { describe, it, expect, vi } from 'vitest'
import { SELF, env } from 'cloudflare:test'
import { rotateRefreshToken } from '../src/sdk/oauth/refresh-rotation'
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

  it('works 9 s after the rotation; at 11 s it ends the sign-in, and repeats do not extend it', async () => {
    const { id } = await signIn()
    const { body: first } = await refresh(id)
    await rotatedAgo(id, 9_000)
    const { at } = (await read(`refresh:${id}`)).rotated
    expect((await refresh(id)).body.refresh_token).toBe(first.refresh_token)
    expect((await read(`refresh:${id}`)).rotated.at).toBe(at)
    await rotatedAgo(id, 11_000)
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
    for (const other of [{ resource: 'https://api.sb/mcp' }, { resource: 'https://elsewhere.example' }, { scope: 'openid' }]) {
      const { id } = await signIn(grant)
      const { body: first } = await refresh(id)
      expect((await refresh(id, { resource: 'https://api.sb', scope: 'sb:read' })).body.refresh_token).toBe(first.refresh_token) // the same, spelled out
      expect(await refresh(id, other)).toMatchObject(REFUSED)
      expect(await refresh(first.refresh_token!)).toMatchObject(REFUSED)
    }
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
    await refresh(id)
    await vi.waitFor(async () => expect(await logged()).toMatchObject([{ event: 'oauth.refresh.repeated', actor: identityId, metadata: { clientId: CLIENT, afterMs: expect.any(Number) } }]))
    expect(JSON.stringify(await logged())).not.toContain('rt_')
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
