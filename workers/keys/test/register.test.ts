import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { listDurableObjectIds, runInDurableObject } from 'cloudflare:test'
import { ipBucket, sha256 } from '../codec'
import { clock, claim, DAY, entrypoint, env, failing, freshIp, HOUR, input, keys, MINUTE, operator, OTHER, purchase, purchases, register, requestId, SECOND, STARTUP } from './helpers'

beforeEach(() => void clock.start())
afterEach(() => void clock.stop())

const live = async (key: string) => (await keys.verify({ key, startup: STARTUP })).valid
const places = () => runInDurableObject(env.GATE.getByName('gate'), (_, state) => state.storage.sql.exec<{ n: number }>('SELECT COUNT(*) AS n FROM unclaimed').one().n)

describe('register', () => {
  it('gives a working key for one startup, a claim token and where to send it', async () => {
    const r = await register({ claimWithinSeconds: 3600 })
    expect(r.key).toMatch(/^ida_test_[0-9a-f]{32}_[0-9a-f]{64}$/)
    expect(r.claimToken).toMatch(/^clm_test_[0-9a-f]{32}_[0-9a-f]{64}$/)
    expect(r.claimUrl).toBe('https://test-identity-keys.dotdo.workers.dev/api/claim')
    expect(r.expiresAt).toBe(Date.now() + HOUR)
    expect(await keys.verify({ key: r.key, startup: STARTUP })).toEqual({ valid: true, id: r.id, keyId: r.keyId, level: 'key', expiresAt: r.expiresAt })
  })

  it('stores no key, claim token or request id, only hashes', async () => {
    const id = requestId()
    const r = await register({ requestId: id })
    const record = await runInDurableObject(env.IDENTITIES.getByName(r.id), (_, state) => JSON.stringify(state.storage.kv.get('identity')))
    const rows = await runInDurableObject(env.GATE.getByName('gate'), (_, state) => JSON.stringify(state.storage.sql.exec('SELECT * FROM requests').toArray()))
    for (const secret of [r.key, r.claimToken, r.key.split('_')[3], r.claimToken.split('_')[3], id]) {
      expect(record).not.toContain(secret)
      expect(rows).not.toContain(secret)
    }
    expect(record).toContain(await sha256(r.key))
    expect(rows).toContain(await sha256(id))
  })

  it.each([
    ['a short request id', { requestId: 'x'.repeat(31) }],
    ['no request id', { requestId: undefined as unknown as string }],
    ['a huge request id', { requestId: 'x'.repeat(513) }],
    ['a startup that is not a URL', { startup: 'lei' }],
    ['a script URL', { startup: 'javascript:alert(1)' }],
    ['no time', { claimWithinSeconds: 0 }],
    ['a fraction', { claimWithinSeconds: 1.5 }],
    ['not a number', { claimWithinSeconds: NaN }],
    ['more than the claim window', { claimWithinSeconds: 30 * 86400 + 1 }],
    ['no address', { ip: '' }],
    ['a bad address', { ip: '999.1.1.1' }],
    ['an address with a path', { ip: '::1]/x' }],
    ['an empty network', { network: '' }],
  ])('refuses %s', async (_, over) => {
    expect(await keys.register(input(over))).toEqual({ ok: false, reason: 'request_invalid' })
    expect(await listDurableObjectIds(env.IDENTITIES)).toHaveLength(0)
  })

  it('accepts exactly 32 characters', async () => {
    expect((await keys.register(input({ requestId: 'x'.repeat(32) }))).ok).toBe(true)
  })

  it('refuses a call without an input', async () => {
    expect(await keys.register(undefined as never)).toEqual({ ok: false, reason: 'request_invalid' })
  })
})

describe('the same request id again', () => {
  it('keeps the identity and the expiry, and replaces the key and the claim token', async () => {
    const call = input()
    const first = await register(call)
    clock.forward(5 * MINUTE)
    const again = await register(call)
    expect(again.id).toBe(first.id)
    expect(again.expiresAt).toBe(first.expiresAt)
    expect(again.keyId).not.toBe(first.keyId)
    expect(again.key).not.toBe(first.key)
    expect(again.claimToken).not.toBe(first.claimToken)
    expect(await keys.verify({ key: first.key, startup: STARTUP })).toEqual({ valid: false, reason: 'unknown' })
    expect((await claim(first.claimToken)).status).toBe(404)
    expect(await live(again.key)).toBe(true)
    expect((await claim(again.claimToken)).body).toEqual({ ok: true, status: 'claimed', id: first.id })
  })

  it('does not compare address or network, and spends no limit', async () => {
    const ip = freshIp()
    const call = input({ ip, network: 'AS1' })
    const { id } = await register(call)
    for (let i = 0; i < 20; i++) expect((await register({ ...call, ip: freshIp(), network: 'AS2' })).id).toBe(id)
    for (let i = 0; i < 20; i++) expect((await register(call)).id).toBe(id)
    expect(await places()).toBe(1)
    // Two of the three registrations for this address are still there.
    await register({ ip })
    await register({ ip })
    expect(await keys.register(input({ ip }))).toMatchObject({ ok: false, reason: 'rate_limited' })
  })

  it('works until just before 10 minutes, then never', async () => {
    const call = input()
    await register(call)
    clock.forward(10 * MINUTE - 1)
    const last = await register(call)
    clock.forward(1)
    expect(await keys.register(call)).toEqual({ ok: false, reason: 'request_used' })
    expect(await live(last.key)).toBe(true)
  })

  it.each<[string, (r: Awaited<ReturnType<typeof register>>) => Promise<unknown>]>([
    ['its key was verified', (r) => keys.verify({ key: r.key, startup: STARTUP })],
    ['it has a purchase', (r) => purchases.applyPurchase(purchase(r.id))],
    ['its claim is pending', (r) => claim(r.claimToken, { branch: 'feature' })],
    ['it is claimed', (r) => claim(r.claimToken)],
    ['its claim is bound', (r) => keys.bindClaim({ key: r.key, startup: STARTUP, repo: 'alice/app' })],
    ['its key was revoked', (r) => operator.revoke({ identityId: r.id, keyId: r.keyId })],
    ['it is frozen', (r) => operator.freeze({ identityId: r.id })],
    ['it has a further key', (r) => keys.issueKey({ key: r.key, startup: STARTUP })],
  ])('is refused once %s', async (_, use) => {
    const call = input()
    const r = await register(call)
    await use(r)
    const before = await keys.verify({ key: r.key, startup: STARTUP })
    expect(await keys.register(call)).toEqual({ ok: false, reason: 'request_used' })
    expect(await keys.verify({ key: r.key, startup: STARTUP })).toEqual(before)
  })

  it('is still allowed after a check at the wrong startup, which is not a success', async () => {
    const call = input()
    const r = await register(call)
    expect(await keys.verify({ key: r.key, startup: OTHER })).toEqual({ valid: false, reason: 'wrong_startup' })
    expect((await register(call)).id).toBe(r.id)
  })

  it('is a conflict with other contents, and says nothing about the first', async () => {
    const call = input()
    const r = await register(call)
    for (const over of [{ startup: OTHER }, { claimWithinSeconds: 60 }]) {
      expect(await keys.register({ ...call, ...over })).toEqual({ ok: false, reason: 'request_conflict' })
    }
    expect(await live(r.key)).toBe(true)
  })

  it('from two strangers: the second never gets a key that is in use', async () => {
    const shared = requestId()
    const first = await register({ requestId: shared, ip: '203.0.113.1' })
    expect(await live(first.key)).toBe(true)
    expect(await keys.register(input({ requestId: shared, ip: '192.0.2.9' }))).toEqual({ ok: false, reason: 'request_used' })
    expect(await keys.register(input({ requestId: shared, ip: '192.0.2.9', startup: OTHER }))).toEqual({ ok: false, reason: 'request_conflict' })
    expect(await live(first.key)).toBe(true)
  })

  it('from two strangers before first use: one identity, and only the later key works', async () => {
    const shared = requestId()
    const a = await register({ requestId: shared, ip: '203.0.113.1' })
    const b = await register({ requestId: shared, ip: '192.0.2.9' })
    expect(b.id).toBe(a.id)
    expect([await live(a.key), await live(b.key)]).toEqual([false, true])
  })

  it('at the same moment: exactly one identity and one live key', async () => {
    const call = input()
    const all = await Promise.all(Array.from({ length: 20 }, () => register(call)))
    expect(new Set(all.map((r) => r.id)).size).toBe(1)
    expect(new Set(all.map((r) => r.key)).size).toBe(20)
    const checks = await Promise.all(all.map((r) => live(r.key)))
    expect(checks.filter(Boolean)).toHaveLength(1)
    expect(await listDurableObjectIds(env.IDENTITIES)).toHaveLength(1)
    expect(await places()).toBe(1)
  })
})

describe('a process killed during register', () => {
  it.each([
    ['before the identity is written', { IDENTITIES: () => failing('IDENTITIES', 'enrol') }],
    ['after the identity is written', { IDENTITIES: () => failing('IDENTITIES', 'enrol', 'after') }],
    ['before the place is confirmed', { GATE: () => failing('GATE', 'confirm') }],
    ['after the place is confirmed', { GATE: () => failing('GATE', 'confirm', 'after') }],
    ['after the place is reserved', { GATE: () => failing('GATE', 'reserve', 'after') }],
  ])('%s: the same request id finishes it, once', async (_, broken) => {
    const call = input()
    const over = Object.fromEntries(Object.entries(broken).map(([name, make]) => [name, make()]))
    await expect(entrypoint(over).register(call)).rejects.toThrow('killed')
    const r = await register(call)
    expect(await live(r.key)).toBe(true)
    expect(await places()).toBe(1)
    expect(await listDurableObjectIds(env.IDENTITIES)).toHaveLength(1)
    // The place is now held for the whole claim window.
    clock.forward(29 * DAY)
    await register()
    expect(await places()).toBe(2)
  })

  it('and never retried: the place comes back within 20 minutes', async () => {
    for (let i = 0; i < 6; i++) await expect(entrypoint({ IDENTITIES: failing('IDENTITIES', 'enrol') }).register(input())).rejects.toThrow('killed')
    expect(await keys.register(input())).toMatchObject({ ok: false, reason: 'capacity' })
    clock.forward(20 * MINUTE)
    await register()
    expect(await places()).toBe(1)
  })
})

describe('limits', () => {
  it('counts one address, for an hour', async () => {
    const ip = freshIp()
    for (let i = 0; i < 3; i++) {
      await register({ ip })
      clock.forward(10 * MINUTE)
    }
    expect(await keys.register(input({ ip }))).toEqual({ ok: false, reason: 'rate_limited', retryAfterSeconds: 30 * 60 })
    clock.forward(30 * MINUTE - SECOND)
    expect(await keys.register(input({ ip }))).toEqual({ ok: false, reason: 'rate_limited', retryAfterSeconds: 1 })
    clock.forward(SECOND)
    await register({ ip })
  })

  it('counts an IPv6 /64 as one address', async () => {
    for (const ip of ['2001:db8:1:2::1', '2001:DB8:1:2:ffff::', '2001:db8:1:2:3:4:5:6']) await register({ ip })
    expect(await keys.register(input({ ip: '2001:db8:1:2::99' }))).toMatchObject({ ok: false, reason: 'rate_limited' })
    await register({ ip: '2001:db8:1:3::1' })
  })

  it('counts a network across addresses, when it is given', async () => {
    for (let i = 0; i < 5; i++) await register({ network: 'AS64500' })
    expect(await keys.register(input({ network: 'AS64500' }))).toEqual({ ok: false, reason: 'rate_limited', retryAfterSeconds: 3600 })
    await register()
  })

  it('holds the address limit under concurrent calls', async () => {
    const ip = freshIp()
    const all = await Promise.all(Array.from({ length: 25 }, () => keys.register(input({ ip }))))
    expect(all.filter((r) => r.ok)).toHaveLength(3)
    expect(all.filter((r) => !r.ok && r.reason === 'rate_limited')).toHaveLength(22)
  })

  it('holds the startup cap and the overall cap under concurrent calls', async () => {
    const here = await Promise.all(Array.from({ length: 15 }, () => keys.register(input())))
    expect(here.filter((r) => r.ok)).toHaveLength(6)
    const there = await Promise.all(Array.from({ length: 15 }, () => keys.register(input({ startup: OTHER }))))
    expect(there.filter((r) => r.ok)).toHaveLength(2)
    for (const r of [...here, ...there].filter((r) => !r.ok)) expect(r).toEqual({ ok: false, reason: 'capacity', retryAfterSeconds: expect.any(Number) })
    expect(await keys.register(input())).toEqual({ ok: false, reason: 'capacity', retryAfterSeconds: 3600 })
    expect(await listDurableObjectIds(env.IDENTITIES)).toHaveLength(8)
  })

  it('frees a place on a claim, on a purchase, and when the claim window ends', async () => {
    const all = []
    for (let i = 0; i < 6; i++) all.push(await register())
    const full = { ok: false, reason: 'capacity' }
    expect(await keys.register(input())).toMatchObject(full)
    await claim(all[0].claimToken)
    await register()
    expect(await keys.register(input())).toMatchObject(full)
    await purchases.applyPurchase(purchase(all[1].id))
    await register()
    expect(await keys.register(input())).toMatchObject(full)
    clock.forward(30 * DAY)
    await register()
    expect(await places()).toBe(1)
  })

  it('a pending claim does not free a place', async () => {
    const all = []
    for (let i = 0; i < 6; i++) all.push(await register())
    await claim(all[0].claimToken, { branch: 'feature' })
    expect(await keys.register(input())).toMatchObject({ ok: false, reason: 'capacity' })
  })

  it('fails closed when a limit or the environment is not configured', async () => {
    await expect(entrypoint({ ENV: undefined as never }).register(input())).rejects.toThrow('ENV is not set')
    await expect(entrypoint({ ENV: undefined as never }).verify({ key: 'x', startup: STARTUP })).rejects.toThrow('ENV is not set')
    await runInDurableObject(env.GATE.getByName('gate'), (gate) => {
      const broken = gate as unknown as { env: Record<string, unknown>; reserve: (r: unknown) => unknown }
      const real = broken.env
      broken.env = { ...real, MAX_UNCLAIMED: 'many' }
      expect(() => broken.reserve({ newId: 'a', requestHash: 'b', startup: STARTUP, claimWithinSeconds: 1, ip: '1.1.1.1' })).toThrow('MAX_UNCLAIMED is not set')
      broken.env = real
    })
  })
})

describe('the operator stop', () => {
  it('stops one startup, or all, and nothing that is already registered', async () => {
    const call = input()
    const r = await register(call)
    expect(await operator.setRegistrationStop({ startup: STARTUP, stopped: true })).toEqual({ ok: true })
    expect(await keys.register(input())).toEqual({ ok: false, reason: 'stopped' })
    expect(await keys.register(call)).toEqual({ ok: false, reason: 'stopped' })
    await register({ startup: OTHER })
    await operator.setRegistrationStop({ stopped: true })
    expect(await keys.register(input({ startup: OTHER }))).toEqual({ ok: false, reason: 'stopped' })
    expect(await live(r.key)).toBe(true)
    await operator.setRegistrationStop({ stopped: false })
    await register({ startup: OTHER })
    expect(await keys.register(input())).toEqual({ ok: false, reason: 'stopped' })
    await operator.setRegistrationStop({ startup: STARTUP, stopped: false })
    await register()
  })

  it('refuses an unclear order', async () => {
    expect(await operator.setRegistrationStop({ stopped: 'no' as never })).toEqual({ ok: false, reason: 'request_invalid' })
    expect(await operator.setRegistrationStop({ startup: 'lei', stopped: true })).toEqual({ ok: false, reason: 'request_invalid' })
    await register()
  })
})

describe('ipBucket', () => {
  it.each([
    ['203.0.113.7', '203.0.113.7'],
    ['::ffff:203.0.113.7', '203.0.113.7'],
    ['::ffff:cb00:7107', '203.0.113.7'],
    ['2001:db8::1', '2001:db8:0:0::/64'],
    ['::1', '0:0:0:0::/64'],
    ['1:2:3:4:5:6:7::', '1:2:3:4::/64'],
    ['256.1.1.1', null],
    ['1.2.3', null],
    ['0x7f.1', null],
    ['2001:db8::1%eth0', null],
    ['2001:db8:::1', null],
    ['example.com', null],
    [null, null],
  ])('%s is %s', (ip, bucket) => expect(ipBucket(ip)).toBe(bucket))
})
