import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { listDurableObjectIds, runDurableObjectAlarm, runInDurableObject } from 'cloudflare:test'
import { IdentityPurchases } from '../index'
import { MAX_KEY_RECORDS, MAX_LIVE_KEYS } from '../identity'
import { check, claim, clock, DAY, entrypoint, env, failing, HOUR, input, keys, lapsed, MINUTE, operator, OTHER, purchase, purchases, register, requestId, SECOND, STARTUP } from './helpers'

beforeEach(() => void clock.start())
afterEach(() => void clock.stop())

const no = (reason: string) => ({ valid: false, reason })
const stored = (id: string) => runInDurableObject(env.IDENTITIES.getByName(id), (_, state) => state.storage.list().then((all) => all.size))

describe('verify', () => {
  it('follows the life of an unclaimed key: key, claim_required, expired, unknown', async () => {
    const r = await register({ claimWithinSeconds: 3600 })
    clock.forward(HOUR - 1)
    expect(await check(r.key)).toMatchObject({ valid: true, level: 'key' })
    clock.forward(1)
    expect(await check(r.key)).toEqual(lapsed(r))
    clock.forward(30 * DAY - HOUR - 1)
    expect(await check(r.key)).toEqual(lapsed(r))
    clock.forward(1)
    expect(await check(r.key)).toEqual(no('expired'))
  })

  it('refuses a key at another startup, and a revoked one there says no more', async () => {
    const r = await register()
    expect(await check(r.key, OTHER)).toEqual(no('wrong_startup'))
    expect(await check(r.key, `${STARTUP}/`)).toEqual(no('wrong_startup'))
    expect(await keys.verify({ key: r.key } as never)).toEqual(no('wrong_startup'))
    await operator.revoke({ identityId: r.id, keyId: r.keyId })
    expect(await check(r.key, OTHER)).toEqual(no('wrong_startup'))
  })

  it('answers unknown to malformed keys without touching an object', async () => {
    const { key, claimToken } = await register()
    const before = (await listDurableObjectIds(env.IDENTITIES)).length
    const [, , id, secret] = key.split('_')
    const hostile: unknown[] = [
      undefined, null, 7, {}, [], '', 'ida_test_', key.toUpperCase(), ` ${key}`, `${key}\n`, `${key}_x`, key.slice(0, -1), `${key}0`,
      `ida_live_${id}_${secret}`, `sk_test_${id}_${secret}`, `ida_test_../../x_${secret}`, `ida_test_${id}_${'g'.repeat(64)}`, claimToken,
      'ida_test_' + 'a'.repeat(1_000_000), `ida_test_${id}'; DROP TABLE x;--_${secret}`, "' OR 1=1 --", '\u0000', '🔑',
    ]
    for (const k of hostile) expect(await keys.verify({ key: k as string, startup: STARTUP })).toEqual(no('unknown'))
    expect(await keys.verify(undefined as never)).toEqual(no('unknown'))
    expect(await listDurableObjectIds(env.IDENTITIES)).toHaveLength(before)
  })

  it('answers unknown to a well-formed key nobody has, and stores nothing', async () => {
    const id = 'ab'.repeat(16)
    const secret = 'cd'.repeat(32)
    expect(await check(`ida_test_${id}_${secret}`)).toEqual(no('unknown'))
    expect(await operator.revoke({ identityId: id, keyId: 'x' })).toEqual({ ok: false, reason: 'unknown' })
    expect(await operator.freeze({ identityId: id })).toEqual({ ok: false, reason: 'unknown' })
    expect(await purchases.applyPurchase(purchase(id))).toEqual({ ok: false, reason: 'unknown' })
    expect(await keys.issueKey({ key: `ida_test_${id}_${secret}`, startup: STARTUP })).toEqual({ ok: false, reason: 'unknown' })
    expect(await keys.bindClaim({ key: `ida_test_${id}_${secret}`, startup: STARTUP, repo: 'a/b' })).toEqual({ ok: false, reason: 'unknown' })
    expect((await claim(`clm_test_${id}_${secret}`)).status).toBe(404)
    expect(await stored(id)).toBe(0)
  })

  it('refuses a real identity with the wrong secret', async () => {
    const r = await register()
    const other = await register()
    const mixed = `ida_test_${r.id}_${other.key.split('_')[3]}`
    expect(await check(mixed)).toEqual(no('unknown'))
  })

  it('is not taken for another id.org.ai credential', async () => {
    const r = await register()
    for (const prefix of ['ses_', 'oai_', 'hly_sk_', 'sk_', 'eyJ', 'clm_']) expect(r.key.startsWith(prefix)).toBe(false)
    // Production claim tokens are clm_ and hex, so the environment tells ours apart.
    expect(r.claimToken).toMatch(/^clm_test_/)
    expect(r.claimToken).not.toMatch(/^clm_[0-9a-f]/)
  })

  it('throws when the object fails: neither valid nor invalid', async () => {
    const r = await register()
    await expect(entrypoint({ IDENTITIES: failing('IDENTITIES', 'verify') }).verify({ key: r.key, startup: STARTUP })).rejects.toThrow('identity_unavailable')
    // Called inside the object: an error thrown across RPC can keep the object's
    // file open when the test ends, and then the test pool cannot reset storage.
    await runInDurableObject(env.IDENTITIES.getByName(r.id), (object, state) => {
      state.storage.kv.put('identity', { keys: 'corrupt' })
      expect(() => object.verify('0'.repeat(64), STARTUP)).toThrow()
    })
  })

  it('keeps every answer when objects are restarted', async () => {
    const [a, b, c] = [await register(), await register(), await register()]
    await operator.revoke({ identityId: a.id, keyId: a.keyId })
    await claim(b.claimToken)
    await operator.setRegistrationStop({ startup: OTHER, stopped: true })
    const before = await Promise.all([a, b, c].map((r) => check(r.key)))
    for (const stub of [...[a, b, c].map((r) => env.IDENTITIES.getByName(r.id)), env.GATE.getByName('gate')]) {
      await runInDurableObject(stub as DurableObjectStub, (_, state) => state.abort('restart')).catch(() => {})
    }
    expect(await Promise.all([a, b, c].map((r) => check(r.key)))).toEqual(before)
    expect(before.map((v) => (v.valid ? v.level : v.reason))).toEqual(['revoked', 'account', 'key'])
    expect(await keys.register(input({ startup: OTHER }))).toEqual({ ok: false, reason: 'stopped' })
  })
})

describe('revoke and freeze', () => {
  it('revokes one key at once, and only that one', async () => {
    const r = await register()
    const second = await keys.issueKey({ key: r.key, startup: STARTUP })
    if (!second.ok) throw new Error(second.reason)
    expect(await operator.revoke({ identityId: r.id, keyId: r.keyId })).toEqual({ ok: true })
    expect(await operator.revoke({ identityId: r.id, keyId: r.keyId })).toEqual({ ok: true })
    expect(await check(r.key)).toEqual(no('revoked'))
    expect(await check(second.key)).toMatchObject({ valid: true })
  })

  it('does not revoke through another identity', async () => {
    const [a, b] = [await register(), await register()]
    expect(await operator.revoke({ identityId: b.id, keyId: a.keyId })).toEqual({ ok: false, reason: 'unknown' })
    expect(await check(a.key)).toMatchObject({ valid: true })
  })

  it('never revives a revoked key through a purchase or a claim', async () => {
    const r = await register()
    await operator.revoke({ identityId: r.id, keyId: r.keyId })
    await purchases.applyPurchase(purchase(r.id))
    expect(await check(r.key)).toEqual(no('revoked'))
    await claim(r.claimToken)
    expect(await check(r.key)).toEqual(no('revoked'))
  })

  it('a frozen identity has no working keys, cannot be claimed and gets no new ones', async () => {
    const r = await register()
    const second = await keys.issueKey({ key: r.key, startup: STARTUP })
    if (!second.ok) throw new Error(second.reason)
    expect(await operator.freeze({ identityId: r.id })).toEqual({ ok: true })
    expect(await check(r.key)).toEqual(no('revoked'))
    expect(await check(second.key)).toEqual(no('revoked'))
    expect((await claim(r.claimToken)).body).toEqual({ ok: false, reason: 'frozen' })
    expect(await keys.issueKey({ key: r.key, startup: STARTUP })).toEqual({ ok: false, reason: 'revoked' })
    expect(await keys.bindClaim({ key: r.key, startup: STARTUP, repo: 'a/b' })).toEqual({ ok: false, reason: 'revoked' })
    await purchases.applyPurchase(purchase(r.id))
    expect(await check(r.key)).toEqual(no('revoked'))
  })

  it('a revoke that races checks wins for every later check', async () => {
    const r = await register()
    await Promise.all([...Array.from({ length: 10 }, () => check(r.key)), operator.revoke({ identityId: r.id, keyId: r.keyId })])
    expect(await check(r.key)).toEqual(no('revoked'))
  })
})

describe('issueKey', () => {
  const issue = (key: string, startup = STARTUP) => keys.issueKey({ key, startup })

  it('gives the holder of a valid key another one, with the same identity, startup and expiry', async () => {
    const r = await register({ claimWithinSeconds: 3600 })
    clock.forward(30 * MINUTE)
    const more = await issue(r.key)
    if (!more.ok) throw new Error(more.reason)
    expect(more).toMatchObject({ id: r.id, expiresAt: r.expiresAt })
    expect(more.keyId).not.toBe(r.keyId)
    expect(await check(r.key)).toMatchObject({ valid: true, id: r.id })
    expect(await check(more.key)).toMatchObject({ valid: true, id: r.id, keyId: more.keyId, expiresAt: r.expiresAt })
    expect(await check(more.key, OTHER)).toEqual(no('wrong_startup'))
  })

  it('accepts only a valid key', async () => {
    const r = await register({ claimWithinSeconds: 60 })
    const revoked = await register()
    await operator.revoke({ identityId: revoked.id, keyId: revoked.keyId })
    expect(await issue(revoked.key)).toEqual({ ok: false, reason: 'revoked' })
    expect(await issue(r.key, OTHER)).toEqual({ ok: false, reason: 'wrong_startup' })
    clock.forward(MINUTE)
    expect(await issue(r.key)).toEqual({ ok: false, reason: 'claim_required' })
    clock.forward(30 * DAY)
    expect(await issue(r.key)).toEqual({ ok: false, reason: 'expired' })
  })

  it('gives nothing to someone who knows only the identity id', async () => {
    const [r, mallory] = [await register(), await register()]
    const guesses = [{ identityId: r.id }, { key: r.id }, { key: r.claimToken }, { key: `ida_test_${r.id}_${mallory.key.split('_')[3]}` }]
    for (const guess of guesses) expect(await keys.issueKey({ startup: STARTUP, ...guess } as never)).toEqual({ ok: false, reason: 'unknown' })
    expect(await keys.issueKey(undefined as never)).toEqual({ ok: false, reason: 'unknown' })
    // Her own key makes a key for her own identity, whatever id she adds.
    expect(await keys.issueKey({ key: mallory.key, startup: STARTUP, identityId: r.id } as never)).toMatchObject({ ok: true, id: mallory.id })
  })

  it('works after a claim, without an expiry, and during a registration stop', async () => {
    const r = await register()
    await claim(r.claimToken)
    await operator.setRegistrationStop({ stopped: true })
    const more = await issue(r.key)
    expect(more).toMatchObject({ ok: true, id: r.id })
    expect(more).not.toHaveProperty('expiresAt')
  })

  it('a revoked key cannot make a key, also when both happen at once', async () => {
    const r = await register()
    await Promise.all([operator.revoke({ identityId: r.id, keyId: r.keyId }), issue(r.key)])
    expect(await issue(r.key)).toEqual({ ok: false, reason: 'revoked' })
  })

  it('allows 100 live keys; a revoked one makes room', async () => {
    const r = await register()
    const all = await Promise.all(Array.from({ length: MAX_LIVE_KEYS + 5 }, () => issue(r.key)))
    expect(all.filter((k) => k.ok)).toHaveLength(MAX_LIVE_KEYS - 1)
    expect(all.filter((k) => !k.ok && k.reason === 'too_many_keys')).toHaveLength(6)
    const extra = all.find((k) => k.ok)
    if (!extra?.ok) throw new Error('refused')
    await operator.revoke({ identityId: r.id, keyId: extra.keyId })
    expect(await issue(r.key)).toMatchObject({ ok: true })
    expect(await issue(r.key)).toEqual({ ok: false, reason: 'too_many_keys' })
  })

  it('remembers 1,000 keys, then forgets the oldest revoked one: rotation never ends, and no key comes back', async () => {
    const r = await register()
    const first = await issue(r.key)
    if (!first.ok) throw new Error(first.reason)
    await operator.revoke({ identityId: r.id, keyId: first.keyId })
    await runInDurableObject(env.IDENTITIES.getByName(r.id), (_, state) => {
      const record = state.storage.kv.get<{ keys: object[] }>('identity')!
      for (let i = record.keys.length; i < MAX_KEY_RECORDS; i++) record.keys.push({ id: `old${i}`, hash: '0'.repeat(64), createdAt: 0, revoked: true })
      state.storage.kv.put('identity', record)
    })
    expect(await check(first.key)).toEqual(no('revoked'))
    const next = await issue(r.key)
    if (!next.ok) throw new Error(next.reason)
    const list = await operator.listKeys({ identityId: r.id })
    expect(list.ok && list.keys).toHaveLength(MAX_KEY_RECORDS)
    expect(await check(first.key)).toEqual(no('unknown'))
    expect(await check(r.key)).toMatchObject({ valid: true })
    expect(await check(next.key)).toMatchObject({ valid: true })
  })
})

describe('revokeSelf', () => {
  const stop = (key: string, startup = STARTUP) => keys.revokeSelf({ key, startup })

  it('finishes a safe rotation: new key, switch, stop the old one', async () => {
    const old = await register()
    const fresh = await keys.issueKey({ key: old.key, startup: STARTUP })
    if (!fresh.ok) throw new Error(fresh.reason)
    expect(await check(fresh.key)).toMatchObject({ valid: true, id: old.id })
    expect(await stop(old.key)).toEqual({ ok: true })
    expect(await check(old.key)).toEqual(no('revoked'))
    expect(await check(fresh.key)).toMatchObject({ valid: true, id: old.id, expiresAt: old.expiresAt })
    expect(await stop(old.key)).toEqual({ ok: true }) // after a lost reply
  })

  it('stops only the key presented, whatever else is named', async () => {
    const [r, mallory] = [await register(), await register()]
    const child = await keys.issueKey({ key: r.key, startup: STARTUP })
    if (!child.ok) throw new Error(child.reason)
    expect(await keys.revokeSelf({ key: child.key, startup: STARTUP, keyId: r.keyId } as never)).toEqual({ ok: true })
    expect(await keys.revokeSelf({ key: mallory.key, startup: STARTUP, identityId: r.id, keyId: r.keyId } as never)).toEqual({ ok: true })
    expect(await check(child.key)).toEqual(no('revoked'))
    expect(await check(r.key)).toMatchObject({ valid: true })
  })

  it('works for a key whose time is over, and a purchase or claim does not bring it back', async () => {
    const r = await register({ claimWithinSeconds: 60 })
    clock.forward(MINUTE)
    expect(await stop(r.key)).toEqual({ ok: true })
    await purchases.applyPurchase(purchase(r.id))
    expect(await check(r.key)).toEqual(no('revoked'))
    await claim(r.claimToken)
    expect(await check(r.key)).toEqual(no('revoked'))
  })

  it('refuses a key that is not one, or is for another startup', async () => {
    const r = await register()
    expect(await stop(r.key, OTHER)).toEqual({ ok: false, reason: 'wrong_startup' })
    for (const key of [r.id, r.claimToken, `ida_test_${r.id}_${'0'.repeat(64)}`, undefined as never]) expect(await stop(key)).toEqual({ ok: false, reason: 'unknown' })
    expect(await check(r.key)).toMatchObject({ valid: true })
  })
})

describe('listKeys', () => {
  const list = async (identityId: string) => {
    const result = await operator.listKeys({ identityId })
    if (!result.ok) throw new Error(result.reason)
    return result.keys
  }

  it('shows every key and its state, and no secret or hash', async () => {
    const r = await register({ claimWithinSeconds: 3600 })
    const at = Date.now()
    clock.forward(MINUTE)
    const more = await keys.issueKey({ key: r.key, startup: STARTUP })
    if (!more.ok) throw new Error(more.reason)
    await operator.revoke({ identityId: r.id, keyId: r.keyId })
    expect(await list(r.id)).toEqual([
      { keyId: r.keyId, startup: STARTUP, createdAt: at, status: 'revoked' },
      { keyId: more.keyId, startup: STARTUP, createdAt: at + MINUTE, status: 'active' },
    ])
  })

  it('agrees with verify at every stage', async () => {
    const [r, owned] = [await register({ claimWithinSeconds: 60 }), await register({ claimWithinSeconds: 60 })]
    const status = async (x = r) => (await list(x.id))[0].status
    expect(await status()).toBe('active')
    clock.forward(MINUTE)
    expect(await status()).toBe('claim_required')
    await claim(owned.claimToken)
    clock.forward(30 * DAY)
    expect(await status()).toBe('expired')
    expect(await status(owned)).toBe('active')
    await operator.freeze({ identityId: r.id })
    expect(await status()).toBe('revoked')
  })

  it('finds the keys a thief made, so the operator can stop them', async () => {
    const r = await register()
    const child = await keys.issueKey({ key: r.key, startup: STARTUP })
    if (!child.ok) throw new Error(child.reason)
    for (const { keyId } of await list(r.id)) await operator.revoke({ identityId: r.id, keyId })
    await purchases.applyPurchase(purchase(r.id))
    expect(await check(child.key)).toEqual(no('revoked'))
  })

  it('does not know other identities', async () => {
    for (const id of ['x', 'ab'.repeat(16), undefined as never]) expect(await operator.listKeys({ identityId: id })).toEqual({ ok: false, reason: 'unknown' })
  })
})

describe('applyPurchase', () => {
  it('a 24 hour key bought for 365 days at 11:00 still works the next day', async () => {
    const r = await register({ claimWithinSeconds: 86400 })
    clock.forward(2 * HOUR)
    const event = purchase(r.id)
    expect(await purchases.applyPurchase(event)).toEqual({ ok: true, expiresAt: event.expiresAt })
    clock.forward(2 * DAY)
    expect(await check(r.key)).toEqual({ valid: true, id: r.id, keyId: r.keyId, level: 'key', expiresAt: event.expiresAt })
    clock.forward(363 * DAY)
    expect(await check(r.key)).toEqual(lapsed(r))
    clock.forward(30 * DAY - 1)
    expect(await check(r.key)).toEqual(lapsed(r))
    clock.forward(1)
    expect(await check(r.key)).toEqual(no('expired'))
  })

  it('brings back a key that ended inside the claim window', async () => {
    const r = await register({ claimWithinSeconds: 60 })
    clock.forward(HOUR)
    expect(await check(r.key)).toEqual(lapsed(r))
    await purchases.applyPurchase(purchase(r.id))
    expect(await check(r.key)).toMatchObject({ valid: true })
  })

  it('extends every key of that identity at that startup, and nothing else', async () => {
    const [r, stranger] = [await register({ claimWithinSeconds: 60 }), await register({ claimWithinSeconds: 60 })]
    const same = await keys.issueKey({ key: r.key, startup: STARTUP })
    if (!same.ok) throw new Error(same.reason)
    await purchases.applyPurchase(purchase(r.id))
    clock.forward(MINUTE)
    expect(await check(r.key)).toMatchObject({ valid: true })
    expect(await check(same.key)).toMatchObject({ valid: true })
    expect(await check(stranger.key)).toEqual(lapsed(stranger))
  })

  it('for a startup where the identity has no key is refused and not recorded, so it can be corrected', async () => {
    const r = await register()
    const event = purchase(r.id)
    expect(await purchases.applyPurchase({ ...event, startup: OTHER })).toEqual({ ok: false, reason: 'no_key_at_startup' })
    expect(await purchases.applyPurchase({ ...event, identityId: 'ab'.repeat(16) })).toEqual({ ok: false, reason: 'unknown' })
    expect(await check(r.key)).toMatchObject({ expiresAt: r.expiresAt })
    expect(await listDurableObjectIds(env.FIRST)).toHaveLength(0)
    expect(await purchases.applyPurchase(event)).toEqual({ ok: true, expiresAt: event.expiresAt })
  })

  it('still counts for an expired identity, until it is deleted', async () => {
    const r = await register()
    clock.forward(31 * DAY)
    expect(await check(r.key)).toEqual(no('expired'))
    expect(await purchases.applyPurchase(purchase(r.id))).toMatchObject({ ok: true })
    expect(await check(r.key)).toMatchObject({ valid: true, id: r.id })
    expect((await claim(r.claimToken)).status).toBe(200)
  })

  it('never shortens, in any order', async () => {
    const r = await register({ claimWithinSeconds: 86400 })
    expect(await purchases.applyPurchase(purchase(r.id, { expiresAt: Date.now() + HOUR }))).toEqual({ ok: true, expiresAt: r.expiresAt })
    const long = purchase(r.id)
    const short = purchase(r.id, { expiresAt: Date.now() + 30 * DAY })
    await Promise.all([purchases.applyPurchase(short), purchases.applyPurchase(long), purchases.applyPurchase(short)])
    expect(await check(r.key)).toMatchObject({ valid: true, expiresAt: long.expiresAt })
  })

  it('applies an event once, however often it arrives', async () => {
    const r = await register()
    const event = purchase(r.id)
    const all = await Promise.all(Array.from({ length: 10 }, () => purchases.applyPurchase(event)))
    for (const one of all) expect(one).toEqual({ ok: true, expiresAt: event.expiresAt })
  })

  it('refuses the same event id with any other contents, another identity included', async () => {
    const [r, other] = [await register(), await register()]
    const event = purchase(r.id)
    await purchases.applyPurchase(event)
    const changes = [
      { identityId: other.id }, { purchaseId: 'pur-2' }, { offer: 'month' }, { revision: 2 }, { revision: '1' },
      { purchasedAt: event.purchasedAt - 1 }, { expiresAt: event.expiresAt + 1 },
    ]
    for (const change of changes) expect(await purchases.applyPurchase({ ...event, ...change })).toEqual({ ok: false, reason: 'event_conflict' })
    expect(await purchases.applyPurchase({ ...event, startup: OTHER })).toEqual({ ok: false, reason: 'no_key_at_startup' })
    expect(await check(r.key)).toMatchObject({ expiresAt: event.expiresAt })
    expect(await check(other.key)).toMatchObject({ expiresAt: other.expiresAt })
  })

  it('two different events with one id at the same moment: one wins', async () => {
    const [a, b] = [await register(), await register()]
    const event = purchase(a.id)
    const results = await Promise.all([purchases.applyPurchase(event), purchases.applyPurchase({ ...event, identityId: b.id })])
    expect(results.filter((r) => r.ok)).toHaveLength(1)
    expect(results.filter((r) => !r.ok && r.reason === 'event_conflict')).toHaveLength(1)
  })

  it('killed after the event is recorded: the retry applies it', async () => {
    const r = await register({ claimWithinSeconds: 60 })
    const event = purchase(r.id)
    await expect(entrypoint({ IDENTITIES: failing('IDENTITIES', 'purchase') }, IdentityPurchases).applyPurchase(event)).rejects.toThrow('identity_unavailable')
    expect(await purchases.applyPurchase(event)).toEqual({ ok: true, expiresAt: event.expiresAt })
  })

  it('refuses another environment and malformed events, and records neither', async () => {
    const r = await register()
    const event = purchase(r.id)
    for (const env of ['live', 'production', '', undefined as never]) expect(await purchases.applyPurchase({ ...event, env })).toEqual({ ok: false, reason: 'wrong_env' })
    const bad = [
      { eventId: '' }, { purchaseId: undefined }, { offer: 3 }, { revision: null }, { startup: 'x' }, { identityId: 'x' },
      { expiresAt: event.purchasedAt }, { expiresAt: event.expiresAt * 1000 }, { expiresAt: event.expiresAt * 1e6 }, { expiresAt: 1e300 },
      { purchasedAt: event.purchasedAt * 1000, expiresAt: event.expiresAt * 1000 }, { purchasedAt: event.purchasedAt * 1e6, expiresAt: event.expiresAt * 1e6 },
      { purchasedAt: 1e300, expiresAt: 2e300 }, { purchasedAt: Math.floor(event.purchasedAt / 1000) }, { expiresAt: Math.floor(event.expiresAt / 1000) }, { expiresAt: Infinity }, { expiresAt: new Date(event.expiresAt).toISOString() },
    ]
    for (const change of bad) expect(await purchases.applyPurchase({ ...event, ...change } as never)).toEqual({ ok: false, reason: 'event_invalid' })
    expect(await check(r.key)).toMatchObject({ expiresAt: r.expiresAt })
    expect(await purchases.applyPurchase(event)).toMatchObject({ ok: true })
  })
})

describe('purchase times', () => {
  it('may span 10 years and no more', async () => {
    const r = await register()
    const purchasedAt = Date.now()
    const tenYears = new Date(purchasedAt).setUTCFullYear(new Date(purchasedAt).getUTCFullYear() + 10)
    expect(await purchases.applyPurchase(purchase(r.id, { purchasedAt, expiresAt: purchasedAt + 3653 * DAY + 1 }))).toEqual({ ok: false, reason: 'event_invalid' })
    expect(await purchases.applyPurchase(purchase(r.id, { purchasedAt, expiresAt: tenYears }))).toEqual({ ok: true, expiresAt: tenYears })
  })

  it('may be at most 5 minutes ahead of our clock, and as late as needed', async () => {
    const r = await register()
    const at = (ms: number) => purchase(r.id, { purchasedAt: Date.now() + ms })
    expect(await purchases.applyPurchase(at(5 * MINUTE + 1))).toEqual({ ok: false, reason: 'event_invalid' })
    expect(await purchases.applyPurchase(at(5 * MINUTE))).toMatchObject({ ok: true })
    expect(await purchases.applyPurchase(at(-20 * DAY))).toMatchObject({ ok: true })
  })
})

describe('claim_required at checkout', () => {
  it('names the identity, so the purchase reaches it and the same key works again', async () => {
    const r = await register({ claimWithinSeconds: 60 })
    clock.forward(2 * DAY)
    const proof = await check(r.key)
    if (proof.valid || proof.reason !== 'claim_required') throw new Error('wrong answer')
    expect(proof).toEqual(lapsed(r))
    expect(await purchases.applyPurchase(purchase(proof.id))).toMatchObject({ ok: true })
    expect(await check(r.key)).toMatchObject({ valid: true, id: r.id, keyId: r.keyId })
  })

  it('no other refusal names anybody', async () => {
    const [r, revoked] = [await register(), await register()]
    await operator.revoke({ identityId: revoked.id, keyId: revoked.keyId })
    for (const answer of [await check(r.key, OTHER), await check(revoked.key), await check('x')]) expect(Object.keys(answer).sort()).toEqual(['reason', 'valid'])
    clock.forward(30 * DAY)
    expect(await check(r.key)).toEqual(no('expired'))
  })
})

describe('everything at once', () => {
  it.each([0, 1, 2, 3, 4, 5])('a revoked key and a frozen identity stay so (order %i)', async (n) => {
    const call = input()
    const r = await register(call)
    const kill = n % 2 ? () => operator.freeze({ identityId: r.id }) : () => operator.revoke({ identityId: r.id, keyId: r.keyId })
    const calls: Array<() => Promise<unknown>> = [
      () => check(r.key), () => purchases.applyPurchase(purchase(r.id)), () => claim(r.claimToken), () => keys.issueKey({ key: r.key, startup: STARTUP }),
      () => keys.bindClaim({ key: r.key, startup: STARTUP, repo: 'alice/app' }), kill,
    ]
    await Promise.all([...calls.slice(n), ...calls.slice(0, n)].map((f) => f()))
    expect(await check(r.key)).toEqual(no('revoked'))
    await purchases.applyPurchase(purchase(r.id))
    await claim(r.claimToken)
    expect(await check(r.key)).toEqual(no('revoked'))
    expect(await keys.register(call)).toEqual({ ok: false, reason: 'request_used' })
  })
})

describe('the sweep', () => {
  const sweep = (id: string) => runDurableObjectAlarm(env.IDENTITIES.getByName(id))

  it('keeps an ended identity for 30 more days, then deletes it', async () => {
    const r = await register()
    clock.forward(30 * DAY)
    await sweep(r.id)
    expect(await check(r.key)).toEqual(no('expired'))
    clock.forward(30 * DAY)
    expect(await sweep(r.id)).toBe(true)
    expect(await stored(r.id)).toBe(0)
    expect(await check(r.key)).toEqual(no('unknown'))
  })

  it('keeps a paid identity until its claim window has ended too', async () => {
    const r = await register()
    await purchases.applyPurchase(purchase(r.id))
    clock.forward(60 * DAY)
    await sweep(r.id)
    expect(await check(r.key)).toMatchObject({ valid: true })
    clock.forward(305 * DAY)
    await sweep(r.id)
    expect(await check(r.key)).toEqual(lapsed(r))
    clock.forward(30 * DAY)
    await sweep(r.id)
    expect(await check(r.key)).toEqual(no('expired'))
    clock.forward(30 * DAY - 1)
    await sweep(r.id)
    expect(await stored(r.id)).toBe(1)
    clock.forward(1)
    await sweep(r.id)
    expect(await stored(r.id)).toBe(0)
  })

  it('never deletes a claimed identity', async () => {
    const r = await register()
    await claim(r.claimToken)
    clock.forward(400 * DAY)
    expect(await sweep(r.id)).toBe(false)
    await runInDurableObject(env.IDENTITIES.getByName(r.id), (object) => object.alarm())
    expect(await check(r.key)).toMatchObject({ valid: true, level: 'account' })
  })

  it('a swept request id starts a new identity', async () => {
    const call = input({ requestId: requestId() })
    const r = await register(call)
    clock.forward(30 * DAY + SECOND)
    expect((await register(call)).id).not.toBe(r.id)
  })
})
