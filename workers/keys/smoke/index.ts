/** The README's worked example against a real issuer. Answers 200 if every step is right, or 500 naming the first wrong one. */
import type { IdentityKeys, IdentityOperator, IdentityPurchases } from '../index'

const DAY = 24 * 60 * 60 * 1000

export interface Bindings {
  KEYS: Service<IdentityKeys>
  PURCHASES: Service<IdentityPurchases>
  OPERATOR: Service<IdentityOperator>
}

export async function smoke({ KEYS: keys, PURCHASES: purchases, OPERATOR: operator }: Bindings): Promise<string[]> {
  const passed: string[] = []
  const expect = (step: string, got: unknown, want: Record<string, unknown>) => {
    const actual = got as Record<string, unknown>
    // Never print what came back: it can hold a key.
    for (const [name, value] of Object.entries(want)) if (actual[name] !== value) throw new Error(`${step}: wrong ${name}`)
    passed.push(step)
  }
  const startup = 'https://smoke.example.com'
  const request = { startup, claimWithinSeconds: 86400, ip: '192.0.2.1', requestId: `${crypto.randomUUID()}${crypto.randomUUID()}` }
  const first = await keys.register(request)
  expect('register', first, { ok: true })
  const r = await keys.register(request)
  expect('the same request id keeps the identity', r, { ok: true, id: (first as { id?: string }).id })
  if (!first.ok || !r.ok) throw new Error('register: refused')
  expect('the replaced key is unknown', await keys.verify({ key: first.key, startup }), { valid: false, reason: 'unknown' })
  expect('verify', await keys.verify({ key: r.key, startup }), { valid: true, id: r.id, level: 'key', expiresAt: r.expiresAt })
  expect('a used request id is refused', await keys.register(request), { ok: false, reason: 'request_used' })
  expect('wrong startup', await keys.verify({ key: r.key, startup: 'https://other.example.com' }), { valid: false, reason: 'wrong_startup' })

  const purchasedAt = Date.now()
  const event = { eventId: crypto.randomUUID(), env: 'test', startup, identityId: r.id, purchaseId: 'smoke', offer: 'year', revision: 1, purchasedAt, expiresAt: purchasedAt + 365 * DAY }
  expect('purchase', await purchases.applyPurchase(event), { ok: true, expiresAt: event.expiresAt })
  expect('purchase again', await purchases.applyPurchase(event), { ok: true, expiresAt: event.expiresAt })
  expect('same event, other contents', await purchases.applyPurchase({ ...event, expiresAt: event.expiresAt + 1 }), { ok: false, reason: 'event_conflict' })
  expect('the key now has the bought expiry', await keys.verify({ key: r.key, startup }), { valid: true, expiresAt: event.expiresAt })
  const second = await keys.issueKey({ key: r.key, startup })
  expect('another key', second, { ok: true, id: r.id, expiresAt: event.expiresAt })
  expect('an identity id is not a key', await keys.issueKey({ key: r.id, startup }), { ok: false, reason: 'unknown' })
  if (!second.ok) throw new Error('another key: refused')
  expect('a key stops itself', await keys.revokeSelf({ key: second.key, startup }), { ok: true })
  const listed = await operator.listKeys({ identityId: r.id })
  expect('the operator lists both keys', { states: listed.ok && listed.keys.map((k) => k.status).join() }, { states: 'active,revoked' })
  expect('revoke', await operator.revoke({ identityId: r.id, keyId: r.keyId }), { ok: true })
  expect('a revoked key', await keys.verify({ key: r.key, startup }), { valid: false, reason: 'revoked' })
  expect('freeze, to clean up', await operator.freeze({ identityId: r.id }), { ok: true })
  return passed
}

export default {
  async fetch(_request, env) {
    try {
      return Response.json({ ok: true, passed: await smoke(env) })
    } catch (err) {
      return Response.json({ ok: false, error: err instanceof Error ? err.message : 'failed' }, { status: 500 })
    }
  },
} satisfies ExportedHandler<Bindings>
