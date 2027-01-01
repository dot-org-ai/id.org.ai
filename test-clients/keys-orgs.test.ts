/**
 * API keys and organization switching over HTTP, as the dashboard and scripts
 * call them: with the browser session, or with a bearer key.
 */
import { describe, expect, inject, it } from 'vitest'
import { Browser } from './harness/browser'
import { issuerUrl, newOrg, newPerson, signedIn } from './harness/issuer'

type Caller = (path: string, init?: { method?: string; json?: unknown }) => Promise<{ status: number; body: any }>

function caller(send: (url: string, init: RequestInit) => Promise<Response>, extra: Record<string, string> = {}): Caller {
  return async (path, { method = 'GET', json } = {}) => {
    const res = await send(issuerUrl(path), { method, headers: { accept: 'application/json', ...(json !== undefined && { 'content-type': 'application/json' }), ...extra }, ...(json !== undefined && { body: JSON.stringify(json) }) })
    return { status: res.status, body: await res.json() }
  }
}
const asBrowser = (b: Browser, extra?: Record<string, string>) => caller((url, init) => b.request(url, init), extra)
const asKey = (key: string, extra: Record<string, string> = {}) => caller(fetch, { authorization: `Bearer ${key}`, ...extra })

async function operatorKey(identityId: string): Promise<string> {
  const res = await fetch(issuerUrl('/__test/admin-key'), { method: 'POST', body: JSON.stringify({ identityId }) })
  return ((await res.json()) as { key: string }).key
}

describe('API keys, where id.org.ai issues its own', () => {
  const NATIVE = { 'x-test-native-keys': '1' }

  it('an admin key creates a key, lists it, and revokes it', async () => {
    const person = await newPerson('keys')
    await signedIn(person.email)
    const admin = asKey(await operatorKey(`human:${person.id}`), NATIVE)

    const created = await admin('/api/keys', { method: 'POST', json: { name: 'ci', scopes: ['read'] } })
    expect(created.status).toBe(201)
    expect(created.body).toMatchObject({ id: expect.any(String), key: expect.stringMatching(/^hly_sk_/), name: 'ci', scopes: ['read'] })
    const { id, key } = created.body
    const child = asKey(key, NATIVE)
    expect(await child('/me')).toMatchObject({ status: 200, body: { id: `human:${person.id}`, email: person.email, permissions: ['read'] } })

    const { body: listed } = await admin('/api/keys')
    expect(listed.keys.find((k: { id: string }) => k.id === id)).toMatchObject({ name: 'ci' })
    expect(JSON.stringify(listed)).not.toContain(key)
    // A key without issuing authority cannot make another.
    expect((await child('/api/keys', { method: 'POST', json: { name: 'more' } })).status).toBe(403)

    expect(await admin(`/api/keys/${id}`, { method: 'DELETE' })).toMatchObject({ status: 200, body: { id, status: 'revoked' } })
    expect((await child('/me')).status).toBe(401)
    expect((await child('/api/keys')).status).toBe(401)
    expect((await admin('/api/keys/no-such-key', { method: 'DELETE' })).status).toBe(404)
  })

  it('refuses a caller with no credentials', async () => {
    const nobody = caller(fetch, NATIVE)
    expect((await nobody('/api/keys')).status).toBe(401)
    expect((await nobody('/api/keys/some-key', { method: 'DELETE' })).status).toBe(401)
  })

  // Pinned, not endorsed: refused, but as a server error rather than a 401.
  it('today: creating a key with no credentials answers 500', async () => {
    expect((await caller(fetch, NATIVE)('/api/keys', { method: 'POST', json: { name: 'x' } })).status).toBe(500)
  })
})

// Pinned, not endorsed. The worker calls POST and GET https://api.workos.com/api_keys,
// which WorkOS does not have (its keys live under /organizations/{id}/api_keys),
// and validates with a field WorkOS does not read. The stub answers as WorkOS
// documents, so these flip when the calls are corrected.
describe('API keys, where WorkOS issues them (as in production)', () => {
  it('today: a signed-in person cannot create a key (403), and listing answers 500', async () => {
    const browser = await signedIn((await newPerson('wkeys')).email)
    const person = asBrowser(browser)
    expect(await person('/api/keys', { method: 'POST', json: { name: 'mine' } })).toMatchObject({ status: 403, body: { error: 'forbidden' } })
    expect(await person('/api/keys')).toMatchObject({ status: 500, body: { error_description: 'WorkOS list API keys failed: 404' } })
  })

  it('today: an admin key gets 500 from create', async () => {
    const person = await newPerson('wadmin')
    await signedIn(person.email)
    const admin = asKey(await operatorKey(`human:${person.id}`))
    const created = await admin('/api/keys', { method: 'POST', json: { name: 'ci' } })
    expect(created.status).toBe(500)
    expect(created.body.error_description).toContain('WorkOS create API key failed: 404')
  })

  it('today: a working WorkOS key is reported invalid', async () => {
    const org = await newOrg('Key Owner', await newPerson('wvalid'), 'admin')
    const made = await fetch(new URL(`/organizations/${org}/api_keys`, inject('workos')), { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ name: 'live' }) })
    const { value } = (await made.json()) as { value: string }
    expect(await caller(fetch)('/validate-api-key', { method: 'POST', json: { api_key: value } })).toEqual({ status: 200, body: { valid: false } })
  })
})

describe('switching organization in the browser session', () => {
  it('moves the session to the other organization, with the role held there', async () => {
    const person = await newPerson('org', ['Olive', 'Org'])
    const first = await newOrg('First', person, 'admin')
    const second = await newOrg('Second', person, 'member')
    const browser = await signedIn(person.email)
    const session = asBrowser(browser)
    expect((await session('/api/session')).body).toMatchObject({ organizationId: first, user: { id: person.id, email: person.email } })
    expect((await session('/api/orgs')).body.organizations.map((o: { id: string; role: string }) => [o.id, o.role]).sort()).toEqual([[first, 'admin'], [second, 'member']].sort())

    const before = browser.cookie('auth')
    const switched = await session('/api/session/organization', { method: 'POST', json: { organizationId: second } })
    expect(switched).toMatchObject({ status: 200, body: { organizationId: second, user: { id: person.id, organizationId: second, role: 'member' } } })
    expect(browser.cookie('auth')).not.toBe(before)
    expect((await session('/api/session')).body).toMatchObject({ organizationId: second, user: { role: 'member', firstName: 'Olive' } })
    expect((await session('/me')).body).toMatchObject({ id: person.id, organizationId: second, roles: ['member'] })

    expect((await session('/api/session/organization', { method: 'POST', json: { organizationId: first } })).body.user.role).toBe('admin')
  })

  it('refuses an organization the person is not in, and leaves the session as it was', async () => {
    const person = await newPerson('org-out')
    const mine = await newOrg('Mine', person, 'admin')
    const theirs = await newOrg('Theirs', await newPerson('org-other'), 'admin')
    const session = asBrowser(await signedIn(person.email))
    expect((await session('/api/session/organization', { method: 'POST', json: { organizationId: theirs } })).status).toBe(403)
    expect((await session('/api/session/organization', { method: 'POST', json: {} })).status).toBe(400)
    expect((await session('/api/session')).body.organizationId).toBe(mine)
  })

  it('signing out ends the session itself, not just the cookie', async () => {
    const browser = await signedIn((await newPerson('org-signout')).email)
    const copy = { cookie: `auth=${browser.cookie('auth')}` }
    expect((await caller(fetch, copy)('/api/session')).status).toBe(200)
    expect((await asBrowser(browser)('/api/logout', { method: 'POST' })).status).toBe(200)
    expect(browser.cookie('auth')).toBeUndefined()
    expect((await caller(fetch, copy)('/api/session')).status).toBe(401)
    expect((await caller(fetch, copy)('/api/session/organization', { method: 'POST', json: { organizationId: 'org_x' } })).status).toBe(401)
  })
})
