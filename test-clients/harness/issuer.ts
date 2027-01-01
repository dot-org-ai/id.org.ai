/** What the tests do to the issuer and its WorkOS stub directly, over HTTP. */
import { inject } from 'vitest'
import { Browser } from './browser'

export interface Tokens {
  access_token: string
  refresh_token: string
  token_type: string
  expires_in: number
  scope: string
  id_token?: string
}

export const issuerUrl = (path: string) => new URL(path, inject('issuer')).href

/** A new WorkOS user, so no two tests share a person, a grant or a budget. */
export async function newPerson(label: string, name = ['Test', 'Person']): Promise<{ id: string; email: string; name: string }> {
  const email = `${label}-${crypto.randomUUID().slice(0, 8)}@example.com`
  const workos = (path: string, method: string, body: object) =>
    fetch(new URL(path, inject('workos')), { method, headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) }).then((r) => r.json())
  // The stub creates the user when a code is sent to a new address.
  const { user_id: id } = (await workos('/user_management/magic_auth', 'POST', { email })) as { user_id: string }
  await workos(`/user_management/users/${id}`, 'PUT', { first_name: name[0], last_name: name[1] })
  return { id, email, name: name.join(' ') }
}

export async function newOrg(name: string, member: { id: string }, role: string): Promise<string> {
  const post = (path: string, body: object) =>
    fetch(new URL(path, inject('workos')), { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) }).then((r) => r.json())
  const org = (await post('/organizations', { name })) as { id: string }
  await post('/user_management/organization_memberships', { user_id: member.id, organization_id: org.id, role_slug: role })
  return org.id
}

export async function signedIn(email: string): Promise<Browser> {
  const browser = new Browser()
  await browser.signIn(email)
  return browser
}

export async function post(path: string, body: Record<string, string>) {
  const res = await fetch(issuerUrl(path), { method: 'POST', body: new URLSearchParams(body) })
  const text = await res.text()
  return { status: res.status, body: (text ? JSON.parse(text) : {}) as Record<string, any> }
}

export const refresh = (clientId: string, token: string) => post('/oauth/token', { grant_type: 'refresh_token', client_id: clientId, refresh_token: token })
export const revoke = (clientId: string, token: string) => post('/oauth/revoke', { client_id: clientId, token })
export const introspect = async (token: string) => (await post('/oauth/introspect', { token })).body

export async function userinfo(token: string) {
  const res = await fetch(issuerUrl('/oauth/userinfo'), { headers: { authorization: `Bearer ${token}` } })
  return { status: res.status, body: (await res.json()) as Record<string, any> }
}

/** Let a token's lifetime pass. */
export async function expire(token: string): Promise<void> {
  const res = await fetch(issuerUrl('/__test/expire'), { method: 'POST', body: JSON.stringify({ token }) })
  if (!res.ok) throw new Error(`expire: ${await res.text()}`)
}

/** Make the issuer's storage fail for one record behind an access token. */
export async function breakStorage(token: string, record: 'token' | 'revocation' | 'person'): Promise<void> {
  const res = await fetch(issuerUrl('/__test/break-storage'), { method: 'POST', body: JSON.stringify({ token, record }) })
  if (!res.ok) throw new Error(`breakStorage: ${await res.text()}`)
}

/** A device grant without a CLI's five-second poll: approve first, then collect. */
export async function deviceGrant(clientId: string, browser: Browser): Promise<Tokens> {
  const { body: device } = await post('/oauth/device', { client_id: clientId, scope: 'openid profile email' })
  await browser.decideDevice(device.verification_uri_complete)
  const { status, body } = await post('/oauth/token', { grant_type: 'urn:ietf:params:oauth:grant-type:device_code', client_id: clientId, device_code: device.device_code })
  if (status !== 200) throw new Error(`device grant: ${JSON.stringify(body)}`)
  return body as Tokens
}
