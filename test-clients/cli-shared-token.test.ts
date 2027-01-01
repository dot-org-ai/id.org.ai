/**
 * Three published CLIs share one token file (~/.id.org.ai/token, mirrored to
 * ~/.oauth.do/token): the auto.dev CLI, id.org.ai 0.3.1 and oauth.do 0.3.3.
 * Whoever wrote it last owns the grant; the others read, refresh and end it.
 */
import { describe, expect, it } from 'vitest'
import { Machine } from './harness/cli'
import { deviceGrant, expire, introspect, newPerson, refresh, signedIn, userinfo } from './harness/issuer'

const AUTO = 'auto.dev 0.1.29'
const ID = 'id.org.ai 0.3.1'
const OAUTH = 'oauth.do 0.3.3'

describe.concurrent('one token file, three CLIs', () => {
  it('a sign-in with any of them is used by all of them', async () => {
    const person = await newPerson('shared')
    const browser = await signedIn(person.email)
    const machine = new Machine()
    for (const cli of [AUTO, ID, OAUTH] as const) {
      const login = await machine.login(cli, browser)
      expect(login.code).toBe(0)
      expect(login.output).toContain('Login successful!')
      const { accessToken } = machine.token!
      expect((await machine.run(AUTO, ['whoami'])).output).toContain(person.email)
      expect((await machine.run(ID, ['whoami'])).output).toContain(person.email)
      expect((await machine.run(ID, ['token'])).output.trim()).toBe(accessToken)
      expect((await machine.run(OAUTH, ['token'])).output.trim()).toBe(accessToken)
    }
  }, 120_000) // three logins, each waiting out a five-second poll

  it('the last login wins, and the earlier grant still works at the server', async () => {
    const person = await newPerson('last')
    const browser = await signedIn(person.email)
    const first = await deviceGrant('auto_dev_cli', browser)
    const machine = new Machine()
    machine.storeGrant(first)
    await machine.login(ID, browser)
    expect(machine.token!.accessToken).not.toBe(first.access_token)
    expect((await userinfo(first.access_token)).status).toBe(200)
    expect((await refresh('auto_dev_cli', first.refresh_token)).status).toBe(200)
  })

  // Pinned, not endorsed: each CLI refreshes as itself, and the issuer only
  // lets the issuing client refresh. The refusal must not spend the token.
  it.each([
    { issued: 'auto_dev_cli', owner: AUTO, other: ID },
    { issued: 'id_org_ai_cli', owner: ID, other: AUTO },
  ] as const)('today: $other cannot refresh a token $owner obtained, and does not break it', async ({ issued, owner, other }) => {
    const person = await newPerson('cross')
    const grant = await deviceGrant(issued, await signedIn(person.email))
    const machine = new Machine()
    machine.storeGrant(grant)
    await expire(grant.access_token)
    machine.passAnHour()
    const before = machine.token

    const refused = await machine.run(other, ['whoami'])
    expect(refused.output).toMatch(/Not authenticated|could not fetch user info/)
    expect(machine.calls()).toMatchObject([
      { path: '/oauth/token', status: 400 },
      { path: '/oauth/userinfo', status: 401 },
    ])
    expect(machine.token).toEqual(before)

    expect((await machine.run(owner, ['whoami'])).output).toContain(person.email)
    expect(machine.token!.refreshToken).not.toBe(grant.refresh_token)
  })

  it.each([AUTO, ID] as const)('logging out of %s ends the session for the others', async (cli) => {
    const person = await newPerson('logout')
    const grant = await deviceGrant(cli === AUTO ? 'id_org_ai_cli' : 'auto_dev_cli', await signedIn(person.email))
    const machine = new Machine()
    machine.storeGrant(grant)
    expect((await machine.run(cli, ['logout'])).code).toBe(0)
    expect(await introspect(grant.access_token)).toEqual({ active: false })
    expect(await introspect(grant.refresh_token)).toEqual({ active: false })
    expect((await machine.run(AUTO, ['whoami'])).output).toContain('Not logged in')
    expect((await machine.run(ID, ['whoami'])).output).toContain('Not logged in')
  })

  it('oauth.do removes the shared file on logout', async () => {
    const person = await newPerson('oauthdo')
    const machine = new Machine()
    machine.storeGrant(await deviceGrant('oauth_do_cli', await signedIn(person.email)))
    expect((await machine.run(OAUTH, ['logout'])).output).toContain('Logged out successfully')
    expect(machine.calls()).toMatchObject([{ method: 'POST', path: '/logout', status: 200 }])
    expect(machine.token).toBeUndefined()
  })

  // Pinned, not endorsed: this CLI asks GET /me, which does not accept the
  // opaque access tokens it signs in with.
  it('today: oauth.do 0.3.3 whoami says "Not authenticated" with a working token', async () => {
    const person = await newPerson('me')
    const grant = await deviceGrant('oauth_do_cli', await signedIn(person.email))
    const machine = new Machine()
    machine.storeGrant(grant)
    expect((await userinfo(grant.access_token)).body.email).toBe(person.email)
    expect((await machine.run(OAUTH, ['whoami'])).output).toContain('Not authenticated')
    expect(machine.calls()).toMatchObject([{ path: '/me', status: 401 }])
  })
})
