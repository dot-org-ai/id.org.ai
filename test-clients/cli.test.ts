/**
 * The auto.dev CLI as people have it installed (npm @auto.dev/sdk, oldest,
 * middle and latest version in use), run as a real process against the local
 * issuer. A change to id.org.ai that fails here breaks people who will not
 * upgrade first.
 */
import { describe, expect, it } from 'vitest'
import { Machine, type Cli } from './harness/cli'
import { deviceGrant, expire, introspect, newOrg, newPerson, post, refresh, revoke, rotatedAgo, signedIn, userinfo } from './harness/issuer'

const CLIENT = 'auto_dev_cli'
const VERSIONS: Cli[] = ['auto.dev 0.1.29', 'auto.dev 0.1.18', 'auto.dev 0.1.0']

/** A person, their browser and a machine already signed in to the CLI. */
async function signedInMachine(label: string) {
  const person = await newPerson(label)
  const browser = await signedIn(person.email)
  const grant = await deviceGrant(CLIENT, browser)
  const machine = new Machine()
  machine.storeGrant(grant)
  return { person, browser, grant, machine }
}

describe.concurrent.each(VERSIONS)('%s', (cli) => {
  it('signs in with the device flow and says who you are', async () => {
    const person = await newPerson('signin', ['Ada', 'Driver'])
    const machine = new Machine()
    const before = Date.now()
    const login = await machine.login(cli, await signedIn(person.email))
    expect(login.output).toContain('Login successful!')
    expect(login.code).toBe(0)

    const token = machine.token!
    expect(token.accessToken).toMatch(/^at_/)
    expect(token.refreshToken).toMatch(/^rt_/)
    // One hour: what decides when this client refreshes.
    expect(token.expiresAt! - before).toBeGreaterThan(3590_000)
    expect(token.expiresAt! - Date.now()).toBeLessThanOrEqual(3600_000)
    expect(machine.files.map((f) => machine.mode(f))).toEqual(['600', '600'])
    expect(machine.calls().filter((c) => c.path === '/oauth/device')).toMatchObject([{ status: 200, body: { client_id: CLIENT, scope: 'openid profile email' } }])

    const whoami = await machine.run(cli, ['whoami'])
    expect(whoami.code).toBe(0)
    for (const shown of [person.email, 'Ada Driver', `human:${person.id}`]) expect(whoami.output).toContain(shown)
    expect(machine.calls()).toMatchObject([{ path: '/oauth/userinfo', status: 200 }])
  })

  it('stops when the person denies the device', async () => {
    const person = await newPerson('deny')
    const machine = new Machine()
    const login = await machine.login(cli, await signedIn(person.email), 'deny')
    expect(login.code).toBe(1)
    expect(login.output).toContain('Login failed: Access denied by user')
    expect(machine.token).toBeUndefined()
  })

  it('refreshes an expired token, rotates it, and stays signed in', async () => {
    const { person, grant, machine } = await signedInMachine('refresh')
    let previous = grant.refresh_token
    for (let hour = 1; hour <= 3; hour++) {
      await expire(machine.token!.accessToken)
      machine.passAnHour()
      const whoami = await machine.run(cli, ['whoami'])
      expect(whoami.output).toContain(person.email)
      expect(machine.calls()).toMatchObject([
        { path: '/oauth/token', status: 200, body: { grant_type: 'refresh_token', client_id: CLIENT, refresh_token: previous } },
        { path: '/oauth/userinfo', status: 200 },
      ])
      const token = machine.token!
      expect(token.refreshToken).toMatch(/^rt_/)
      expect(token.refreshToken).not.toBe(previous)
      expect(token.expiresAt! - Date.now()).toBeGreaterThan(3500_000)
      await rotatedAgo(previous, 31_000)
      expect(await introspect(previous)).toEqual({ active: false })
      previous = token.refreshToken!
    }
  })

  it('two processes refreshing at the same expiry both stay signed in, expiry after expiry', async () => {
    const { person, grant, machine } = await signedInMachine('together')
    let previous = grant.refresh_token
    for (let hour = 1; hour <= 3; hour++) {
      await expire(machine.token!.accessToken)
      machine.passAnHour()
      for (const whoami of await machine.runTogether(cli, ['whoami'], 2)) expect(whoami.output).toContain(person.email)
      const refreshes = machine.calls().filter((c) => c.path === '/oauth/token')
      expect(refreshes).toMatchObject([1, 2].map(() => ({ status: 200, body: { client_id: CLIENT, refresh_token: previous } })))
      expect(machine.token!.refreshToken).not.toBe(previous)
      previous = machine.token!.refreshToken!
    }
    expect((await userinfo(machine.token!.accessToken)).status).toBe(200)
  })

  it('does not refresh before the expiry it was given, even if the server ended the token', async () => {
    const { machine, grant } = await signedInMachine('early')
    await expire(grant.access_token)
    const whoami = await machine.run(cli, ['whoami'])
    expect(whoami.code).toBe(0)
    expect(whoami.output).toContain('Authenticated (could not fetch user info)')
    expect(machine.calls()).toMatchObject([{ path: '/oauth/userinfo', status: 401 }])
  })

  it('keeps its expired token when the refresh is refused, until the next login', async () => {
    const { machine, grant } = await signedInMachine('refused')
    await revoke(CLIENT, grant.refresh_token)
    machine.passAnHour()
    const kept = machine.token
    const whoami = await machine.run(cli, ['whoami'])
    expect(whoami.code).toBe(0)
    expect(whoami.output).toContain('Authenticated (could not fetch user info)')
    expect(machine.token).toEqual(kept)
    expect(machine.calls()).toMatchObject([
      { path: '/oauth/token', status: 400 },
      { path: '/oauth/userinfo', status: 401 },
    ])
    // The error the CLI's refresh is refused with.
    expect((await refresh(CLIENT, grant.refresh_token)).body.error).toBe('invalid_grant')
  })

  it('logs out: both tokens end at the server, though the CLI revokes as id_org_ai_cli', async () => {
    const { machine, grant } = await signedInMachine('logout')
    const logout = await machine.run(cli, ['logout'])
    expect(logout.code).toBe(0)
    expect(logout.output).toContain('Logged out. Credentials cleared.')

    const calls = machine.calls()
    expect(calls.map((c) => [c.path, c.status])).toEqual([
      ['/oauth/revoke', 200],
      ['/oauth/revoke', 200],
    ])
    // The tokens belong to auto_dev_cli. The published package names itself
    // instead; a server that starts to refuse that stops logging people out.
    expect(calls.map((c) => c.body.client_id)).toEqual(['id_org_ai_cli', 'id_org_ai_cli'])
    expect(calls.map((c) => c.body.token).sort()).toEqual([grant.access_token, grant.refresh_token].sort())

    expect((await userinfo(grant.access_token)).status).toBe(401)
    expect(await introspect(grant.access_token)).toEqual({ active: false })
    expect(await introspect(grant.refresh_token)).toEqual({ active: false })
    expect((await refresh(CLIENT, grant.refresh_token)).body.error).toBe('invalid_grant')
    expect(machine.token).toBeUndefined()
    expect((await machine.run(cli, ['whoami'])).output).toContain('Not logged in')
  })
})

describe('the device flow auto_dev_cli uses', () => {
  it('carries the workspace the person picked, through a refresh', async () => {
    const person = await newPerson('workspace')
    const org = await newOrg('Example Motors', person, 'member')
    const browser = await signedIn(person.email)
    const { body: device } = await post('/oauth/device', { client_id: CLIENT, scope: 'openid profile email' })
    await browser.decideDevice(device.verification_uri_complete, 'approve', org)
    const { body: first } = await post('/oauth/token', { grant_type: 'urn:ietf:params:oauth:grant-type:device_code', client_id: CLIENT, device_code: device.device_code })
    const { body: second } = await refresh(CLIENT, first.refresh_token)
    for (const token of [first.access_token, second.access_token]) expect((await userinfo(token)).body).toMatchObject({ sub: `human:${person.id}`, org_id: org, org_name: 'Example Motors' })

    const machine = new Machine()
    machine.storeGrant(second as never)
    expect((await machine.run('auto.dev 0.1.29', ['whoami'])).output).toContain(org)
  })

  it('answers the errors the CLI polls on: pending, too fast, then used', async () => {
    const poll = (device_code: string) => post('/oauth/token', { grant_type: 'urn:ietf:params:oauth:grant-type:device_code', client_id: CLIENT, device_code })
    const { body: device } = await post('/oauth/device', { client_id: CLIENT, scope: 'openid profile email' })
    expect(device).toMatchObject({ interval: 5, expires_in: 1800, verification_uri: expect.stringMatching(/\/device$/) })
    expect(await poll(device.device_code)).toMatchObject({ status: 400, body: { error: 'authorization_pending' } })
    expect(await poll(device.device_code)).toMatchObject({ status: 400, body: { error: 'slow_down' } })

    const person = await newPerson('poll')
    await (await signedIn(person.email)).decideDevice(device.verification_uri_complete)
    expect((await poll(device.device_code)).status).toBe(200)
    expect(await poll(device.device_code)).toMatchObject({ status: 400, body: { error: 'invalid_grant' } })
  })
})
