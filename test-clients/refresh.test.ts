/**
 * auto_dev_cli's refresh token held by a server that nobody watches: it must
 * keep working for weeks, and when it stops nobody is there to sign in again.
 */
import { beforeEach, describe, expect, it } from 'vitest'
import type { Browser } from './harness/browser'
import { breakStorage, deviceGrant, expire, introspect, issuerUrl, newPerson, post, refresh, revoke, signedIn, userinfo, type Tokens } from './harness/issuer'

const CLIENT = 'auto_dev_cli'

let person: Awaited<ReturnType<typeof newPerson>>
let browser: Browser
beforeEach(async () => {
  person = await newPerson('unattended', ['Fleet', 'Service'])
  browser = await signedIn(person.email)
})

/** Shared storage, one refresh at a time, rotation saved before use. */
class TokenKeeper {
  refreshes = 0
  private rotating?: Promise<string>
  constructor(private saved: { access: string; refresh: string; expiresAt: number }) {}

  static from(t: Tokens) {
    return new TokenKeeper({ access: t.access_token, refresh: t.refresh_token, expiresAt: Date.now() + t.expires_in * 1000 })
  }
  get current() {
    return this.saved
  }
  async anHourLater() {
    await expire(this.saved.access)
    this.saved.expiresAt = Date.now() - 1000
  }
  async token(): Promise<string> {
    if (this.saved.expiresAt - Date.now() > 30_000) return this.saved.access
    this.rotating ??= this.rotate().finally(() => (this.rotating = undefined))
    return this.rotating
  }
  private async rotate(): Promise<string> {
    this.refreshes++
    const { status, body } = await refresh(CLIENT, this.saved.refresh)
    if (status !== 200) throw new Error(body.error)
    this.saved = { access: body.access_token, refresh: body.refresh_token, expiresAt: Date.now() + body.expires_in * 1000 }
    return this.saved.access
  }
}

describe('an unattended refresh loop', () => {
  it('runs for 24 expiries with 8 requests arriving at each, on 24 refreshes', async () => {
    const keeper = TokenKeeper.from(await deviceGrant(CLIENT, browser))
    for (let hour = 1; hour <= 24; hour++) {
      await keeper.anHourLater()
      const tokens = await Promise.all(Array.from({ length: 8 }, () => keeper.token()))
      expect(new Set(tokens).size).toBe(1)
      expect(await userinfo(tokens[0]!)).toMatchObject({ status: 200, body: { sub: `human:${person.id}`, email: person.email } })
    }
    expect(keeper.refreshes).toBe(24)
  }, 120_000)

  it('many sign-ins rotating at once do not disturb each other', async () => {
    const keepers: TokenKeeper[] = []
    for (let i = 0; i < 6; i++) keepers.push(TokenKeeper.from(await deviceGrant(CLIENT, browser)))
    for (let hour = 1; hour <= 4; hour++) {
      await Promise.all(keepers.map((k) => k.anHourLater()))
      const tokens = await Promise.all(keepers.map((k) => k.token()))
      expect(new Set(tokens).size).toBe(keepers.length)
      expect((await Promise.all(tokens.map(userinfo))).map((r) => r.status)).toEqual(keepers.map(() => 200))
    }
  })

  it('a refresh answers with everything the loop saves, unchanged by rotation', async () => {
    const first = await deviceGrant(CLIENT, browser)
    const { body: next } = await refresh(CLIENT, first.refresh_token)
    expect(next).toMatchObject({ token_type: 'Bearer', expires_in: 3600, scope: first.scope, access_token: expect.stringMatching(/^at_/), refresh_token: expect.stringMatching(/^rt_/) })
    expect(first.scope.split(' ').sort()).toEqual(['email', 'openid', 'profile'])
    // 30 days from each rotation, so a loop that runs never reaches the end.
    const { exp, iat, client_id, sub } = await introspect(next.refresh_token)
    expect({ life: exp - iat, client_id, sub }).toEqual({ life: 30 * 24 * 3600, client_id: CLIENT, sub: `human:${person.id}` })
  })
})

describe('the lifetime of an access token', () => {
  it('is what expires_in said, from sign-in and from every refresh', async () => {
    let tokens: Tokens = await deviceGrant(CLIENT, browser)
    for (let i = 0; i < 3; i++) {
      const { active, iat, exp } = await introspect(tokens.access_token)
      expect({ active, life: exp - iat, said: tokens.expires_in }).toEqual({ active: true, life: 3600, said: 3600 })
      expect(Math.abs(iat - Date.now() / 1000)).toBeLessThan(30)
      tokens = (await refresh(CLIENT, tokens.refresh_token)).body as Tokens
    }
  })
})

describe('a refresh that is refused', () => {
  it('of simultaneous refreshes of one token, exactly one is answered', async () => {
    const grant = await deviceGrant(CLIENT, browser)
    const answers = await Promise.all(Array.from({ length: 8 }, () => refresh(CLIENT, grant.refresh_token)))
    expect(answers.filter((a) => a.status === 200)).toHaveLength(1)
    for (const a of answers.filter((a) => a.status !== 200)) expect(a).toMatchObject({ status: 400, body: { error: 'invalid_grant' } })
  })

  // Pinned, not endorsed: there is no grace for a client that never received
  // the answer to its refresh, or for a second process that had the old token.
  it('today: using a refresh token a second time ends the whole sign-in', async () => {
    const grant = await deviceGrant(CLIENT, browser)
    const { body: next } = await refresh(CLIENT, grant.refresh_token)
    expect((await userinfo(next.access_token)).status).toBe(200)
    expect(await refresh(CLIENT, grant.refresh_token)).toMatchObject({ status: 400, body: { error: 'invalid_grant' } })
    expect((await userinfo(next.access_token)).status).toBe(401)
    expect(await refresh(CLIENT, next.refresh_token)).toMatchObject({ status: 400, body: { error: 'invalid_grant' } })
  })

  it('ending one sign-in leaves the person’s others alone', async () => {
    const [ended, kept] = [await deviceGrant(CLIENT, browser), await deviceGrant(CLIENT, browser)]
    await revoke(CLIENT, ended.refresh_token)
    expect((await userinfo(ended.access_token)).status).toBe(401)
    expect((await refresh(CLIENT, kept.refresh_token)).status).toBe(200)
  })

  it('an expired refresh token is invalid_grant', async () => {
    const grant = await deviceGrant(CLIENT, browser)
    await expire(grant.refresh_token)
    expect(await refresh(CLIENT, grant.refresh_token)).toMatchObject({ status: 400, body: { error: 'invalid_grant' } })
  })

  it('another client is refused without spending the token', async () => {
    const grant = await deviceGrant(CLIENT, browser)
    expect(await refresh('auto_dev_web', grant.refresh_token)).toMatchObject({ status: 400, body: { error: 'invalid_grant' } })
    expect((await refresh(CLIENT, grant.refresh_token)).status).toBe(200)
  })
})

describe('userinfo, which APIs use to find the account', () => {
  it('answers sub, name, email and email_verified as a boolean', async () => {
    const { access_token } = await deviceGrant(CLIENT, browser)
    expect(await userinfo(access_token)).toEqual({ status: 200, body: { sub: `human:${person.id}`, name: 'Fleet Service', email: person.email, email_verified: true } })
  })

  it('answers 401 with an OAuth error for an expired, revoked, unknown or missing token', async () => {
    const [a, b] = [await deviceGrant(CLIENT, browser), await deviceGrant(CLIENT, browser)]
    await expire(a.access_token)
    await post('/oauth/revoke', { client_id: CLIENT, token: b.access_token })
    for (const token of [a.access_token, b.access_token, 'at_unknown', '']) expect(await userinfo(token)).toMatchObject({ status: 401, body: { error: 'invalid_token' } })
  })

  // A 401 tells a client to drop its sign-in, so it has to mean the token.
  it.each(['token', 'revocation', 'person'] as const)('answers 5xx, not 401, when the %s record cannot be read', async (record) => {
    const { access_token } = await deviceGrant(CLIENT, browser)
    await breakStorage(access_token, record)
    const res = await fetch(issuerUrl('/oauth/userinfo'), { headers: { authorization: `Bearer ${access_token}` } })
    expect(res.status).toBeGreaterThanOrEqual(500)
  })
})
