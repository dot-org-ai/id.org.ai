import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { fetchMock, SELF } from 'cloudflare:test'
import { ALICE, APP, claim, claimRequest, clock, DAY, entrypoint, env, FORK, githubToken, HOUR, ISSUER, jwks, keys, MALLORY, OTHER, purchase, register, STARTUP, type Push } from './helpers'

beforeEach(() => void clock.start())
afterEach(() => void clock.stop())

const check = (key: string, startup = STARTUP) => keys.verify({ key, startup })

describe('a claim', () => {
  it('keeps the id and the key, adds the owner and removes the expiry', async () => {
    const r = await register({ claimWithinSeconds: 3600 })
    clock.forward(2 * HOUR)
    expect(await check(r.key)).toEqual({ valid: false, reason: 'claim_required' })
    expect(await claim(r.claimToken)).toEqual({ status: 200, body: { ok: true, status: 'claimed', id: r.id } })
    const after = await check(r.key)
    expect(after).toEqual({ valid: true, id: r.id, keyId: r.keyId, level: 'account', owner: expect.stringMatching(/^[0-9a-f]{32}$/) })
    clock.forward(1000 * DAY)
    expect(await check(r.key)).toEqual(after)
  })

  it('covers every startup the identity has keys at', async () => {
    const r = await register()
    const more = await keys.issueKey({ identityId: r.id, startup: OTHER, claimWithinSeconds: 60 })
    if (!more.ok) throw new Error(more.reason)
    await claim(r.claimToken)
    clock.forward(DAY)
    expect(await check(more.key, OTHER)).toMatchObject({ valid: true, level: 'account' })
  })

  it('gives one person one owner id, by GitHub user id and never by name', async () => {
    const all = [await register(), await register(), await register()]
    const pushes: Push[] = [{}, { claims: { actor: 'alice-renamed', repository_id: '77' } }, { claims: { actor: 'alice', actor_id: '502' } }]
    const owners = []
    for (const [i, r] of all.entries()) {
      await claim(r.claimToken, pushes[i])
      const v = await check(r.key)
      owners.push(v.valid && v.owner)
    }
    expect(owners[1]).toBe(owners[0])
    expect(owners[2]).not.toBe(owners[0])
    expect(all.map((r) => r.id)).not.toContain(owners[0])
  })

  it('stays pending on another branch: not an account, and no longer life', async () => {
    const r = await register({ claimWithinSeconds: 3600 })
    for (const push of [{ branch: 'feature' }, { claims: { ref: 'refs/tags/main' } }, { claims: { ref: 'refs/pull/1/merge' } }]) {
      expect((await claim(r.claimToken, push)).body).toMatchObject({ ok: true, status: 'pending' })
    }
    expect(await check(r.key)).toMatchObject({ valid: true, level: 'key', expiresAt: r.expiresAt })
    clock.forward(HOUR)
    expect(await check(r.key)).toEqual({ valid: false, reason: 'claim_required' })
    await claim(r.claimToken)
    expect(await check(r.key)).toMatchObject({ valid: true, level: 'account' })
  })

  it('belongs to the first repository that uses it', async () => {
    const r = await register()
    await claim(r.claimToken, { branch: 'feature' })
    const copied = { claims: { ...FORK, ...MALLORY } }
    expect(await claim(r.claimToken, copied)).toEqual({ status: 403, body: { ok: false, reason: 'other_repository' } })
    // The same name under another id, and the same repository moved to another owner.
    expect((await claim(r.claimToken, { claims: { repository_id: '2' } })).status).toBe(403)
    expect((await claim(r.claimToken, { claims: { repository_owner_id: '666' } })).status).toBe(403)
    expect((await claim(r.claimToken)).body).toMatchObject({ status: 'claimed' })
    expect((await claim(r.claimToken, copied)).status).toBe(403)
  })

  it('can be bound to a repository and its default branch before the token is published', async () => {
    const r = await register()
    expect(await keys.bindClaim({ identityId: r.id, repo: 'alice/app', defaultBranch: 'trunk' })).toEqual({ ok: true })
    expect((await claim(r.claimToken, { claims: { ...FORK, ...MALLORY } })).status).toBe(403)
    expect((await claim(r.claimToken, { branch: 'main' })).body).toMatchObject({ status: 'pending' })
    expect(await keys.bindClaim({ identityId: r.id, repo: 'mallory/fork' })).toEqual({ ok: false, reason: 'claim_bound' })
    expect((await claim(r.claimToken, { branch: 'trunk' })).body).toMatchObject({ status: 'claimed' })
    for (const bad of [{ repo: '../x' }, { repo: 'a/b', defaultBranch: 'a b' }]) {
      expect(await keys.bindClaim({ identityId: r.id, ...bad })).toEqual({ ok: false, reason: 'request_invalid' })
    }
  })

  it('can be repeated by its owner, and by nobody else', async () => {
    const r = await register()
    await claim(r.claimToken)
    const before = await check(r.key)
    expect((await claim(r.claimToken)).status).toBe(200)
    expect((await claim(r.claimToken, { branch: 'feature' })).body).toMatchObject({ status: 'claimed' })
    expect(await claim(r.claimToken, { claims: MALLORY })).toEqual({ status: 409, body: { ok: false, reason: 'already_claimed' } })
    expect(await check(r.key)).toEqual(before)
  })

  it('by two people at the same moment has one owner', async () => {
    const r = await register()
    const results = await Promise.all([ALICE, MALLORY, ALICE, MALLORY].map((who) => claim(r.claimToken, { claims: who })))
    expect(results.filter((x) => x.status === 200).length).toBeGreaterThan(0)
    expect(results.filter((x) => x.status === 409).length).toBeGreaterThan(0)
    const winner = results[0].status === 200 ? ALICE : MALLORY
    const loser = winner === ALICE ? MALLORY : ALICE
    expect((await claim(r.claimToken, { claims: winner })).status).toBe(200)
    expect((await claim(r.claimToken, { claims: loser })).status).toBe(409)
  })

  it('by two repositories at the same moment: only one is accepted', async () => {
    const r = await register()
    const results = await Promise.all([claim(r.claimToken), claim(r.claimToken, { claims: { ...FORK, ...MALLORY } })])
    expect(results.map((x) => x.status).sort()).toEqual([200, 403])
  })

  it('is possible for 30 days, also for a paid identity', async () => {
    const [r, paid] = [await register(), await register()]
    await keys.applyPurchase(purchase(paid.id))
    clock.forward(30 * DAY)
    for (const x of [r, paid]) expect(await claim(x.claimToken)).toEqual({ status: 410, body: { ok: false, reason: 'expired' } })
    expect(await check(paid.key)).toMatchObject({ valid: true, level: 'key' })
  })

  it('a purchase after the claim changes nothing for the key', async () => {
    const r = await register()
    await claim(r.claimToken)
    const before = await check(r.key)
    expect(await keys.applyPurchase(purchase(r.id))).toMatchObject({ ok: true })
    expect(await check(r.key)).toEqual(before)
  })
})

describe('the GitHub token', () => {
  const claims = (c: Record<string, unknown>): Push => ({ claims: c })
  it.each<[string, Push, number, string]>([
    ['for the production audience', { audience: 'id.org.ai' }, 401, 'github_token_invalid'],
    ['from another issuer', { issuer: 'https://evil.example' }, 401, 'github_token_invalid'],
    ['that has ended', { expires: Date.now() - HOUR }, 401, 'github_token_invalid'],
    ['signed by somebody else', { forged: true }, 401, 'github_token_invalid'],
    ['without a user id', claims({ actor_id: undefined }), 401, 'github_token_incomplete'],
    ['without a repository id', claims({ repository_id: undefined }), 401, 'github_token_incomplete'],
    ['without an event', claims({ event_name: undefined }), 401, 'github_token_incomplete'],
    ['from a pull request', claims({ event_name: 'pull_request_target' }), 403, 'event_not_allowed'],
    ['from a comment', claims({ event_name: 'issue_comment' }), 403, 'event_not_allowed'],
    ['from an App', claims({ actor: 'some-agent[bot]' }), 403, 'person_required'],
  ])('%s is refused and changes nothing', async (_, push, status, reason) => {
    const r = await register()
    expect(await claim(r.claimToken, push)).toEqual({ status, body: { ok: false, reason } })
    expect(await check(r.key)).toMatchObject({ valid: true, level: 'key' })
    expect((await claim(r.claimToken, claims({ ...FORK, ...MALLORY }))).status).toBe(200) // not even bound
  })

  it('may come from workflow_dispatch', async () => {
    const r = await register()
    expect((await claim(r.claimToken, claims({ event_name: 'workflow_dispatch' }))).status).toBe(200)
  })

  it('alone says who and where: the body cannot', async () => {
    const r = await register()
    const lie = { githubUserId: '666', repo: FORK.repository, branch: 'main', repository_id: FORK.repository_id }
    expect((await claim(r.claimToken, { branch: 'feature' }, lie)).body).toMatchObject({ status: 'pending' })
    expect((await claim(r.claimToken, claims({ ...FORK, ...MALLORY }), { repo: APP.repository })).status).toBe(403)
  })

  it('with a malformed claim token is refused', async () => {
    const r = await register()
    for (const bad of [undefined, null, 1, '', r.key, 'clm_abc', `${r.claimToken}x`, r.claimToken.replace('_test_', '_live_')]) {
      expect(await claim(bad)).toEqual({ status: 400, body: { ok: false, reason: 'claim_token_invalid' } })
    }
    const wrong = r.claimToken.slice(0, -1) + (r.claimToken.endsWith('0') ? '1' : '0')
    expect((await claim(wrong)).status).toBe(404)
  })
})

describe('the public address', () => {
  const serveKeys = async (status: number) => {
    fetchMock.activate()
    fetchMock.disableNetConnect()
    const body = JSON.stringify(status === 200 ? await jwks() : {})
    fetchMock.get('https://token.actions.githubusercontent.com').intercept({ path: '/.well-known/jwks' }).reply(status, body)
  }
  afterEach(() => fetchMock.deactivate())

  it("answers 503, not 401, when GitHub's keys cannot be fetched; then claims with them", async () => {
    const r = await register()
    await serveKeys(500)
    const down = await SELF.fetch(claimRequest(await githubToken(), { claimToken: r.claimToken }))
    expect([down.status, await down.json()]).toEqual([503, { ok: false, reason: 'github_keys_unavailable' }])
    await serveKeys(200)
    const up = await SELF.fetch(claimRequest(await githubToken(), { claimToken: r.claimToken }))
    expect([up.status, await up.json()]).toEqual([200, { ok: true, status: 'claimed', id: r.id }])
    expect(await check(r.key)).toMatchObject({ level: 'account' })
  })

  it('needs a GitHub token', async () => {
    const r = await register()
    expect((await SELF.fetch(claimRequest(null, { claimToken: r.claimToken }))).status).toBe(401)
    expect((await SELF.fetch(claimRequest(r.key, { claimToken: r.claimToken }))).status).toBe(401)
  })

  it('serves nothing but the claim', async () => {
    expect((await SELF.fetch(`${ISSUER}/api/claim`)).status).toBe(405)
    for (const path of ['/', '/verify', '/register', '/revoke', '/applyPurchase', '/setRegistrationStop', '/api/claim/', '/api/claim/bind']) {
      expect((await SELF.fetch(`${ISSUER}${path}`, { method: 'POST', body: '{}' })).status).toBe(404)
    }
  })

  it('does not run without an issuer address', async () => {
    const { handleClaim } = await import('../claim')
    await expect(handleClaim(claimRequest(await githubToken(), {}), { ...env, ISSUER: '' })).rejects.toThrow('ISSUER is not set')
    expect(entrypoint({})).toBeDefined()
  })
})
