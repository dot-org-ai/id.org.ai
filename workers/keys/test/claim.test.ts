import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { fetchMock, runInDurableObject, SELF } from 'cloudflare:test'
import * as jose from 'jose'
import type { GitHubClaim } from '../../../src/sdk/claim/policy'
import { handleClaim } from '../claim'
import { sha256 } from '../codec'
import type { IdentityObject } from '../identity'
import { ALICE, APP, check, claim, claimRequest, clock, DAY, entrypoint, env, FORK, githubToken, HOUR, ISSUER, jwks, keys, lapsed, MALLORY, OTHER, purchase, purchases, operator, register, STARTUP, type Push, type Registered } from './helpers'

beforeEach(() => void clock.start())
afterEach(() => void clock.stop())


describe('a claim', () => {
  it('keeps the id and the key, adds the owner and removes the expiry', async () => {
    const r = await register({ claimWithinSeconds: 3600 })
    clock.forward(2 * HOUR)
    expect(await check(r.key)).toEqual(lapsed(r))
    expect(await claim(r.claimToken)).toEqual({ status: 200, body: { ok: true, status: 'claimed', id: r.id } })
    const after = await check(r.key)
    expect(after).toEqual({ valid: true, id: r.id, keyId: r.keyId, level: 'account', owner: expect.stringMatching(/^[0-9a-f]{32}$/) })
    clock.forward(1000 * DAY)
    expect(await check(r.key)).toEqual(after)
  })

  it('covers every key the identity has', async () => {
    const r = await register()
    const more = await keys.issueKey({ key: r.key, startup: STARTUP })
    if (!more.ok) throw new Error(more.reason)
    await claim(r.claimToken)
    clock.forward(DAY)
    expect(await check(more.key)).toMatchObject({ valid: true, level: 'account' })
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
    expect(await check(r.key)).toEqual(lapsed(r))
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
    expect(await keys.bindClaim({ key: r.key, startup: STARTUP, repo: 'alice/app', defaultBranch: 'trunk' })).toEqual({ ok: true })
    expect((await claim(r.claimToken, { claims: { ...FORK, ...MALLORY } })).status).toBe(403)
    expect((await claim(r.claimToken, { branch: 'main' })).body).toMatchObject({ status: 'pending' })
    expect(await keys.bindClaim({ key: r.key, startup: STARTUP, repo: 'mallory/fork' })).toEqual({ ok: false, reason: 'claim_bound' })
    expect((await claim(r.claimToken, { branch: 'trunk' })).body).toMatchObject({ status: 'claimed' })
    for (const [field, bad] of [['repo', { repo: '../x' }], ['repo', { repo: undefined as never }], ['defaultBranch', { repo: 'a/b', defaultBranch: 'a b' }]] as const) {
      expect(await keys.bindClaim({ key: r.key, startup: STARTUP, ...bad })).toEqual({ ok: false, reason: 'request_invalid', field })
    }
  })

  it('pending in a repository whose default branch is trunk: the same repository can still say so', async () => {
    const r = await register()
    const bind = (repo: string, defaultBranch?: string, key = r.key) => keys.bindClaim({ key, startup: STARTUP, repo, defaultBranch })
    expect((await claim(r.claimToken, { branch: 'trunk' })).body).toMatchObject({ status: 'pending' })
    expect(await bind('mallory/fork', 'trunk')).toEqual({ ok: false, reason: 'claim_bound' })
    expect(await bind('alice/app', 'trunk', r.id)).toEqual({ ok: false, reason: 'unknown' })
    expect(await bind('Alice/App', 'trunk')).toEqual({ ok: true })
    expect(await bind('alice/app')).toEqual({ ok: true }) // keeps the branch
    // Still bound to the repository's own ids, not only to its name.
    expect((await claim(r.claimToken, { branch: 'trunk', claims: { repository_id: '2' } })).body).toEqual({ ok: false, reason: 'other_repository' })
    expect((await claim(r.claimToken, { branch: 'main' })).body).toMatchObject({ status: 'pending' })
    expect((await claim(r.claimToken, { branch: 'trunk' })).body).toMatchObject({ status: 'claimed' })
    expect(await bind('alice/app', 'main')).toEqual({ ok: false, reason: 'claim_bound' })
  })

  it('can be bound with a key whose time is over, but not with a revoked, misplaced or expired one', async () => {
    const [r, revoked] = [await register({ claimWithinSeconds: 60 }), await register()]
    const bind = (key: string, startup = STARTUP) => keys.bindClaim({ key, startup, repo: 'alice/app' })
    clock.forward(HOUR)
    expect(await check(r.key)).toEqual(lapsed(r))
    expect(await bind(r.key, OTHER)).toEqual({ ok: false, reason: 'wrong_startup' })
    expect(await bind(r.key)).toEqual({ ok: true })
    expect((await claim(r.claimToken, { claims: { ...FORK, ...MALLORY } })).status).toBe(403)
    await operator.revoke({ identityId: revoked.id, keyId: revoked.keyId })
    expect(await bind(revoked.key)).toEqual({ ok: false, reason: 'revoked' })
    clock.forward(30 * DAY)
    expect(await bind(r.key)).toEqual({ ok: false, reason: 'expired' })
  })

  it('cannot be bound by someone who knows only the identity id', async () => {
    const [r, mallory] = [await register(), await register()]
    const repo = 'mallory/fork'
    const guesses = [{ identityId: r.id }, { key: r.id }, { key: r.claimToken }, { key: `ida_test_${r.id}_${mallory.key.split('_')[3]}` }]
    for (const guess of guesses) {
      expect(await keys.bindClaim({ startup: STARTUP, repo, ...guess } as never)).toEqual({ ok: false, reason: 'unknown' })
    }
    // Her own key binds her own identity, whatever id she adds.
    expect(await keys.bindClaim({ key: mallory.key, startup: STARTUP, repo, identityId: r.id } as never)).toEqual({ ok: true })
    expect((await claim(r.claimToken)).body).toEqual({ ok: true, status: 'claimed', id: r.id })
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

  it.each<[string, string | undefined, string, (o: IdentityObject, r: Registered, github: GitHubClaim, hash: string) => unknown]>([
    ['a freeze', 'frozen', 'revoked', (o) => o.freeze()],
    ['a revoke', undefined, 'revoked', (o, r) => o.revoke(r.keyId)],
    ['a purchase', undefined, 'account', (o) => o.purchase(STARTUP, Date.now() + 365 * DAY)],
    ['the claim of another person', 'already_claimed', 'account', (o, _, github, hash) => o.claim(hash, { ...github, githubUserId: '777' })],
  ])('that waits for the owner id while %s lands', async (_, refused, then, land) => {
    const r = await register()
    const github = { githubUserId: '501', githubUsername: 'alice', repo: 'alice/app', repositoryId: '1001', repositoryOwnerId: '501', branch: 'main', eventName: 'push' }
    const hash = await sha256(r.claimToken)
    const result = await runInDurableObject(env.IDENTITIES.getByName(r.id), async (object) => {
      const holder = object as unknown as { env: unknown }
      const real = holder.env
      let landed = false
      const value = async (proposed: string) => {
        if (!landed) {
          landed = true
          await land(object, r, github, hash)
        }
        return proposed
      }
      holder.env = { ...env, FIRST: { getByName: () => ({ value }) } }
      try {
        return await object.claim(hash, github)
      } finally {
        holder.env = real
      }
    })
    expect(result).toMatchObject(refused ? { ok: false, reason: refused } : { ok: true, status: 'claimed' })
    const after = await check(r.key)
    expect(after.valid ? after.level : after.reason).toBe(then)
  })

  it('by two repositories at the same moment: only one is accepted', async () => {
    const r = await register()
    const results = await Promise.all([claim(r.claimToken), claim(r.claimToken, { claims: { ...FORK, ...MALLORY } })])
    expect(results.map((x) => x.status).sort()).toEqual([200, 403])
  })

  it('is possible for 30 days when nothing was bought', async () => {
    const [r, late] = [await register(), await register()]
    clock.forward(30 * DAY - 1000)
    expect((await claim(r.claimToken)).status).toBe(200)
    clock.forward(1000)
    expect(await claim(late.claimToken)).toEqual({ status: 410, body: { ok: false, reason: 'expired' } })
  })

  it('bought for 365 days and claimed on day 200: same id, same key, level account', async () => {
    const r = await register({ claimWithinSeconds: 86400 })
    await purchases.applyPurchase(purchase(r.id))
    clock.forward(200 * DAY)
    expect(await check(r.key)).toMatchObject({ valid: true, id: r.id, level: 'key' })
    expect(await claim(r.claimToken)).toEqual({ status: 200, body: { ok: true, status: 'claimed', id: r.id } })
    clock.forward(400 * DAY)
    expect(await check(r.key)).toEqual({ valid: true, id: r.id, keyId: r.keyId, level: 'account', owner: expect.any(String) })
  })

  it('is possible until 30 days after the last purchase ends, and no longer', async () => {
    const [r, late] = [await register(), await register()]
    for (const x of [r, late]) {
      await purchases.applyPurchase(purchase(x.id))
      await purchases.applyPurchase(purchase(x.id, { expiresAt: Date.now() + 40 * DAY }))
    }
    clock.forward(365 * DAY)
    expect(await check(late.key)).toEqual(lapsed(late))
    clock.forward(30 * DAY - 1000)
    expect((await claim(r.claimToken)).status).toBe(200)
    clock.forward(1000)
    expect((await claim(late.claimToken)).body).toEqual({ ok: false, reason: 'expired' })
  })

  it('a short purchase also gives 30 days after it ends', async () => {
    const r = await register({ claimWithinSeconds: 60 })
    await purchases.applyPurchase(purchase(r.id, { expiresAt: Date.now() + 5 * DAY }))
    clock.forward(35 * DAY - 1000)
    expect(await check(r.key)).toEqual(lapsed(r))
    expect((await claim(r.claimToken)).status).toBe(200)
  })

  it('a purchase after the claim changes nothing for the key', async () => {
    const r = await register()
    await claim(r.claimToken)
    const before = await check(r.key)
    expect(await purchases.applyPurchase(purchase(r.id))).toMatchObject({ ok: true })
    expect(await check(r.key)).toEqual(before)
  })
})

describe('the GitHub token', () => {
  const claims = (c: Record<string, unknown>): Push => ({ claims: c })
  it.each<[string, Push, number, string]>([
    ['for the production audience', { audience: 'id.org.ai' }, 401, 'github_token_invalid'],
    ['from another issuer', { issuer: 'https://evil.example' }, 401, 'github_token_invalid'],
    ['that has ended', { expires: Date.now() - HOUR }, 401, 'github_token_invalid'],
    ['that never ends', { expires: null }, 401, 'github_token_invalid'],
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

  it.each<[string, (text: string) => BodyInit]>([
    ['with its length', (text) => text],
    ['in pieces, without a length', (text) => new Response(text).body!.pipeThrough(new TransformStream())],
  ])('with a body over 16 KB is refused, sent %s', async (_, send) => {
    const r = await register()
    const post = async (size: number) => {
      const bare = JSON.stringify({ claimToken: r.claimToken, pad: '' })
      const body = send(JSON.stringify({ claimToken: r.claimToken, pad: 'x'.repeat(size - bare.length) }))
      const request = new Request(`${ISSUER}/api/claim`, { method: 'POST', headers: { authorization: `Bearer ${await githubToken()}` }, body })
      return handleClaim(request, env, jose.createLocalJWKSet(await jwks()))
    }
    const big = await post(16 * 1024 + 1)
    expect([big.status, await big.json()]).toEqual([413, { ok: false, reason: 'body_too_large' }])
    expect((await post(5_000_000)).status).toBe(413)
    expect(await check(r.key)).toMatchObject({ level: 'key' })
    expect((await post(16 * 1024)).status).toBe(200)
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
    await expect(handleClaim(claimRequest(await githubToken(), {}), { ...env, ISSUER: '' })).rejects.toThrow('ISSUER is not set')
    expect(entrypoint({})).toBeDefined()
  })
})
