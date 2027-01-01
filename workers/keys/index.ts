/**
 * Test identity issuer. Platform Workers bind to the `IdentityKeys` entrypoint;
 * the public address serves only the GitHub claim. Contract: ./README.md
 */
import { WorkerEntrypoint } from 'cloudflare:workers'
import { isGitBranchName, isGitHubRepoName } from '../../src/sdk/claim/policy'
import { handleClaim } from './claim'
import { envName, identityIn, ipBucket, isIdentityId, isLife, isStartup, isText, mint, randomHex, sha256 } from './codec'
import type {
  BindResult,
  ChangeResult,
  Env,
  IssueInput,
  IssueResult,
  PurchaseEvent,
  PurchaseResult,
  RegisterInput,
  RegisterResult,
  StopResult,
  VerifyResult,
} from './types'

export { RegistrationGate } from './gate'
export { FirstWrite, IdentityObject } from './identity'
export type * from './types'

const invalid = { ok: false, reason: 'request_invalid' } as const
const unknown = { ok: false, reason: 'unknown' } as const

/** No method catches a storage failure: if an object cannot answer, the call throws. */
export class IdentityKeys extends WorkerEntrypoint<Env> {
  async register(input: RegisterInput): Promise<RegisterResult> {
    const env = envName(this.env)
    const { startup, claimWithinSeconds, network, requestId } = input ?? {}
    const ip = ipBucket(input?.ip)
    if (!isStartup(startup) || !isLife(claimWithinSeconds) || !ip || !isText(requestId, 512) || requestId.length < 32) return invalid
    if (network !== undefined && !isText(network)) return invalid

    const requestHash = await sha256(requestId)
    const place = await this.#gate().reserve({ newId: randomHex(16), requestHash, startup, claimWithinSeconds, ip, network })
    if (!place.ok) return place

    const { id, at } = place
    const keyId = randomHex(8)
    const key = mint('ida', env, id)
    const claimToken = mint('clm', env, id)
    const [keyHash, claimHash] = await Promise.all([sha256(key), sha256(claimToken)])
    const made = await this.#identity(id).enrol({ id, startup, at, claimWithinSeconds, keyId, keyHash, claimHash })
    if (!made.ok) return made
    await this.#gate().confirm(id, startup, made.claimBy)
    return { ok: true, id, keyId, key, expiresAt: made.expiresAt, claimToken, claimUrl: `${this.env.ISSUER}/api/claim` }
  }

  async verify(input: { key: string; startup: string }): Promise<VerifyResult> {
    const id = identityIn('ida', envName(this.env), input?.key)
    if (!id) return { valid: false, reason: 'unknown' }
    return this.#identity(id).verify(await sha256(input.key), input.startup)
  }

  /** A further key, at the same startup or another. It shares that startup's expiry. */
  async issueKey(input: IssueInput): Promise<IssueResult> {
    const { identityId, startup, claimWithinSeconds } = input ?? {}
    if (!isIdentityId(identityId) || !isStartup(startup) || !isLife(claimWithinSeconds)) return invalid
    const keyId = randomHex(8)
    const key = mint('ida', envName(this.env), identityId)
    const wanted = { startup, claimWithinSeconds, keyId, keyHash: await sha256(key) }
    let made = await this.#identity(identityId).issue({ ...wanted, admitted: false })
    if (made.ok === 'place') {
      const place = await this.#gate().admit(identityId, startup, made.until)
      if (!place.ok) return place
      made = await this.#identity(identityId).issue({ ...wanted, admitted: true })
    }
    if (made.ok === 'place') throw new Error('unreachable: already admitted')
    return made.ok ? { ...made, id: identityId, keyId, key } : made
  }

  async revoke(input: { identityId: string; keyId: string }): Promise<ChangeResult> {
    return isIdentityId(input?.identityId) ? this.#identity(input.identityId).revoke(input.keyId) : unknown
  }

  async freeze(input: { identityId: string }): Promise<ChangeResult> {
    return isIdentityId(input?.identityId) ? this.#identity(input.identityId).freeze() : unknown
  }

  /** Call only after the identity's own key has been verified. */
  async bindClaim(input: { identityId: string; repo: string; defaultBranch?: string }): Promise<BindResult> {
    const { identityId, repo, defaultBranch } = input ?? {}
    if (!isIdentityId(identityId) || !isGitHubRepoName(repo)) return invalid
    if (defaultBranch !== undefined && !isGitBranchName(defaultBranch)) return invalid
    return this.#identity(identityId).bind(repo, defaultBranch)
  }

  async applyPurchase(event: PurchaseEvent): Promise<PurchaseResult> {
    if (event?.env !== envName(this.env)) return { ok: false, reason: 'wrong_env' }
    const { eventId, env, startup, identityId, purchaseId, offer, revision, purchasedAt, expiresAt } = event
    const named = [eventId, purchaseId, offer].every((v) => isText(v)) && (isText(revision) || Number.isInteger(revision))
    // Seconds instead of milliseconds would be a date in 1970: refuse it, don't ignore it.
    const timed = [purchasedAt, expiresAt].every((t) => Number.isInteger(t) && t > 1e12) && expiresAt > purchasedAt
    if (!named || !timed || !isStartup(startup) || !isIdentityId(identityId)) return { ok: false, reason: 'event_invalid' }

    // The event id has its own object, so reuse is caught even for another identity.
    const contents = await sha256(JSON.stringify([env, startup, identityId, purchaseId, offer, revision, purchasedAt, expiresAt]))
    if ((await this.env.FIRST.getByName(`event:${eventId}`).value(contents)) !== contents) return { ok: false, reason: 'event_conflict' }
    const result = await this.#identity(identityId).purchase(startup, expiresAt)
    if (result.ok) await this.#gate().release(identityId, startup)
    return result
  }

  async setRegistrationStop(input: { startup?: string; stopped: boolean }): Promise<StopResult> {
    if (typeof input?.stopped !== 'boolean' || (input.startup !== undefined && !isStartup(input.startup))) return invalid
    await this.#gate().setStop(input.startup, input.stopped)
    return { ok: true }
  }

  #gate() {
    return this.env.GATE.getByName('gate')
  }

  #identity(id: string) {
    return this.env.IDENTITIES.getByName(id)
  }
}

export default {
  async fetch(request, env) {
    if (new URL(request.url).pathname !== '/api/claim') return Response.json({ ok: false, reason: 'not_found' }, { status: 404 })
    if (request.method !== 'POST') return Response.json({ ok: false, reason: 'method_not_allowed' }, { status: 405, headers: { allow: 'POST' } })
    return handleClaim(request, env)
  },
} satisfies ExportedHandler<Env>
