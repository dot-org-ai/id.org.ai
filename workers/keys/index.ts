/**
 * Test identity issuer. Three entrypoints, so that a service binding limits what
 * its holder can do. The public address serves only the GitHub claim.
 * Contract: ./README.md
 */
import { WorkerEntrypoint } from 'cloudflare:workers'
import { isGitBranchName, isGitHubRepoName } from '../../src/sdk/claim/policy'
import { handleClaim } from './claim'
import { envName, identityIn, ipBucket, isIdentityId, isLife, isStartup, isText, mint, randomHex, sha256 } from './codec'
import type { Env } from './env'
import type {
  BindResult,
  ChangeResult,
  IdentityKeysApi,
  IdentityOperatorApi,
  IdentityPurchasesApi,
  IssueResult,
  KeyProof,
  ListKeysResult,
  PurchaseEvent,
  PurchaseResult,
  Refused,
  RegisterInput,
  RegisterResult,
  RevokeSelfResult,
  StopResult,
  VerifyResult,
} from './types'

export { RegistrationGate } from './gate'
export { FirstWrite, IdentityObject } from './identity'
export type * from './types'

const invalid = (field: string) => ({ ok: false, reason: 'request_invalid', field }) as const
const unknown = { ok: false, reason: 'unknown' } as const

const MINUTE_MS = 60 * 1000
/** Ten calendar years. Longer means a unit mistake, such as microseconds. */
const LONGEST_PURCHASE_MS = 3653 * 24 * 60 * MINUTE_MS

// Callers can reach every method of an entrypoint, inherited ones too. So shared
// code is in functions, and each class has only the methods its caller may use.
const gate = (env: Env) => env.GATE.getByName('gate')
const identity = (env: Env, id: string) => env.IDENTITIES.getByName(id)

/** After a revoke: an identity without a live key gives its place back. */
async function freeIfIdle<Reason extends string>(env: Env, id: string, result: { ok: true; idle: boolean } | Refused<Reason>): Promise<{ ok: true } | Refused<Reason>> {
  if (!result.ok) return result
  if (result.idle) await gate(env).release(id)
  return { ok: true }
}

/**
 * If an object cannot answer, the call throws: never an answer that could be
 * wrong. The caller gets one fixed message, and the details stay in our log.
 */
function hideErrors(type: { prototype: object }): void {
  const methods = type.prototype as Record<string, (this: unknown, ...args: unknown[]) => Promise<unknown>>
  for (const name of Object.getOwnPropertyNames(methods).filter((n) => n !== 'constructor')) {
    const method = methods[name]
    methods[name] = async function (...args) {
      try {
        return await method.apply(this, args)
      } catch (err) {
        console.error(name, err)
        throw new Error('identity_unavailable')
      }
    }
  }
}

/** For the platform: what an agent can do with its own key or request id. */
export class IdentityKeys extends WorkerEntrypoint<Env> implements IdentityKeysApi {
  static {
    hideErrors(this)
  }

  async register(input: RegisterInput): Promise<RegisterResult> {
    const env = envName(this.env)
    const { startup, claimWithinSeconds, requestId } = input ?? {}
    const ip = ipBucket(input?.ip)
    const network = input?.network ?? undefined
    if (!isStartup(startup)) return invalid('startup')
    if (!isLife(claimWithinSeconds)) return invalid('claimWithinSeconds')
    if (!ip) return invalid('ip')
    if (network !== undefined && !isText(network)) return invalid('network')
    if (!isText(requestId, 512) || requestId.length < 32) return invalid('requestId')

    const requestHash = await sha256(requestId)
    const place = await gate(this.env).reserve({ newId: randomHex(16), requestHash, startup, claimWithinSeconds, ip, network })
    if (!place.ok) return place

    const { id, at, late } = place
    const keyId = randomHex(8)
    const key = mint('ida', env, id)
    const claimToken = mint('clm', env, id)
    const [keyHash, claimHash] = await Promise.all([sha256(key), sha256(claimToken)])
    const made = await identity(this.env, id).enrol({ id, startup, at, claimWithinSeconds, keyId, keyHash, claimHash, late })
    if (!made.ok) return made
    await gate(this.env).confirm(id, at + claimWithinSeconds * 1000)
    return { ok: true, id, keyId, key, expiresAt: made.expiresAt, claimToken, claimUrl: `${this.env.ISSUER}/api/claim` }
  }

  async verify(input: KeyProof): Promise<VerifyResult> {
    const id = identityIn('ida', envName(this.env), input?.key)
    if (!id) return { valid: false, reason: 'unknown' }
    return identity(this.env, id).verify(await sha256(input.key), input.startup)
  }

  /** Another key for the holder of a valid one, for the same identity and startup. The first keeps working. */
  async issueKey(input: KeyProof): Promise<IssueResult> {
    const env = envName(this.env)
    const id = identityIn('ida', env, input?.key)
    if (!id) return unknown
    const keyId = randomHex(8)
    const key = mint('ida', env, id)
    const made = await identity(this.env, id).issue(await sha256(input.key), input.startup, keyId, await sha256(key))
    return made.ok ? { ...made, id, keyId, key } : made
  }

  /** Stops exactly the key presented. It cannot name another one: then a stolen key could lock its owner out. */
  async revokeSelf(input: KeyProof): Promise<RevokeSelfResult> {
    const id = identityIn('ida', envName(this.env), input?.key)
    if (!id) return unknown
    return freeIfIdle(this.env, id, await identity(this.env, id).revokeSelf(await sha256(input.key), input.startup))
  }

  async bindClaim(input: KeyProof & { repo: string; defaultBranch?: string }): Promise<BindResult> {
    const { key, startup, repo, defaultBranch } = input ?? {}
    const id = identityIn('ida', envName(this.env), key)
    if (!id) return unknown
    if (!isGitHubRepoName(repo)) return invalid('repo')
    if (defaultBranch !== undefined && !isGitBranchName(defaultBranch)) return invalid('defaultBranch')
    return identity(this.env, id).bind(await sha256(key), startup, repo, defaultBranch)
  }
}

/** For the payment service only. */
export class IdentityPurchases extends WorkerEntrypoint<Env> implements IdentityPurchasesApi {
  static {
    hideErrors(this)
  }

  async applyPurchase(event: PurchaseEvent): Promise<PurchaseResult> {
    if (event?.env !== envName(this.env)) return { ok: false, reason: 'wrong_env' }
    const { eventId, env, startup, identityId, purchaseId, offer, revision, purchasedAt, expiresAt } = event
    const named = [eventId, purchaseId, offer].every((v) => isText(v)) && (isText(revision) || Number.isInteger(revision))
    // Times in seconds, microseconds or nanoseconds fall outside these bounds: refuse them, don't store them.
    const timed =
      [purchasedAt, expiresAt].every((t) => Number.isSafeInteger(t) && t > 1e12) &&
      purchasedAt <= Date.now() + 5 * MINUTE_MS &&
      expiresAt > purchasedAt &&
      expiresAt - purchasedAt <= LONGEST_PURCHASE_MS
    if (!named || !timed || !isStartup(startup) || !isIdentityId(identityId)) return { ok: false, reason: 'event_invalid' }

    // Before the event is recorded, so that it can be corrected and sent again.
    const refused = await identity(this.env, identityId).purchaseRefusal(startup)
    if (refused) return refused
    // The event id has its own object, so reuse is caught even for another identity.
    const contents = await sha256(JSON.stringify([env, startup, identityId, purchaseId, offer, revision, purchasedAt, expiresAt]))
    if ((await this.env.FIRST.getByName(`event:${eventId}`).value(contents)) !== contents) return { ok: false, reason: 'event_conflict' }
    const result = await identity(this.env, identityId).purchase(startup, expiresAt)
    if (result.ok) await gate(this.env).release(identityId)
    return result
  }
}

/** For the operator only. An identity id is enough here, so never pass on a request from outside. */
export class IdentityOperator extends WorkerEntrypoint<Env> implements IdentityOperatorApi {
  static {
    hideErrors(this)
  }

  async revoke(input: { identityId: string; keyId: string }): Promise<ChangeResult> {
    if (!isIdentityId(input?.identityId)) return unknown
    return freeIfIdle(this.env, input.identityId, await identity(this.env, input.identityId).revoke(input.keyId))
  }

  async freeze(input: { identityId: string }): Promise<ChangeResult> {
    if (!isIdentityId(input?.identityId)) return unknown
    const result = await identity(this.env, input.identityId).freeze()
    if (result.ok) await gate(this.env).release(input.identityId)
    return result
  }

  /** Every key of an identity, without secrets. */
  async listKeys(input: { identityId: string }): Promise<ListKeysResult> {
    return isIdentityId(input?.identityId) ? identity(this.env, input.identityId).list() : unknown
  }

  async setRegistrationStop(input: { startup?: string; stopped: boolean }): Promise<StopResult> {
    if (typeof input?.stopped !== 'boolean') return invalid('stopped')
    if (input.startup !== undefined && !isStartup(input.startup)) return invalid('startup')
    await gate(this.env).setStop(input.startup, input.stopped)
    return { ok: true }
  }
}

export default {
  async fetch(request, env) {
    if (new URL(request.url).pathname !== '/api/claim') return Response.json({ ok: false, reason: 'not_found' }, { status: 404 })
    if (request.method !== 'POST') return Response.json({ ok: false, reason: 'method_not_allowed' }, { status: 405, headers: { allow: 'POST' } })
    try {
      return await handleClaim(request, env)
    } catch (err) {
      console.error('claim', err)
      return Response.json({ ok: false, reason: 'identity_unavailable' }, { status: 503 })
    }
  },
} satisfies ExportedHandler<Env>