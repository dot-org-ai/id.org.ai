/**
 * One object per identity: the only authority for its keys. All of its state is
 * one record, read and written without awaiting in between, so concurrent calls
 * cannot interleave. Only hashes of keys and claim tokens are stored.
 */
import { DurableObject } from 'cloudflare:workers'
import { isClaimedBranch, matchClaimBinding, type ClaimBinding, type GitHubClaim } from '../../src/sdk/claim/policy'
import { CLAIM_WINDOW_MS, randomHex, sameHash } from './codec'
import type { BindResult, ChangeResult, ClaimResult, Env, KeyRefusal, PurchaseResult, Refused, VerifyResult } from './types'

/** After its claim window, an unclaimed identity still answers `expired` for this long. Then it is deleted. */
const KEEP_MS = 30 * 24 * 60 * 60 * 1000
/** Keys one identity can ever have, revoked ones included: the record stays small. */
export const MAX_KEYS = 100

interface StoredKey {
  id: string
  hash: string
  startup: string
  revoked?: true
}

interface IdentityRecord {
  id: string
  /** 30 days after registration. A purchase can move the real end later: see `#claimUntil`. */
  claimBy: number
  claimHash: string
  keys: StoredKey[]
  /** Until when unclaimed keys work, by startup. */
  access: Record<string, number>
  /** True from the first successful check or change. A used registration is never replaced. */
  used: boolean
  frozen?: true
  binding?: ClaimBinding
  owner?: { id: string; githubUserId: string }
}

export interface Enrolment {
  id: string
  startup: string
  /** When the request id was first seen. Every time is counted from it, so a repeat prolongs nothing. */
  at: number
  claimWithinSeconds: number
  keyId: string
  keyHash: string
  claimHash: string
}

export class IdentityObject extends DurableObject<Env> {
  /** Create the identity, or replace the key and claim token of one that was never used. */
  async enrol(e: Enrolment): Promise<{ ok: true; expiresAt: number; claimBy: number } | Refused<'request_used'>> {
    if (this.#load()?.used) return { ok: false, reason: 'request_used' }
    const claimBy = e.at + CLAIM_WINDOW_MS
    const expiresAt = e.at + e.claimWithinSeconds * 1000
    this.ctx.storage.kv.put<IdentityRecord>('identity', {
      id: e.id,
      claimBy,
      claimHash: e.claimHash,
      keys: [{ id: e.keyId, hash: e.keyHash, startup: e.startup }],
      access: { [e.startup]: expiresAt },
      used: false,
    })
    await this.ctx.storage.setAlarm(claimBy + KEEP_MS)
    return { ok: true, expiresAt, claimBy }
  }

  verify(keyHash: string, startup: unknown): VerifyResult {
    const record = this.#load()
    const key = record?.keys.find((k) => sameHash(k.hash, keyHash))
    if (!record || !key) return { valid: false, reason: 'unknown' }
    if (key.startup !== startup) return { valid: false, reason: 'wrong_startup' }
    if (key.revoked || record.frozen) return { valid: false, reason: 'revoked' }
    const expiresAt = record.access[key.startup]
    if (!record.owner && expiresAt <= Date.now()) return { valid: false, reason: this.#lapsed(record) }
    if (!record.used) this.#save(record)
    const who = { valid: true as const, id: record.id, keyId: key.id }
    return record.owner ? { ...who, level: 'account', owner: record.owner.id } : { ...who, level: 'key', expiresAt }
  }

  /** Another key for the holder of a valid one, at the same startup and with the same expiry. */
  issue(proofHash: string, startup: string, keyId: string, keyHash: string): { ok: true; expiresAt?: number } | Refused<KeyRefusal | 'too_many_keys'> {
    const proof = this.verify(proofHash, startup)
    if (!proof.valid) return { ok: false, reason: proof.reason }
    const record = this.#load()!
    if (record.keys.length >= MAX_KEYS) return { ok: false, reason: 'too_many_keys' }
    record.keys.push({ id: keyId, hash: keyHash, startup })
    this.#save(record)
    return proof.level === 'account' ? { ok: true } : { ok: true, expiresAt: proof.expiresAt }
  }

  revoke(keyId: string): ChangeResult {
    const record = this.#load()
    const key = record?.keys.find((k) => k.id === keyId)
    if (!record || !key) return { ok: false, reason: 'unknown' }
    key.revoked = true
    this.#save(record)
    return { ok: true }
  }

  freeze(): ChangeResult {
    const record = this.#load()
    if (!record) return { ok: false, reason: 'unknown' }
    record.frozen = true
    this.#save(record)
    return { ok: true }
  }

  /** Later expiry wins, so repeats and events out of order are harmless. Revoked and frozen keys stay so. */
  purchase(startup: string, expiresAt: number): PurchaseResult {
    const record = this.#load()
    if (!record) return { ok: false, reason: 'unknown' }
    record.access[startup] = Math.max(record.access[startup] ?? 0, expiresAt)
    this.#save(record)
    return { ok: true, expiresAt: record.access[startup] }
  }

  /**
   * Name the repository, and its default branch, before the claim token is
   * published. A key whose time is over is proof enough while a claim is possible.
   */
  bind(proofHash: string, startup: string, repo: string, defaultBranch?: string): BindResult {
    const proof = this.verify(proofHash, startup)
    if (!proof.valid && proof.reason !== 'claim_required') return { ok: false, reason: proof.reason }
    const record = this.#load()!
    if (record.owner || record.binding?.repositoryId) return { ok: false, reason: 'claim_bound' }
    record.binding = { repo, defaultBranch, preBound: true, boundAt: Date.now() }
    this.#save(record)
    return { ok: true }
  }

  async claim(claimHash: string, github: GitHubClaim): Promise<ClaimResult> {
    const first = this.#admitClaim(claimHash, github)
    if (first !== 'claim') return first
    const owner = await this.env.FIRST.getByName(`github:${github.githubUserId}`).value(randomHex(16))
    // Another call may have run while we waited, so decide again.
    const second = this.#admitClaim(claimHash, github)
    if (second !== 'claim') return second
    const record = this.#load()!
    record.owner = { id: owner, githubUserId: github.githubUserId }
    this.#save(record)
    await this.ctx.storage.deleteAlarm()
    return { ok: true, status: 'claimed', id: record.id }
  }

  /** The answer if there is one already, or 'claim' if this push may finish the claim. Binds the repository. */
  #admitClaim(claimHash: string, github: GitHubClaim): ClaimResult | 'claim' {
    const record = this.#load()
    if (!record || !sameHash(record.claimHash, claimHash)) return { ok: false, reason: 'unknown' }
    if (record.frozen) return { ok: false, reason: 'frozen' }
    if (!record.owner && Date.now() >= this.#claimUntil(record)) return { ok: false, reason: 'expired' }
    const match = matchClaimBinding(record.binding, github)
    if (match === 'missing' || match === 'mismatch') return { ok: false, reason: 'other_repository' }
    if (record.owner) {
      // The workflow runs on every push: the owner's later runs are not errors.
      return record.owner.githubUserId === github.githubUserId ? { ok: true, status: 'claimed', id: record.id } : { ok: false, reason: 'already_claimed' }
    }
    if (!record.binding?.repositoryId) {
      const { repo, repositoryId, repositoryOwnerId } = github
      record.binding = { boundAt: Date.now(), ...record.binding, repo, repositoryId, repositoryOwnerId }
      this.#save(record)
    }
    return isClaimedBranch(github.branch, record.binding.defaultBranch) ? 'claim' : { ok: true, status: 'pending', id: record.id }
  }

  /** Delete an identity that nobody claimed, a while after it could last be claimed. */
  async alarm(): Promise<void> {
    const record = this.#load()
    if (!record || record.owner) return
    const due = this.#claimUntil(record) + KEEP_MS
    if (due > Date.now()) await this.ctx.storage.setAlarm(due)
    else await this.ctx.storage.deleteAll()
  }

  /** Free time ends inside the 30 days, so any later expiry was bought. What is paid for stays claimable. */
  #claimUntil(record: IdentityRecord): number {
    return Math.max(record.claimBy, ...Object.values(record.access))
  }

  #lapsed(record: IdentityRecord): 'claim_required' | 'expired' {
    return Date.now() < this.#claimUntil(record) ? 'claim_required' : 'expired'
  }

  #load(): IdentityRecord | undefined {
    return this.ctx.storage.kv.get<IdentityRecord>('identity')
  }

  #save(record: IdentityRecord): void {
    record.used = true
    this.ctx.storage.kv.put('identity', record)
  }
}

/**
 * Remembers the first value it is given and always answers with that one.
 * `github:<user id>` holds a person's identity id; `event:<event id>` holds the
 * contents of a purchase event.
 */
export class FirstWrite extends DurableObject<Env> {
  value(proposed: string): string {
    const kept = this.ctx.storage.kv.get<string>('value')
    if (kept !== undefined) return kept
    this.ctx.storage.kv.put('value', proposed)
    return proposed
  }
}
