/**
 * One object per identity: the only authority for its keys. All of its state is
 * one record, read and written without awaiting in between, so concurrent calls
 * cannot interleave. Only hashes of keys and claim tokens are stored.
 */
import { DurableObject } from 'cloudflare:workers'
import { isClaimedBranch, matchClaimBinding, type ClaimBinding, type GitHubClaim } from '../../src/sdk/claim/policy'
import { CLAIM_WINDOW_MS, randomHex, sameHash } from './codec'
import type { Env } from './env'
import type { BindResult, ChangeResult, ClaimResult, KeyRefusal, ListKeysResult, PurchaseResult, Refused, RevokeSelfResult, VerifyResult } from './types'

/** After its claim window, an unclaimed identity still answers `expired` for this long. Then it is deleted. */
const KEEP_MS = 30 * 24 * 60 * 60 * 1000
/** Live keys one identity can have. */
export const MAX_LIVE_KEYS = 100
/** Keys we remember, revoked ones included. Past that the oldest revoked one is forgotten and answers `unknown`. */
export const MAX_KEY_RECORDS = 1000

interface StoredKey {
  id: string
  hash: string
  startup: string
  createdAt: number
  revoked?: true
}

interface IdentityRecord {
  id: string
  /** 30 days after registration. A purchase can move the real end later: see `#claimUntil`. */
  claimBy: number
  /** When the last purchase ends. */
  paidUntil?: number
  claimHash: string
  keys: StoredKey[]
  /** Until when unclaimed keys work, by startup. */
  access: Record<string, number>
  /** True once the agent has shown its key, or a claim or the operator has acted. The key is then never replaced. */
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
  /** More than 10 minutes after the first request. */
  late: boolean
}

export class IdentityObject extends DurableObject<Env> {
  /**
   * Create the identity, or replace the key and claim token of one whose key
   * nobody has shown yet. A purchase does not end that: what was bought is kept,
   * and the holder of the request id can fetch a key for it at any later time,
   * so a lost reply never leaves a paid identity without a key.
   */
  async enrol(e: Enrolment): Promise<{ ok: true; expiresAt: number } | Refused<'request_used'>> {
    const before = this.#load()
    if (before?.used || (e.late && !before?.paidUntil)) return { ok: false, reason: 'request_used' }
    const claimBy = e.at + CLAIM_WINDOW_MS
    const expiresAt = e.at + e.claimWithinSeconds * 1000
    this.ctx.storage.kv.put<IdentityRecord>('identity', {
      id: e.id,
      claimBy,
      access: { [e.startup]: expiresAt },
      used: false,
      ...before,
      claimHash: e.claimHash,
      keys: [{ id: e.keyId, hash: e.keyHash, startup: e.startup, createdAt: Date.now() }],
    })
    if (!before) await this.ctx.storage.setAlarm(claimBy + KEEP_MS)
    return { ok: true, expiresAt: before?.access[e.startup] ?? expiresAt }
  }

  verify(keyHash: string, startup: unknown): VerifyResult {
    const record = this.#load()
    const key = record?.keys.find((k) => sameHash(k.hash, keyHash))
    if (!record || !key) return { valid: false, reason: 'unknown' }
    if (key.startup !== startup) return { valid: false, reason: 'wrong_startup' }
    if (key.revoked || record.frozen) return { valid: false, reason: 'revoked' }
    const expiresAt = record.access[key.startup]
    const over = !record.owner && expiresAt <= Date.now()
    if (over && this.#lapsed(record) === 'expired') return { valid: false, reason: 'expired' }
    if (!record.used) this.#save(record)
    const who = { id: record.id, keyId: key.id }
    if (over) return { valid: false, reason: 'claim_required', ...who }
    return record.owner ? { valid: true, ...who, level: 'account', owner: record.owner.id } : { valid: true, ...who, level: 'key', expiresAt }
  }

  /** Another key for the holder of a valid one, at the same startup and with the same expiry. */
  issue(proofHash: string, startup: string, keyId: string, keyHash: string): { ok: true; expiresAt?: number } | Refused<KeyRefusal | 'too_many_keys'> {
    const proof = this.verify(proofHash, startup)
    if (!proof.valid) return { ok: false, reason: proof.reason }
    const record = this.#load()!
    if (record.keys.filter((k) => !k.revoked).length >= MAX_LIVE_KEYS) return { ok: false, reason: 'too_many_keys' }
    if (record.keys.length >= MAX_KEY_RECORDS) record.keys.splice(record.keys.findIndex((k) => k.revoked), 1)
    record.keys.push({ id: keyId, hash: keyHash, startup, createdAt: Date.now() })
    this.#save(record)
    return proof.level === 'account' ? { ok: true } : { ok: true, expiresAt: proof.expiresAt }
  }

  /** `idle` means no live key is left. */
  revoke(keyId: string): { ok: true; idle: boolean } | Refused<'unknown'> {
    const record = this.#load()
    const key = record?.keys.find((k) => k.id === keyId)
    if (!record || !key) return { ok: false, reason: 'unknown' }
    key.revoked = true
    this.#save(record)
    return { ok: true, idle: record.keys.every((k) => k.revoked) }
  }

  /** Stops the key presented, whatever its state, so a repeat after a lost reply succeeds too. */
  revokeSelf(keyHash: string, startup: string): { ok: true; idle: boolean } | Exclude<RevokeSelfResult, { ok: true }> {
    const key = this.#load()?.keys.find((k) => sameHash(k.hash, keyHash))
    if (!key) return { ok: false, reason: 'unknown' }
    return key.startup === startup ? this.revoke(key.id) : { ok: false, reason: 'wrong_startup' }
  }

  list(): ListKeysResult {
    const record = this.#load()
    if (!record) return { ok: false, reason: 'unknown' }
    const status = (key: StoredKey) => {
      if (key.revoked || record.frozen) return 'revoked'
      return record.owner || record.access[key.startup] > Date.now() ? 'active' : this.#lapsed(record)
    }
    return { ok: true, keys: record.keys.map((k) => ({ keyId: k.id, startup: k.startup, createdAt: k.createdAt, status: status(k) })) }
  }

  freeze(): ChangeResult {
    const record = this.#load()
    if (!record) return { ok: false, reason: 'unknown' }
    record.frozen = true
    this.#save(record)
    return { ok: true }
  }

  /** Why this identity cannot buy at the startup, or null. A revoked key counts: what was paid is kept. */
  purchaseRefusal(startup: string): Exclude<PurchaseResult, { ok: true }> | null {
    const record = this.#load()
    if (!record) return { ok: false, reason: 'unknown' }
    return record.access[startup] === undefined ? { ok: false, reason: 'no_key_at_startup' } : null
  }

  /** Later expiry wins, so repeats and events out of order are harmless. Revoked and frozen keys stay so. */
  purchase(startup: string, expiresAt: number): PurchaseResult {
    const refused = this.purchaseRefusal(startup)
    if (refused) return refused
    const record = this.#load()!
    record.access[startup] = Math.max(record.access[startup], expiresAt)
    record.paidUntil = Math.max(record.paidUntil ?? 0, expiresAt)
    this.ctx.storage.kv.put('identity', record) // not `used`: see `enrol`
    return { ok: true, expiresAt: record.access[startup] }
  }

  /**
   * Name the repository, and its default branch, before the claim token is
   * published. While the claim is pending, the same repository can still name its
   * default branch. A key whose time is over is proof enough while a claim is possible.
   */
  bind(proofHash: string, startup: string, repo: string, defaultBranch?: string): BindResult {
    const proof = this.verify(proofHash, startup)
    if (!proof.valid && proof.reason !== 'claim_required') return { ok: false, reason: proof.reason }
    const record = this.#load()!
    const pending = record.binding?.repositoryId ? record.binding : undefined
    if (record.owner || (pending && pending.repo.toLowerCase() !== repo.toLowerCase())) return { ok: false, reason: 'claim_bound' }
    record.binding = pending ? { ...pending, defaultBranch: defaultBranch ?? pending.defaultBranch } : { repo, defaultBranch, preBound: true, boundAt: Date.now() }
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

  /** 30 days after registration, or 30 days after the last purchase ends if that is later. */
  #claimUntil(record: IdentityRecord): number {
    return Math.max(record.claimBy, (record.paidUntil ?? 0) + CLAIM_WINDOW_MS)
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
