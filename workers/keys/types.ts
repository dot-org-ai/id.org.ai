/** The contract of the Test identity issuer. README.md explains it with examples. All times are epoch milliseconds. */
import type { FirstWrite, IdentityObject } from './identity'
import type { RegistrationGate } from './gate'

export interface Env {
  ENV: string
  ISSUER: string
  IP_LIMIT_PER_HOUR: string
  NETWORK_LIMIT_PER_HOUR: string
  MAX_UNCLAIMED_PER_STARTUP: string
  MAX_UNCLAIMED: string
  IDENTITIES: DurableObjectNamespace<IdentityObject>
  GATE: DurableObjectNamespace<RegistrationGate>
  FIRST: DurableObjectNamespace<FirstWrite>
}

export type Refused<Reason extends string> = { ok: false; reason: Reason; retryAfterSeconds?: number }

export interface RegisterInput {
  /** The startup definition's `$id`, a URL. Compared exactly. */
  startup: string
  /** How long the key works without a claim. The time to claim is always 30 days. */
  claimWithinSeconds: number
  /** The agent's address, as the platform saw it. */
  ip: string
  /** The agent's network, such as its AS number. */
  network?: string
  /** A secret of at least 32 characters. Whoever holds it can replace the key until first use. */
  requestId: string
}

export type LimitReason = 'rate_limited' | 'capacity' | 'stopped'
export type RegisterResult =
  | { ok: true; id: string; keyId: string; key: string; expiresAt: number; claimToken: string; claimUrl: string }
  | Refused<LimitReason | 'request_invalid' | 'request_conflict' | 'request_used'>

export type VerifyResult =
  | { valid: true; id: string; keyId: string; level: 'key' | 'account'; owner?: string; expiresAt?: number }
  | { valid: false; reason: 'unknown' | 'revoked' | 'expired' | 'claim_required' | 'wrong_startup' }

export interface IssueInput {
  identityId: string
  startup: string
  /** Used only when this is the identity's first key at the startup. */
  claimWithinSeconds: number
}

export type IssueResult =
  | { ok: true; id: string; keyId: string; key: string; expiresAt?: number }
  | Refused<LimitReason | 'request_invalid' | 'unknown' | 'frozen' | 'claim_required' | 'expired' | 'too_many_keys'>

export interface PurchaseEvent {
  eventId: string
  env: string
  startup: string
  identityId: string
  purchaseId: string
  offer: string
  revision: string | number
  purchasedAt: number
  expiresAt: number
}

export type PurchaseResult = { ok: true; expiresAt: number } | Refused<'wrong_env' | 'event_invalid' | 'event_conflict' | 'unknown'>
export type ChangeResult = { ok: true } | Refused<'unknown'>
export type BindResult = { ok: true } | Refused<'request_invalid' | 'unknown' | 'frozen' | 'expired' | 'claim_bound'>
export type StopResult = { ok: true } | Refused<'request_invalid'>

export type ClaimResult =
  | { ok: true; status: 'claimed' | 'pending'; id: string }
  | Refused<'unknown' | 'frozen' | 'expired' | 'already_claimed' | 'other_repository'>
