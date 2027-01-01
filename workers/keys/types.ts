/**
 * The contract of the Test identity issuer. README.md explains it with examples. All times are epoch
 * milliseconds. This file imports nothing, so that another repo can copy it or import it at a pinned commit.
 */

export type Refused<Reason extends string> = { ok: false; reason: Reason; retryAfterSeconds?: number }
/** `field` names the input that is missing or malformed. */
export type RequestInvalid = { ok: false; reason: 'request_invalid'; field: string }

export interface RegisterInput {
  /** The startup definition's `$id`, a URL. Compared exactly. */
  startup: string
  /** How long the key works without a claim. The time to claim is at least 30 days. */
  claimWithinSeconds: number
  /** The agent's address, as the platform saw it. */
  ip: string
  /** The agent's network, such as its AS number. */
  network?: string | null
  /** A secret of at least 32 characters. Whoever holds it can replace the key until first use. */
  requestId: string
}

export type LimitReason = 'rate_limited' | 'capacity' | 'stopped'
export type RegisterResult =
  | { ok: true; id: string; keyId: string; key: string; expiresAt: number; claimToken: string; claimUrl: string }
  | Refused<LimitReason | 'request_conflict' | 'request_used'>
  | RequestInvalid

export type KeyRefusal = 'unknown' | 'revoked' | 'expired' | 'claim_required' | 'wrong_startup'
export type VerifyResult =
  | { valid: true; id: string; keyId: string; level: 'key' | 'account'; owner?: string; expiresAt?: number }
  /** Names the identity so that it can be claimed or buy. Never permits a call. */
  | { valid: false; reason: 'claim_required'; id: string; keyId: string }
  | { valid: false; reason: Exclude<KeyRefusal, 'claim_required'> }

/** The agent's own key is the proof. An identity id alone gets neither a key nor a binding. */
export interface KeyProof {
  key: string
  startup: string
}

export type IssueResult =
  | { ok: true; id: string; keyId: string; key: string; expiresAt?: number }
  | Refused<KeyRefusal | 'too_many_keys'>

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

export type PurchaseResult = { ok: true; expiresAt: number } | Refused<'wrong_env' | 'event_invalid' | 'event_conflict' | 'unknown' | 'no_key_at_startup'>
export type RevokeSelfResult = { ok: true } | Refused<'unknown' | 'wrong_startup'>

export interface KeyInfo {
  keyId: string
  startup: string
  createdAt: number
  /** `active`, or the reason `verify` gives for it. */
  status: 'active' | 'claim_required' | 'expired' | 'revoked'
}
export type ListKeysResult = { ok: true; keys: KeyInfo[] } | Refused<'unknown'>
export type ChangeResult = { ok: true } | Refused<'unknown'>
export type BindResult = { ok: true } | Refused<Exclude<KeyRefusal, 'claim_required'> | 'claim_bound'> | RequestInvalid
export type StopResult = { ok: true } | RequestInvalid

export type ClaimResult =
  | { ok: true; status: 'claimed' | 'pending'; id: string }
  | Refused<'unknown' | 'frozen' | 'expired' | 'already_claimed' | 'other_repository'>

/** What each service binding offers. Any method can throw. Treat every throw as unavailable, whatever its text, and try again. */
export interface IdentityKeysApi {
  register(input: RegisterInput): Promise<RegisterResult>
  verify(input: KeyProof): Promise<VerifyResult>
  issueKey(input: KeyProof): Promise<IssueResult>
  revokeSelf(input: KeyProof): Promise<RevokeSelfResult>
  bindClaim(input: KeyProof & { repo: string; defaultBranch?: string }): Promise<BindResult>
}

export interface IdentityPurchasesApi {
  applyPurchase(event: PurchaseEvent): Promise<PurchaseResult>
}

export interface IdentityOperatorApi {
  revoke(input: { identityId: string; keyId: string }): Promise<ChangeResult>
  freeze(input: { identityId: string }): Promise<ChangeResult>
  listKeys(input: { identityId: string }): Promise<ListKeysResult>
  setRegistrationStop(input: { startup?: string; stopped: boolean }): Promise<StopResult>
}
