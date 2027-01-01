import { createExecutionContext, env as testEnv } from 'cloudflare:test'
import { vi } from 'vitest'
import * as jose from 'jose'
import { handleClaim } from '../claim'
import { IdentityKeys, type IdentityOperator, type IdentityPurchases } from '../index'
import type { Env } from '../env'
import type { PurchaseEvent, RegisterInput, RegisterResult } from '../types'

export const env = testEnv as unknown as Env & { KEYS: Service<IdentityKeys>; PURCHASES: Service<IdentityPurchases>; OPERATOR: Service<IdentityOperator> }
/** The issuer as each caller sees it: RPC over a service binding to one entrypoint. */
export const keys = env.KEYS
export const purchases = env.PURCHASES
export const operator = env.OPERATOR

export const STARTUP = 'https://lei.example.com'
export const OTHER = 'https://carriers.example.com'
export const SECOND = 1000
export const MINUTE = 60 * SECOND
export const HOUR = 60 * MINUTE
export const DAY = 24 * HOUR

/** Move the clock. Objects run in the same isolate, so they see it too. */
export const clock = {
  start: () => vi.useFakeTimers({ toFake: ['Date'], now: Date.now() }),
  stop: () => vi.useRealTimers(),
  forward: (ms: number) => vi.setSystemTime(Date.now() + ms),
}

let n = 0
export const freshIp = () => `198.51.${(++n >> 8) & 255}.${n & 255}`
export const requestId = () => `req-${crypto.randomUUID()}-${crypto.randomUUID()}`

export const input = (over: Partial<RegisterInput> = {}): RegisterInput => ({
  startup: STARTUP,
  claimWithinSeconds: 24 * 60 * 60,
  ip: freshIp(),
  requestId: requestId(),
  ...over,
})

export type Registered = Extract<RegisterResult, { ok: true }>

export async function register(over: Partial<RegisterInput> = {}): Promise<Registered> {
  const result = await keys.register(input(over))
  if (!result.ok) throw new Error(`register refused: ${result.reason}`)
  return result as Registered
}

export const check = (key: string, startup = STARTUP) => keys.verify({ key, startup })

/** What `verify` says when a key's time is over and the identity can still be claimed. */
export const lapsed = (r: { id: string; keyId: string }) => ({ valid: false, reason: 'claim_required', id: r.id, keyId: r.keyId })

export const purchase = (identityId: string, over: Partial<PurchaseEvent> = {}): PurchaseEvent => ({
  eventId: `evt-${crypto.randomUUID()}`,
  env: 'test',
  startup: STARTUP,
  identityId,
  purchaseId: 'pur-1',
  offer: 'year',
  revision: 1,
  purchasedAt: Date.now(),
  expiresAt: Date.now() + 365 * DAY,
  ...over,
})

/** The entrypoint with some bindings replaced, to break them. */
export function entrypoint(over: Partial<Env>): IdentityKeys
export function entrypoint<T>(over: Partial<Env>, type: new (ctx: ExecutionContext, env: Env) => T): T
export function entrypoint(over: Partial<Env>, type: new (ctx: ExecutionContext, env: Env) => unknown = IdentityKeys) {
  return new type(createExecutionContext(), { ...env, ...over } as Env)
}

/** A namespace whose objects fail in one method, before or after it has run. */
export function failing<T extends 'IDENTITIES' | 'GATE'>(name: T, method: string, when: 'before' | 'after' = 'before'): Env[T] {
  const real = env[name] as unknown as { getByName(id: string): Record<string, (...args: unknown[]) => Promise<unknown>> }
  return {
    getByName: (id: string) =>
      new Proxy({}, {
        get: (_, prop: string) => async (...args: unknown[]) => {
          if (prop !== method) return real.getByName(id)[prop](...args)
          if (when === 'after') await real.getByName(id)[prop](...args)
          throw new Error('killed')
        },
      }),
  } as unknown as Env[T]
}

// ── GitHub ────────────────────────────────────────────────────────────────

export const ISSUER = 'https://test-identity-keys.dotdo.workers.dev'
const pair = jose.generateKeyPair('RS256', { extractable: true })
const strangerPair = jose.generateKeyPair('RS256', { extractable: true })
export const jwks = async () => ({ keys: [{ ...(await jose.exportJWK((await pair).publicKey)), kid: 'k1', alg: 'RS256', use: 'sig' }] })

export const ALICE = { actor: 'alice', actor_id: '501' }
export const MALLORY = { actor: 'mallory', actor_id: '666' }
export const APP = { repository: 'alice/app', repository_id: '1001', repository_owner_id: '501' }
export const FORK = { repository: 'mallory/fork', repository_id: '9999', repository_owner_id: '666' }

export interface Push {
  claims?: Record<string, unknown>
  branch?: string
  audience?: string
  issuer?: string
  /** Null leaves `exp` out. */
  expires?: number | null
  forged?: boolean
}

export async function githubToken({ claims = {}, branch = 'main', audience = ISSUER, issuer = 'https://token.actions.githubusercontent.com', expires = Date.now() + 5 * MINUTE, forged = false }: Push = {}): Promise<string> {
  const token = new jose.SignJWT({ ...APP, ...ALICE, ref: `refs/heads/${branch}`, event_name: 'push', ...claims })
    .setProtectedHeader({ alg: 'RS256', kid: 'k1' })
    .setIssuer(issuer)
    .setAudience(audience)
  if (expires !== null) token.setExpirationTime(Math.floor(expires / 1000))
  return token.sign((await (forged ? strangerPair : pair)).privateKey)
}

export const claimRequest = (token: string | null, body: unknown) =>
  new Request(`${ISSUER}/api/claim`, { method: 'POST', headers: token ? { authorization: `Bearer ${token}` } : {}, body: JSON.stringify(body) })

/** Claim as a GitHub Actions run would, checked against the test key set. */
export async function claim(claimToken: unknown, push: Push = {}, extra: Record<string, unknown> = {}): Promise<{ status: number; body: Record<string, unknown> }> {
  const res = await handleClaim(claimRequest(await githubToken(push), { claimToken, ...extra }), env, jose.createLocalJWKSet(await jwks()))
  return { status: res.status, body: (await res.json()) as Record<string, unknown> }
}
