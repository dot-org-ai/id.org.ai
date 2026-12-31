/**
 * Separate, private Test build. Only the fixed object can touch the Test
 * signing key. Neither the shared identity namespace nor its admin API is
 * mounted. AuthRPC and HTTP have no initialization path.
 */
import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers'
import { IdentityDO, type IdentityEnv } from '../src/server/do/Identity'
import {
  deserializeSigningKey, generateSigningKey, serializeSigningKey, type SerializedSigningKey,
} from '../src/sdk/jwt/signing'
import type { Env } from './types'

export const ownerName = 'private-test-identity-v1'
const keySlot = 'private-test-signing-keys'
const receiptSlot = 'private-test-signing-receipt'
export const invalid = () => new Error('Private Test identity unavailable')
export const closed = () => new Response(null, { status: 403, headers: { 'cache-control': 'private, no-store' } })

interface Status {
  bootstrapped: boolean
  ready: boolean
  fingerprint: string | null
}

// Verify that the stored pair actually works together before reporting
// readiness. The only public result is a digest of the RSA public JWK.
async function fingerprint(serialized: SerializedSigningKey) {
  const keys = await deserializeSigningKey(serialized)
  const { e, kty, n } = serialized.publicKeyJwk
  if (keys.alg !== 'RS256' || !keys.kid || kty !== 'RSA' || !n || !e) throw invalid()
  const bytes = new TextEncoder().encode(JSON.stringify({ e, kty, n }))
  const signature = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', keys.privateKey, bytes)
  if (!await crypto.subtle.verify('RSASSA-PKCS1-v1_5', keys.publicKey, signature, bytes)) throw invalid()
  const digest = await crypto.subtle.digest('SHA-256', bytes)
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('')
}

// Both private Test builds share exactly the same signer slots and owner.
// This base exposes only one-time setup and signer diagnostics.
export class TestSigningOwner<T extends { TEST_IDENTITY: Pick<DurableObjectNamespace, 'idFromName'> }> extends DurableObject<T> {
  // Do not inherit or return the generic IdentityDO storage RPC. The private
  // handler receives the real primitives in-process, inside this same object.
  constructor(ctx: DurableObjectState, env: T) {
    super(ctx, env)
    if (!ctx.id.equals(env.TEST_IDENTITY.idFromName(ownerName))) throw invalid()
  }

  async #inspect(): Promise<Status> {
    const values = await this.ctx.storage.get([keySlot, receiptSlot])
    if (!values.size) return { bootstrapped: false, ready: false, fingerprint: null }
    const keys = values.get(keySlot)
    if (!Array.isArray(keys) || keys.length !== 1) throw invalid()
    const actual = await fingerprint(keys[0])
    if (actual !== values.get(receiptSlot)) throw invalid()
    return { bootstrapped: true, ready: true, fingerprint: actual }
  }

  async status(...args: unknown[]) {
    if (args.length) throw invalid()
    try { return await this.#inspect() } catch { throw invalid() }
  }

  async initialize(...args: unknown[]) {
    if (args.length) throw invalid()
    return this.ctx.blockConcurrencyWhile(async () => {
      try {
        const current = await this.#inspect()
        if (current.bootstrapped) return current
        const key = await serializeSigningKey(await generateSigningKey())
        const receipt = await fingerprint(key)
        await this.ctx.storage.transaction(async txn => {
          if ((await txn.get([keySlot, receiptSlot])).size) throw invalid()
          await txn.put({ [keySlot]: [key], [receiptSlot]: receipt })
        })
        return await this.#inspect()
      } catch { throw invalid() }
    })
  }

  async fetch() { return closed() }
}

// Internal helper only. No generic storage, session or key API on the RPC
// prototype. Construct IdentityDO lazily after Test bindings are present.
const identities = new WeakMap<DurableObjectState, IdentityDO>()
export function localIdentity(ctx: DurableObjectState): Env {
  let identity = identities.get(ctx)
  if (!identity) {
    identity = new IdentityDO(ctx, {} as IdentityEnv)
    identities.set(ctx, identity)
  }
  return { IDENTITY: { idFromName: (name: string) => name, get: () => identity } } as unknown as Env
}


// Structural operator surface. No arbitrary object name or storage access.
interface Operator {
  TEST_IDENTITY: { getByName(name: string): { initialize(): Promise<Status>; status(): Promise<Status> } }
}
// Private operator binding. No key import, rotation, reset or arbitrary
// object selection. Call status() first after an uncertain initialization.
export class IdentitySetup extends WorkerEntrypoint<Operator> {
  async initialize(...args: unknown[]) {
    if (args.length) throw invalid()
    return this.env.TEST_IDENTITY.getByName(ownerName).initialize()
  }
  async status(...args: unknown[]) {
    if (args.length) throw invalid()
    return this.env.TEST_IDENTITY.getByName(ownerName).status()
  }
}
