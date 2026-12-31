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
import { privateLogin } from './private-login'
import type { PrivateBindings } from './private-issuer'
import type { Env } from './types'

const ownerName = 'private-test-identity-v1'
const keySlot = 'private-test-signing-keys'
const receiptSlot = 'private-test-signing-receipt'
const invalid = () => new Error('Private Test identity unavailable')
const closed = () => new Response(null, { status: 403, headers: { 'cache-control': 'private, no-store' } })

interface Bindings extends Omit<Partial<PrivateBindings>, 'TEST_IDENTITY'> {
  TEST_IDENTITY: DurableObjectNamespace<TestIdentityDO>
}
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

export class TestIdentityDO extends DurableObject<Bindings> {
  // Do not inherit or return the generic IdentityDO storage RPC. The private
  // handler receives the real primitives in-process, inside this same object.
  #identity?: IdentityDO
  constructor(ctx: DurableObjectState, env: Bindings) {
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

  async #login() {
    const approval = this.env.TEST_APPROVAL
    const testClientId = this.env.TEST_WORKOS_CLIENT_ID
    const testApiKey = this.env.TEST_WORKOS_API_KEY
    if (!approval || !testClientId || !testApiKey || !(await this.#inspect()).ready) throw invalid()
    // Avoid identity index initialization on setup, status and unbound probes.
    const identity = this.#identity ??= new IdentityDO(this.ctx, {} as IdentityEnv)
    // One isolated Test host owns all records. Session primitives retain
    // the exact human identity on each record and check it on every use.
    const local = { IDENTITY: { idFromName: (name: string) => name, get: () => identity } } as unknown as Env
    return privateLogin(local, () => approval.current(), { testClientId, testApiKey })
  }

  async fetch() { return closed() }

  async handle(request: Request) {
    try { return await (await this.#login()).fetch(request) } catch { return closed() }
  }

  async verify(token: string) {
    try { return await (await this.#login()).verifyToken(token) } catch { return { valid: false } }
  }
}

function owner(env: Bindings) {
  return env.TEST_IDENTITY.getByName(ownerName)
}

// Private operator binding. No key import, rotation, reset or arbitrary
// object selection. Call status() first after an uncertain initialization.
export class IdentitySetup extends WorkerEntrypoint<Bindings> {
  async initialize(...args: unknown[]) {
    if (args.length) throw invalid()
    return owner(this.env).initialize()
  }
  async status(...args: unknown[]) {
    if (args.length) throw invalid()
    return owner(this.env).status()
  }
}

export class AuthService extends WorkerEntrypoint<Bindings> {
  async verifyToken(token: string) {
    try { return await owner(this.env).verify(token) } catch { return { valid: false } }
  }
}

export default {
  async fetch(request: Request, env: Bindings) {
    try { return await owner(env).handle(request) } catch { return closed() }
  },
}
