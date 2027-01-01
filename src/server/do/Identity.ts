/**
 * IdentityDO — The root identity Durable Object
 *
 * ns: https://id.org.ai
 * tagline: "Humans. Agents. Identity."
 *
 * id.org.ai is an open identity standard for the agent era.
 * Any platform (.do, .studio, headless.ly, third-party apps) can
 * build on top of it.
 *
 * This DO provides:
 *   - Universal identity (human/agent/service)
 *   - OAuth 2.1 provider ("Login with id.org.ai")
 *   - MCP authentication for AI agents
 *   - Linked accounts (GitHub, Stripe, Anthropic, etc.)
 *   - Claim-by-commit (anonymous → GitHub-linked via git push)
 *   - API key management with rate limiting
 *   - Organization and member management
 *   - Rate limit tracking per identity
 *   - Session validation and lifecycle
 */

import { rotateRefreshToken, type RotateRefreshTokenInput, type RotateRefreshTokenResult } from '../../sdk/oauth/refresh-rotation'
import { DurableObject } from 'cloudflare:workers'
// errorJson/ErrorCode no longer needed — fetch() is health-check only, all routes are RPC
// crypto/keys imports removed — now handled by KeyService (Phase 5)
import { DurableObjectStorageAdapter } from './storage-adapter'
import type { StorageAdapter } from '../../sdk/storage'
import type { AuditEvent, AuditQueryOptions, StoredAuditEvent } from '../../sdk/audit'
import { AuditServiceImpl } from '../services/audit'
import type { AuditService } from '../services/audit'
import { EntityStoreServiceImpl } from '../services/entity-store'
import type { EntityStoreService } from '../services/entity-store'
import { IdentityServiceImpl } from '../services/identity/service'
import { KeyServiceImpl } from '../services/keys'
import { SessionServiceImpl } from '../services/auth/service'
import { AgentServiceImpl } from '../services/agents'
import type { AgentService, Agent, AgentInfo, AgentMode, AgentStatus, RegisterAgentInput } from '../services/agents'
import { CredentialFactServiceImpl } from '../services/credential'
import type { CredentialFactService, CredentialVerificationEvent, HeldCredentialFact } from '../services/credential'
import { seedDefaultClients } from '../../sdk/oauth/clients'
import type { SessionData as AuthSessionData } from '../services/auth/types'
import { refreshWorkOSAccessToken } from '../../sdk/workos'
import { configureWorkOSBase } from '../../sdk/workos/base'
import { isClaimedBranch, isGitBranchName, isGitHubRepoName, matchClaimBinding } from '../../sdk/claim/policy'
import type { ClaimBinding } from '../../sdk/claim/policy'

// ============================================================================
// Types — re-exported from sdk/types
// ============================================================================

export type {
  IdentityStub,
  Identity,
  IdentityType,
  CapabilityLevel,
  ClaimStatus,
  LinkedAccount,
  SessionData,
} from '../../sdk/types'

export type { Agent, AgentInfo, AgentStatus, AgentMode, RegisterAgentInput } from '../services/agents'

import type { Identity, CapabilityLevel, ClaimStatus, IdentityType, BrowserSessionInput, BrowserSessionCheck, BrowserSessionRevoke, BrowserSessionRefusal } from '../../sdk/types'

export interface IdentityEnv {
  // KV for sessions
  SESSIONS: KVNamespace

  // Signing secrets
  AUTH_SECRET: string
  JWKS_SECRET: string

  // GitHub App (claim-by-commit)
  GITHUB_APP_ID?: string
  GITHUB_APP_PRIVATE_KEY?: string
  GITHUB_WEBHOOK_SECRET?: string

  // Test seam: the local WorkOS stub in dev (src/sdk/workos/base.ts); unset in production
  WORKOS_API_BASE?: string
}

// ============================================================================
// IdentityDO
// ============================================================================

const BROWSER_SESSION_PREFIX = 'browser-session:'
const BROWSER_SESSION_REVOKED_PREFIX = 'browser-session-revoked:'
const BROWSER_SESSIONS_NOT_BEFORE_PREFIX = 'browser-sessions-not-before:'
/**
 * The lifetime of a browser-session JWT (the worker's SESSION_TTL_SECONDS,
 * which signs it). A revocation kept by token hash must outlive the token, so
 * the two change together.
 */
const BROWSER_SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000

interface BrowserSessionRecord {
  identityId: string
  createdAt: number
  /** Epoch ms; the JWT's `exp`. */
  expiresAt: number
  revokedAt?: number
}

export class IdentityDO extends DurableObject<IdentityEnv> {
  readonly ns = 'https://id.org.ai'

  constructor(ctx: DurableObjectState, env: IdentityEnv) {
    super(ctx, env)
    // The DO can run in its own isolate; give its WorkOS calls the same base as the worker's.
    configureWorkOSBase(env)
    ctx.blockConcurrencyWhile(async () => {
      const done = await ctx.storage.get<boolean>('_idx_backfilled')
      if (!done) {
        await this.identityService.backfillIndexes()
        await ctx.storage.put('_idx_backfilled', true)
      }
    })
  }

  // ── RPC Method Routing ──────────────────────────────────────
  // getIdentity()          → this.identityService              (Phase 4)
  // createIdentity()       → this.identityService              (Phase 4)
  // provisionAnonymous()   → this.identityService + DO session (Phase 4)
  // freezeIdentity()       → this.identityService + DO cleanup (Phase 4)
  // auditEvent()           → this.auditService.logFireAndForget
  // queryAuditLog()        → this.auditService                (Phase 2)
  // mcpDo/Search/Fetch     → this.entityStore                 (Phase 3)
  // createApiKey()         → this.keyService.apiKeys           (Phase 5)
  // listApiKeys()          → this.keyService.apiKeys           (Phase 5)
  // revokeApiKey()         → this.keyService.apiKeys           (Phase 5)
  // validateApiKey()       → this.keyService.apiKeys           (Phase 5)
  // checkRateLimit()       → this.keyService.rateLimit         (Phase 5)
  // registerAgent / getAgent / listAgents / updateAgentStatus / revokeAgent
  //   reactivateAgent / touchAgent → this.agentService              (id-ax7)
  // claimHostRegistration() → DO storage directly (cross-isolate CAS, ax-p18)
  // claim()                → direct (Phase 8)
  // getSession()           → this.sessionService              (Phase 6)
  // listSessions()         → this.sessionService              (Phase 6)
  // findSessionForIdentity → this.sessionService              (Phase 6)

  // ─── Service Layer ────────────────────────────────────────────────────

  private _storageAdapter?: StorageAdapter

  private get storageAdapter(): StorageAdapter {
    if (!this._storageAdapter) {
      this._storageAdapter = new DurableObjectStorageAdapter(this.ctx.storage)
    }
    return this._storageAdapter
  }

  private _auditService?: AuditService

  private get auditService(): AuditService {
    if (!this._auditService) {
      this._auditService = new AuditServiceImpl({ storage: this.storageAdapter })
    }
    return this._auditService
  }

  private _entityStore?: EntityStoreService

  private get entityStore(): EntityStoreService {
    if (!this._entityStore) {
      this._entityStore = new EntityStoreServiceImpl({ storage: this.storageAdapter })
    }
    return this._entityStore
  }

  private _identityService?: IdentityServiceImpl

  private get identityService(): IdentityServiceImpl {
    if (!this._identityService) {
      this._identityService = new IdentityServiceImpl({ storage: this.storageAdapter, audit: this.auditService })
    }
    return this._identityService
  }

  private _keyService?: KeyServiceImpl

  private get keyService(): KeyServiceImpl {
    if (!this._keyService) {
      this._keyService = new KeyServiceImpl({
        storage: this.storageAdapter,
        audit: this.auditService,
        identity: this.identityService,
      })
    }
    return this._keyService
  }

  private _sessionService?: SessionServiceImpl

  private get sessionService(): SessionServiceImpl {
    if (!this._sessionService) {
      this._sessionService = new SessionServiceImpl({ storage: this.storageAdapter, identityReader: this.identityService })
    }
    return this._sessionService
  }

  private _agentService?: AgentService

  private get agentService(): AgentService {
    if (!this._agentService) {
      this._agentService = new AgentServiceImpl({
        storage: this.storageAdapter,
        audit: this.auditService,
        tenantExists: (id: string) => this.identityService.exists(id),
      })
    }
    return this._agentService
  }

  private _credentialFacts?: CredentialFactService

  private get credentialFacts(): CredentialFactService {
    if (!this._credentialFacts) {
      this._credentialFacts = new CredentialFactServiceImpl({ storage: this.storageAdapter })
    }
    return this._credentialFacts
  }

  // ─── Identity Management ──────────────────────────────────────────────

  async createIdentity(data: {
    type: IdentityType
    name: string
    email?: string
    handle?: string
    capabilities?: string[]
    ownerId?: string
    level?: CapabilityLevel
    id?: string
  }): Promise<Identity> {
    const result = await this.identityService.create(data)
    if (!result.success) throw new Error(result.error.message)
    return result.data.identity
  }

  async getIdentity(id: string): Promise<Identity | null> {
    const result = await this.identityService.get(id)
    if (!result.success) return null
    return result.data
  }

  // ─── Anonymous Provisioning ───────────────────────────────────────────

  async provisionAnonymous(presetIdentityId?: string): Promise<{
    identity: Identity
    sessionToken: string
    claimToken: string
  }> {
    const result = await this.identityService.create({
      type: 'tenant',
      name: `anon_${crypto.randomUUID().slice(0, 8)}`,
      level: 1,
      id: presetIdentityId,
    })
    if (!result.success) throw new Error(result.error.message)

    const { identity, claimToken } = result.data

    // Session creation delegated to SessionService (Phase 6)
    const sessionResult = await this.sessionService.create(identity.id, 1, 86400000)
    if (!sessionResult.success) throw new Error('Failed to create session')
    const sessionToken = sessionResult.data.token

    return { identity, sessionToken, claimToken }
  }

  // ─── Claim-by-Commit ─────────────────────────────────────────────────

  async claim(data: {
    claimToken: string
    githubUserId: string
    githubUsername: string
    githubEmail?: string
    repo?: string
    /** GitHub's numeric repository id (OIDC `repository_id`, webhook `repository.id`), as a string. */
    repositoryId?: string
    /** GitHub's numeric owner id (OIDC `repository_owner_id`, webhook `repository.owner.id`), as a string. */
    repositoryOwnerId?: string
    branch?: string
    defaultBranch?: string
  }): Promise<{ success: boolean; identity?: Identity; error?: string }> {
    const lookupResult = await this.identityService.getByClaimToken(data.claimToken)
    if (!lookupResult.success) {
      return { success: false, error: 'Invalid claim token' }
    }

    const target = lookupResult.data
    if (target.claimStatus === 'claimed') {
      return { success: false, error: 'Tenant already claimed' }
    }

    // H1: the claim token is public once committed, so every claim must come
    // from the repository it is bound to. The owner binds it before publishing
    // (bindClaim); a token nobody bound is bound by the first claim that uses
    // it (the legacy path, see ClaimBinding). A claim from any other
    // repository, such as a workflow in an attacker's repo carrying a copied
    // token, is refused.
    const bindingKey = `claim-binding:${target.id}`
    const recorded = (await this.ctx.storage.get<ClaimBinding>(bindingKey)) ?? null
    const bound = recorded ?? (await this.legacyClaimBinding(target.id))
    const verdict = matchClaimBinding(bound, data)
    if (verdict === 'missing') {
      return { success: false, error: 'Claim must come from a GitHub repository' }
    }
    if (verdict === 'mismatch') {
      return { success: false, error: 'Claim token is bound to another repository' }
    }

    // GitHub's OIDC token carries no default branch; the signed webhook does,
    // and the owner may have named it at bind time.
    const claimed = isClaimedBranch(data.branch, data.defaultBranch ?? bound?.defaultBranch)
    const claimStatus: ClaimStatus = claimed ? 'claimed' : 'pending'

    const updateResult = await this.identityService.update(target.id, {
      claimStatus,
      level: claimed ? 2 : target.level,
      githubUserId: data.githubUserId,
      githubUsername: data.githubUsername,
      email: data.githubEmail ?? target.email,
    })
    if (!updateResult.success) {
      return { success: false, error: updateResult.error.message }
    }

    // Record the binding on first use, or turn a name-only one (pre-bound by
    // the owner, or recovered from a legacy pending claim) into a record
    // carrying the stable ids.
    if (!recorded?.repositoryId) {
      const binding: ClaimBinding = {
        ...bound,
        repo: data.repo ?? bound?.repo ?? '',
        repositoryId: data.repositoryId,
        repositoryOwnerId: data.repositoryOwnerId,
        boundAt: bound?.boundAt ?? Date.now(),
      }
      await this.ctx.storage.put(bindingKey, binding)
    }

    // linkAccount enforces a single account per provider. If the agent claims
    // again from a different repo before the first claim is finalised, the
    // second link is a soft no-op — we keep the original record.
    await this.identityService.linkAccount(target.id, {
      provider: 'github',
      providerAccountId: data.githubUserId,
      type: 'auth',
      displayName: data.githubUsername,
      email: data.githubEmail,
      metadata: data.repo ? { repo: data.repo, ...(data.repositoryId ? { repositoryId: data.repositoryId } : {}) } : undefined,
    })

    return { success: true, identity: updateResult.data }
  }

  /**
   * Bind a tenant's claim token to the GitHub repository it will be claimed
   * from, before the token is published (H1). The caller is the tenant itself,
   * authenticated by its session token, which is never committed; the route
   * (`POST /api/claim/bind`) checks that. Writes a name-only binding that the
   * first claim from that repository upgrades to its stable ids.
   *
   * Re-binding is allowed only while no claim has used the token: once a claim
   * has bound repository ids, or the tenant is pending or claimed, a different
   * repository is refused. Binding the same repository again is a no-op apart
   * from updating `defaultBranch`.
   */
  async bindClaim(data: { identityId: string; repo: string; defaultBranch?: string }): Promise<{
    success: boolean
    binding?: ClaimBinding
    error?: string
  }> {
    if (!isGitHubRepoName(data.repo)) {
      return { success: false, error: 'repo must be a GitHub owner/name' }
    }
    if (data.defaultBranch !== undefined && !isGitBranchName(data.defaultBranch)) {
      return { success: false, error: 'defaultBranch is not a valid branch name' }
    }
    const target = await this.getIdentity(data.identityId)
    if (!target || target.type !== 'tenant') {
      return { success: false, error: 'No claimable tenant for this session' }
    }
    const status = target.claimStatus ?? 'unclaimed'
    if (status === 'claimed') {
      return { success: false, error: 'Tenant already claimed' }
    }
    if (status !== 'unclaimed' && status !== 'pending') {
      return { success: false, error: `Tenant cannot be claimed (${status})` }
    }

    const bindingKey = `claim-binding:${target.id}`
    const recorded = (await this.ctx.storage.get<ClaimBinding>(bindingKey)) ?? null
    const bound = recorded ?? (await this.legacyClaimBinding(target.id))
    const sameRepo = !!bound && bound.repo.toLowerCase() === data.repo.toLowerCase()
    const used = !!bound?.repositoryId || status !== 'unclaimed'
    if (bound && !sameRepo && used) {
      return { success: false, error: 'Claim token is bound to another repository' }
    }

    const binding: ClaimBinding =
      bound && sameRepo
        ? { ...bound, defaultBranch: data.defaultBranch ?? bound.defaultBranch }
        : { repo: data.repo, defaultBranch: data.defaultBranch, preBound: true, boundAt: Date.now() }
    if (binding.defaultBranch === undefined) delete binding.defaultBranch
    await this.ctx.storage.put(bindingKey, binding)
    return { success: true, binding }
  }

  /**
   * A claim left pending before claim bindings existed has no binding record,
   * but its linked GitHub account names the repo it came from. Treat that as
   * a name-only binding so the copied-token attack is closed for it too.
   */
  private async legacyClaimBinding(identityId: string): Promise<ClaimBinding | null> {
    const linked = await this.identityService.getLinkedAccount(identityId, 'github')
    if (!linked.success) return null
    const repo = linked.data.metadata?.repo
    if (typeof repo !== 'string' || !repo) return null
    const repositoryId = linked.data.metadata?.repositoryId
    return {
      repo,
      repositoryId: typeof repositoryId === 'string' && repositoryId ? repositoryId : undefined,
      boundAt: linked.data.linkedAt,
    }
  }

  // ─── Claim Token Verification ────────────────────────────────────────

  async verifyClaimToken(token: string): Promise<{
    valid: boolean
    identityId?: string
    status?: ClaimStatus
    level?: CapabilityLevel
    stats?: { entities: number; events: number; createdAt: number; expiresAt?: number }
  }> {
    if (!token.startsWith('clm_')) {
      return { valid: false }
    }

    const lookupResult = await this.identityService.getByClaimToken(token)
    if (!lookupResult.success) {
      return { valid: false }
    }

    const identity = lookupResult.data

    // Count entities and events for this identity
    const entities = await this.ctx.storage.list({ prefix: `entity:${identity.id}:` })
    const events = await this.ctx.storage.list({ prefix: `event:${identity.id}:` })

    const session = await this.findSessionForIdentity(identity.id)

    return {
      valid: true,
      identityId: identity.id,
      status: identity.claimStatus,
      level: identity.level,
      stats: {
        entities: entities.size,
        events: events.size,
        createdAt: identity.createdAt,
        expiresAt: session?.expiresAt,
      },
    }
  }

  // ─── Session Management ─────────────────────────────────────────────

  async getSession(token: string): Promise<{
    valid: boolean
    identityId?: string
    level?: CapabilityLevel
    expiresAt?: number
  }> {
    return this.sessionService.get(token)
  }

  async listSessions(identityId: string): Promise<Array<{
    token: string
    createdAt: number
    expiresAt: number
  }>> {
    return this.sessionService.list(identityId)
  }

  private async findSessionForIdentity(identityId: string): Promise<AuthSessionData | null> {
    return this.sessionService.findForIdentity(identityId)
  }

  // ─── Freeze Identity ────────────────────────────────────────────────

  async freezeIdentity(id: string): Promise<{
    frozen: boolean
    stats: { entities: number; events: number; sessions: number }
    expiresAt: number
  }> {
    // Identity state change delegated to IdentityServiceImpl (Phase 4)
    const result = await this.identityService.freeze(id, 'user-initiated')
    if (!result.success) throw new Error(result.error.message)

    // Session cleanup delegated to SessionService (Phase 6)
    const sessionCount = await this.sessionService.deleteAllForIdentity(id)
    // And every browser session (`auth` cookie JWT), with or without a sid.
    await this.revokeAllBrowserSessions(id)

    // Stats counting stays in DO (cross-domain concern)
    const entityEntries = await this.ctx.storage.list({ prefix: `entity:${id}:` })
    const eventEntries = await this.ctx.storage.list({ prefix: `event:${id}:` })

    return {
      frozen: true,
      stats: {
        entities: entityEntries.size,
        events: eventEntries.size,
        sessions: sessionCount,
      },
      expiresAt: result.data.frozenAt! + 30 * 24 * 60 * 60 * 1000,
    }
  }

  // ─── Browser Sessions (the `auth` cookie JWT) ──────────────────────────
  //
  // Each session JWT /api/callback signs carries a `sid`; its record lives
  // here, in the Person's own DO. Logout revokes one record, freeze revokes
  // them all, and every verification asks checkBrowserSession. A JWT minted
  // before sids existed has no record: it is accepted until it expires
  // unless logout listed its hash or freeze moved the not-before line past
  // its `iat`. DO storage has no TTL, so expired rows are swept on write.

  async putBrowserSession(input: BrowserSessionInput): Promise<void> {
    const key = `${BROWSER_SESSION_PREFIX}${input.sid}`
    const existing = await this.ctx.storage.get<BrowserSessionRecord>(key)
    // An org switch re-signs the same session: extend it, never revive one.
    if (existing && (existing.identityId !== input.identityId || existing.revokedAt)) return
    const now = Date.now()
    await this.ctx.storage.put(key, {
      identityId: input.identityId,
      createdAt: existing?.createdAt ?? now,
      expiresAt: input.expiresAt,
    } satisfies BrowserSessionRecord)
    await this.sweepBrowserSessions(now)
  }

  async checkBrowserSession(input: BrowserSessionCheck): Promise<{ valid: boolean; reason?: BrowserSessionRefusal }> {
    const identity = (await this.ctx.storage.get(`identity:${input.identityId}`)) as { frozen?: unknown } | undefined
    if (identity?.frozen === true) return { valid: false, reason: 'frozen' }
    const now = Date.now()
    if (input.sid) {
      const rec = await this.ctx.storage.get<BrowserSessionRecord>(`${BROWSER_SESSION_PREFIX}${input.sid}`)
      if (!rec || rec.identityId !== input.identityId) return { valid: false, reason: 'unknown' }
      if (rec.revokedAt) return { valid: false, reason: 'revoked' }
      if (rec.expiresAt <= now) return { valid: false, reason: 'expired' }
      return { valid: true }
    }
    const notBefore = (await this.ctx.storage.get(`${BROWSER_SESSIONS_NOT_BEFORE_PREFIX}${input.identityId}`)) as number | undefined
    if (typeof notBefore === 'number' && (typeof input.iat !== 'number' || input.iat * 1000 <= notBefore)) {
      return { valid: false, reason: 'revoked' }
    }
    if (input.tokenHash && (await this.ctx.storage.get(`${BROWSER_SESSION_REVOKED_PREFIX}${input.tokenHash}`))) {
      return { valid: false, reason: 'revoked' }
    }
    return { valid: true }
  }

  async revokeBrowserSession(input: BrowserSessionRevoke): Promise<void> {
    const now = Date.now()
    if (input.sid) {
      const key = `${BROWSER_SESSION_PREFIX}${input.sid}`
      const rec = await this.ctx.storage.get<BrowserSessionRecord>(key)
      if (rec && rec.identityId === input.identityId && !rec.revokedAt) {
        await this.ctx.storage.put(key, { ...rec, revokedAt: now } satisfies BrowserSessionRecord)
      }
      return
    }
    if (input.tokenHash) {
      const expiresAt = typeof input.expiresAt === 'number' ? input.expiresAt : now + BROWSER_SESSION_TTL_MS
      await this.ctx.storage.put(`${BROWSER_SESSION_REVOKED_PREFIX}${input.tokenHash}`, { expiresAt })
    }
  }

  async revokeAllBrowserSessions(identityId: string): Promise<{ revoked: number }> {
    const now = Date.now()
    // Pre-sid JWTs: everything signed up to now is refused, even after unfreeze.
    await this.ctx.storage.put(`${BROWSER_SESSIONS_NOT_BEFORE_PREFIX}${identityId}`, now)
    const rows = await this.ctx.storage.list<BrowserSessionRecord>({ prefix: BROWSER_SESSION_PREFIX })
    let revoked = 0
    for (const [key, rec] of rows) {
      if (rec.identityId !== identityId || rec.revokedAt) continue
      await this.ctx.storage.put(key, { ...rec, revokedAt: now } satisfies BrowserSessionRecord)
      revoked++
    }
    return { revoked }
  }

  /** Delete session rows and revoked-token hashes whose JWT has expired anyway. */
  private async sweepBrowserSessions(now: number): Promise<void> {
    for (const prefix of [BROWSER_SESSION_PREFIX, BROWSER_SESSION_REVOKED_PREFIX]) {
      const rows = await this.ctx.storage.list<{ expiresAt?: number }>({ prefix })
      const stale = [...rows].filter(([, v]) => typeof v?.expiresAt === 'number' && v.expiresAt <= now).map(([k]) => k)
      // storage.delete takes at most 128 keys per call.
      for (let i = 0; i < stale.length; i += 128) await this.ctx.storage.delete(stale.slice(i, i + 128))
    }
  }

  // ─── Rate Limiting (delegated to KeyService — Phase 5) ────────────────

  async checkRateLimit(identityId: string, level: CapabilityLevel): Promise<{
    allowed: boolean
    remaining: number
    resetAt: number
  }> {
    return this.keyService.rateLimit.check(identityId, level)
  }

  // ─── API Key Management (delegated to KeyService — Phase 5) ───────────

  async createApiKey(data: {
    name: string
    identityId: string
    scopes?: string[]
    scope?: import('../services/keys/types').Scope
    expiresAt?: string
    caller?: import('../services/keys/types').MintCaller
  }): Promise<{ id: string; key: string; name: string; prefix: string; scopes: string[]; scope?: import('../services/keys/types').Scope; createdAt: string; expiresAt?: string }> {
    const result = await this.keyService.apiKeys.create(data)
    if (!result.success) throw new Error(result.error.message)
    return result.data
  }

  async listApiKeys(identityId: string): Promise<Array<{
    id: string; name: string; prefix: string; scopes: string[]; status: string;
    createdAt: string; expiresAt?: string; lastUsedAt?: string
  }>> {
    return this.keyService.apiKeys.list(identityId)
  }

  async revokeApiKey(keyId: string, identityId: string): Promise<{
    id: string; status: string; revokedAt: string; key?: string
  } | null> {
    const result = await this.keyService.apiKeys.revoke(keyId, identityId)
    if (!result.success) return null
    return result.data
  }

  async validateApiKey(key: string): Promise<{
    valid: boolean
    identityId?: string
    scopes?: string[]
    scope?: import('../services/keys/types').Scope
    level?: CapabilityLevel
  }> {
    const result = await this.keyService.apiKeys.validate(key)
    if (!result.success) return { valid: false }
    return result.data
  }

  // ─── OAuth Client Seeding ──────────────────────────────────────────

  // All three RPC names seed the same default-client list. The names exist for
  // historical reasons (separate seeding paths used to live in the IdentityDO);
  // the canonical owner is now src/sdk/oauth/clients.ts.

  async ensureCliClient(): Promise<void> {
    await seedDefaultClients(this.ctx.storage)
  }

  async ensureOAuthDoClient(): Promise<void> {
    await seedDefaultClients(this.ctx.storage)
  }

  async ensureWebClients(): Promise<void> {
    await seedDefaultClients(this.ctx.storage)
  }

  // ─── OAuth Storage (RPC) ───────────────────────────────────────────

  async oauthStorageOp(op: {
    op: 'get' | 'put' | 'delete' | 'list'
    key?: string
    value?: unknown
    options?: { expirationTtl?: number; prefix?: string; limit?: number }
  }): Promise<Record<string, unknown>> {
    if (op.op === 'get' && op.key) {
      const value = await this.ctx.storage.get(op.key)
      return { value: value ?? undefined }
    }

    if (op.op === 'put' && op.key) {
      await this.ctx.storage.put(op.key, op.value)
      return { ok: true }
    }

    if (op.op === 'delete' && op.key) {
      const deleted = await this.ctx.storage.delete(op.key)
      return { deleted }
    }

    if (op.op === 'list') {
      const opts: { prefix?: string; limit?: number } = {}
      if (op.options?.prefix) opts.prefix = op.options.prefix
      if (op.options?.limit) opts.limit = op.options.limit
      const entries = await this.ctx.storage.list(opts)
      return { entries: Array.from(entries.entries()) }
    }

    throw new Error(`Unknown storage operation: ${op.op}`)
  }

  // ─── One-time values (RPC) ────────────────────────────────────────────
  //
  // Read a key and delete it in ONE call, answering the value to exactly one
  // caller. The `_auth_code` redemption at /callback used to get over one RPC
  // and delete over another, so N parallel redemptions of one code all read
  // it and all minted a session. As in consumeBudget below, the delete follows
  // the read with no other await between them, and the input gate holds every
  // other event until the read settles, so a second call sees the key gone.
  async takeOnce(input: { key: string }): Promise<{ value: unknown }> {
    const value = await this.ctx.storage.get(input.key)
    if (value === undefined) return { value: undefined }
    await this.ctx.storage.delete(input.key)
    return { value }
  }

  // ─── Refresh token rotation (RPC) ─────────────────────────────────────
  //
  // Retire a token and store its successor in ONE call (refresh-rotation.ts).
  async rotateRefreshToken<T extends { id: string; revoked: boolean }>(input: RotateRefreshTokenInput<T>): Promise<RotateRefreshTokenResult<T>> {
    return rotateRefreshToken({ get: (key) => this.ctx.storage.get(key), put: (entries) => this.ctx.storage.put(entries) }, input)
  }

  // ─── Fixed-window budgets (RPC) ───────────────────────────────────────
  //
  // Increment-and-check in ONE call. The route used to read the counter over
  // one RPC and write it back over another, so N parallel requests could all
  // read the same count and all pass (the magic-link code budget, id-ml S2).
  // Here the get and the put run inside a single invocation with no other
  // await between them: the Durable Object's input gate holds every other
  // event until the storage read settles, and the put follows synchronously
  // after it, so no second call can observe the pre-increment count (the same
  // pattern as claimHostRegistration below). The caller acts (asks WorkOS,
  // sends a mail) only when `allowed` is true, i.e. when the POST-increment
  // count is within budget.
  async consumeBudget(input: { key: string; max: number; windowMs: number }): Promise<{ allowed: boolean; count: number; retryAfterSec: number }> {
    const now = Date.now()
    const current = await this.ctx.storage.get<{ count: number; windowStartedAt: number }>(input.key)
    if (!current || typeof current.count !== 'number' || now - current.windowStartedAt >= input.windowMs) {
      await this.ctx.storage.put(input.key, { count: 1, windowStartedAt: now })
      return { allowed: 1 <= input.max, count: 1, retryAfterSec: 0 }
    }
    if (current.count >= input.max) {
      return { allowed: false, count: current.count, retryAfterSec: Math.max(1, Math.ceil((current.windowStartedAt + input.windowMs - now) / 1000)) }
    }
    const count = current.count + 1
    await this.ctx.storage.put(input.key, { count, windowStartedAt: current.windowStartedAt })
    return { allowed: true, count, retryAfterSec: 0 }
  }

  // ─── AAP Host Registration Claim (RPC) — ax-p18 ───────────────────────
  //
  // POST /agent/host/register (worker/routes/aap.ts) previously did a
  // check-existing-then-put against KV with NO atomicity: two concurrent
  // registrations of the SAME brand-new host_id (by two DIFFERENT tenants)
  // could both observe "not registered yet" and both write — last write
  // wins, silently handing the host_id to whichever request happened to
  // finish last. That is a race ONLY on a never-before-registered host_id;
  // an ALREADY-registered host_id is unaffected (that path is a hard 409,
  // decided by comparing to a value that's already durably stored).
  //
  // The fix: route the claim through a Durable Object instance DEDICATED to
  // this one host_id (the caller uses a shard key derived ONLY from
  // host_id — see aapHostClaimShardKey in worker/routes/aap.ts — never the
  // tenant, so both racing requests land on the SAME DO instance). Durable
  // Objects serialize access to a single instance via automatic input/output
  // gates around storage operations: as long as this method never calls
  // `allowConcurrency`, the runtime will not start a second invocation's
  // JS until the first invocation's storage.get/put has settled. That makes
  // the read-then-write below atomic with respect to ANY other concurrent
  // call naming the same host_id — the same pattern used elsewhere in this
  // codebase (e.g. a scheduler DO singleton) purely for cross-isolate
  // atomicity, not for its storage contents.
  async claimHostRegistration(input: { hostId: string; tenantId: string }): Promise<{ claimed: boolean }> {
    const key = `aap-host-claim:${input.hostId}`
    const existing = await this.ctx.storage.get<{ tenantId: string; claimedAt: number }>(key)
    if (existing && existing.tenantId !== input.tenantId) {
      // Someone else (a different tenant) already holds this host_id — either
      // a genuine prior registration, or the winner of a concurrent race.
      // Either way, this caller loses: the route MUST turn this into a 409.
      return { claimed: false }
    }
    // Absent (brand-new host_id — this call wins the race), or already
    // claimed by the SAME tenant (idempotent re-registration/update).
    await this.ctx.storage.put(key, { tenantId: input.tenantId, claimedAt: Date.now() })
    return { claimed: true }
  }

  // ─── Agents (RPC) ────────────────────────────────────────────────────

  async registerAgent(input: RegisterAgentInput): Promise<{ success: boolean; agent?: Agent; error?: string }> {
    const result = await this.agentService.register(input)
    if (!result.success) return { success: false, error: result.error.message }
    return { success: true, agent: result.data.agent }
  }

  async getAgent(id: string): Promise<Agent | null> {
    const result = await this.agentService.get(id)
    if (!result.success) return null
    return result.data
  }

  async listAgents(tenantId: string): Promise<AgentInfo[]> {
    return this.agentService.list(tenantId)
  }

  async getAgentByPublicKey(publicKey: string): Promise<Agent | null> {
    const result = await this.agentService.getByPublicKey(publicKey)
    if (!result.success) return null
    return result.data
  }

  async updateAgentStatus(id: string, status: AgentStatus, reason?: string): Promise<{ success: boolean; agent?: Agent; error?: string }> {
    const result = await this.agentService.updateStatus(id, { status, reason })
    if (!result.success) return { success: false, error: result.error.message }
    return { success: true, agent: result.data }
  }

  async revokeAgent(id: string, reason?: string): Promise<{ success: boolean; agent?: Agent; error?: string }> {
    const result = await this.agentService.revoke(id, reason)
    if (!result.success) return { success: false, error: result.error.message }
    return { success: true, agent: result.data }
  }

  async reactivateAgent(id: string): Promise<{ success: boolean; agent?: Agent; error?: string }> {
    const result = await this.agentService.reactivate(id)
    if (!result.success) return { success: false, error: result.error.message }
    return { success: true, agent: result.data }
  }

  async touchAgent(id: string): Promise<void> {
    await this.agentService.touch(id)
  }

  // ─── Audit Log (RPC) ────────────────────────────────────────────────

  async auditEvent(event: Omit<AuditEvent, 'timestamp'> & { timestamp?: string }): Promise<void> {
    await this.auditService.logFireAndForget(event)
  }

  async queryAuditLog(options: AuditQueryOptions): Promise<{ events: StoredAuditEvent[]; total: number; cursor?: string; hasMore: boolean }> {
    return this.auditService.query(options)
  }

  // ─── Held-credential facts (id-j0k, ADR 0016 C6) ─────────────────────
  // Per-principal facts on THIS identity's DO — never a dimension node.

  async putHeldCredential(
    fact: Omit<HeldCredentialFact, 'recordedAt'> & { recordedAt?: string },
  ): Promise<{ success: boolean; fact?: HeldCredentialFact; error?: string }> {
    const result = await this.credentialFacts.putFact(fact)
    if (result.success) {
      await this.auditService.logFireAndForget({
        event: 'credential.fact.recorded',
        actor: fact.principalId,
        metadata: { credentialType: fact.credentialType, ref: fact.ref },
      })
      return { success: true, fact: result.data }
    }
    return { success: false, error: result.error.message }
  }

  async getHeldCredential(principalId: string, credentialType: string, ref: string): Promise<HeldCredentialFact | null> {
    const result = await this.credentialFacts.getFact(principalId, credentialType, ref)
    return result.success ? result.data : null
  }

  async listHeldCredentials(principalId: string, credentialType?: string): Promise<HeldCredentialFact[]> {
    return this.credentialFacts.listFacts(principalId, credentialType ? { credentialType } : {})
  }

  async deleteHeldCredential(principalId: string, credentialType: string, ref: string): Promise<{ deleted: boolean }> {
    const result = await this.credentialFacts.deleteFact(principalId, credentialType, ref)
    return result.success ? result.data : { deleted: false }
  }

  /** Insert-only verification journal — never mutated, never a cached flag. */
  async recordCredentialVerification(event: CredentialVerificationEvent): Promise<void> {
    await this.credentialFacts.recordVerification(event)
  }

  async listCredentialVerifications(principalId: string, limit?: number): Promise<CredentialVerificationEvent[]> {
    return this.credentialFacts.listVerifications(principalId, limit !== undefined ? { limit } : {})
  }

  // ─── MCP Do (RPC) ──────────────────────────────────────────────────

  async mcpDo(params: {
    entity: string
    verb: string
    data: Record<string, unknown>
    identityId?: string
    tenantId?: string
    authLevel: number
    timestamp: number
  }): Promise<{ success: boolean; entity: string; verb: string; result?: Record<string, unknown>; events?: unknown[]; error?: string }> {
    if (params.authLevel < 1) {
      return { success: false, entity: params.entity, verb: params.verb, error: 'L1+ authentication required for entity operations' }
    }

    const entityId = params.data.id as string ?? crypto.randomUUID()
    // Per id-ax7 D3: tenant owns entity data. Sibling agents share the same
    // entity store. tenantId takes precedence; identityId is a back-compat
    // fallback for non-agent callers (humans/services with API keys).
    const owner = params.tenantId ?? params.identityId ?? 'global'
    const auditTenant = params.tenantId ?? (params.identityId && !params.identityId.startsWith('agent_') ? params.identityId : undefined)

    if (params.verb === 'create') {
      const record = {
        ...params.data,
        id: entityId,
        $type: params.entity,
        createdAt: params.timestamp,
        updatedAt: params.timestamp,
      }
      const putResult = await this.entityStore.put(owner, params.entity, entityId, record)
      if (!putResult.success) return { success: false, entity: params.entity, verb: params.verb, error: putResult.error.message }

      const eventKey = `event:${owner}:${crypto.randomUUID()}`
      await this.ctx.storage.put(eventKey, {
        type: `${params.entity}.${params.verb}ed`,
        entityType: params.entity,
        entityId,
        verb: params.verb,
        data: record,
        timestamp: params.timestamp,
      })

      await this.auditService.logFireAndForget({
        event: 'entity.create',
        actor: params.identityId,
        tenantId: auditTenant,
        target: entityId,
        metadata: { entity: params.entity, owner },
      })

      return {
        success: true,
        entity: params.entity,
        verb: params.verb,
        result: record,
        events: [
          { type: `${params.verb}ing`, entity: params.entity, verb: params.verb, timestamp: new Date(params.timestamp).toISOString() },
          { type: `${params.verb}ed`, entity: params.entity, verb: params.verb, timestamp: new Date(params.timestamp).toISOString() },
        ],
      }
    }

    if (params.verb === 'update') {
      const getResult = await this.entityStore.get(owner, params.entity, entityId)
      if (!getResult.success) {
        return { success: false, entity: params.entity, verb: params.verb, error: `${params.entity} not found: ${entityId}` }
      }
      const existing = getResult.data
      await this.entityStore.deleteIndexes(owner, params.entity, entityId, existing)
      const record = { ...existing, ...params.data, $type: params.entity, updatedAt: params.timestamp }
      const putResult = await this.entityStore.put(owner, params.entity, entityId, record)
      if (!putResult.success) return { success: false, entity: params.entity, verb: params.verb, error: putResult.error.message }

      await this.auditService.logFireAndForget({
        event: 'entity.update',
        actor: params.identityId,
        tenantId: auditTenant,
        target: entityId,
        metadata: { entity: params.entity, owner },
      })

      return {
        success: true,
        entity: params.entity,
        verb: params.verb,
        result: record,
        events: [
          { type: 'updating', entity: params.entity, verb: params.verb, timestamp: new Date(params.timestamp).toISOString() },
          { type: 'updated', entity: params.entity, verb: params.verb, timestamp: new Date(params.timestamp).toISOString() },
        ],
      }
    }

    if (params.verb === 'delete') {
      const deleteResult = await this.entityStore.delete(owner, params.entity, entityId)
      const deleted = deleteResult.success ? deleteResult.data.deleted : false

      await this.auditService.logFireAndForget({
        event: 'entity.delete',
        actor: params.identityId,
        tenantId: auditTenant,
        target: entityId,
        metadata: { entity: params.entity, owner, deleted },
      })

      return {
        success: true,
        entity: params.entity,
        verb: params.verb,
        result: { id: entityId, deleted },
        events: [
          { type: 'deleting', entity: params.entity, verb: params.verb, timestamp: new Date(params.timestamp).toISOString() },
          { type: 'deleted', entity: params.entity, verb: params.verb, timestamp: new Date(params.timestamp).toISOString() },
        ],
      }
    }

    if (params.verb === 'get') {
      const getResult = await this.entityStore.get(owner, params.entity, entityId)
      const existing = getResult.success ? getResult.data : null
      return {
        success: true,
        entity: params.entity,
        verb: params.verb,
        result: existing ?? { id: entityId },
      }
    }

    // Custom verbs (qualify, close, advance, etc.)
    const getResult = await this.entityStore.get(owner, params.entity, entityId)
    const existing = getResult.success ? getResult.data : null
    if (existing) {
      await this.entityStore.deleteIndexes(owner, params.entity, entityId, existing)
    }

    const record = { ...(existing ?? {}), ...params.data, id: entityId, $type: params.entity, updatedAt: params.timestamp }
    const putResult = await this.entityStore.put(owner, params.entity, entityId, record)
    if (!putResult.success) return { success: false, entity: params.entity, verb: params.verb, error: putResult.error.message }

    const eventKey = `event:${owner}:${crypto.randomUUID()}`
    await this.ctx.storage.put(eventKey, {
      type: `${params.entity}.${params.verb}ed`,
      entityType: params.entity,
      entityId,
      verb: params.verb,
      data: record,
      timestamp: params.timestamp,
    })

    await this.auditService.logFireAndForget({
      event: `entity.${params.verb}`,
      actor: params.identityId,
      tenantId: auditTenant,
      target: entityId,
      metadata: { entity: params.entity, owner },
    })

    return {
      success: true,
      entity: params.entity,
      verb: params.verb,
      result: record,
      events: [
        { type: `${params.verb}ing`, entity: params.entity, verb: params.verb, timestamp: new Date(params.timestamp).toISOString() },
        { type: `${params.verb}ed`, entity: params.entity, verb: params.verb, timestamp: new Date(params.timestamp).toISOString() },
      ],
    }
  }

  // ─── MCP Search (RPC) ────────────────────────────────────────────────

  async mcpSearch(params: {
    identityId: string
    query?: string
    type?: string
    filters?: Record<string, unknown>
    limit?: number
    offset?: number
  }): Promise<{ results: Array<{ type: string; id: string; data: Record<string, unknown>; score: number }>; total: number; limit: number; offset: number }> {
    const owner = params.identityId ?? 'global'
    const limit = Math.min(params.limit ?? 20, 100)
    const offset = params.offset ?? 0
    const query = params.query?.trim() ?? ''

    if (query || (params.type && (params.filters || query))) {
      // Text search path (with optional type/filters)
      const searchResult = await this.entityStore.search(owner, query, {
        type: params.type,
        filters: params.filters,
        limit,
        offset,
      })
      return { results: searchResult.results, total: searchResult.total, limit, offset }
    }

    // Filter-only path (no query text)
    if (params.type) {
      const queryResult = await this.entityStore.query(owner, params.type, { filters: params.filters, limit, offset })
      const results = queryResult.items.map((item) => ({
        type: params.type!,
        id: String(item.id ?? ''),
        data: item,
        score: 1,
      }))
      return { results, total: queryResult.total, limit, offset }
    }

    // No query, no type — return empty
    return { results: [], total: 0, limit, offset }
  }

  // ─── MCP Fetch (RPC) ─────────────────────────────────────────────────

  async mcpFetch(params: {
    identityId: string
    type: string
    id?: string
    filters?: Record<string, unknown>
    limit?: number
    offset?: number
  }): Promise<Record<string, unknown>> {
    const owner = params.identityId ?? 'global'

    if (params.id) {
      const result = await this.entityStore.get(owner, params.type, params.id)
      return { type: params.type, id: params.id, data: result.success ? result.data : null }
    }

    const limit = Math.min(params.limit ?? 20, 100)
    const offset = params.offset ?? 0
    const queryResult = await this.entityStore.query(owner, params.type, { filters: params.filters, limit, offset })

    return { type: params.type, items: queryResult.items, total: queryResult.total, limit, offset }
  }

  // ─── HTTP Handler (health check only) ─────────────────────────────────

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url)

    if (url.pathname === '/health') {
      return Response.json({
        status: 'ok',
        ns: this.ns,
        tagline: 'Humans. Agents. Identity.',
      })
    }

    return Response.json({ error: 'Not found', message: 'Use Workers RPC to call IdentityDO methods directly' }, { status: 404 })
  }

  // ─── WorkOS Widget Token Support ────────────────────────────────────

  async storeWorkOSRefreshToken(token: string): Promise<void> {
    await this.ctx.storage.put('workos:refresh_token', token)
  }

  async clearWorkOSRefreshToken(): Promise<void> {
    await this.ctx.storage.delete('workos:refresh_token')
    await this.ctx.storage.delete('workos:cached_access_token')
    await this.ctx.storage.delete('workos:cached_token_expiry')
    await this.ctx.storage.delete('workos:cached_token_org')
  }

  async refreshWorkOSToken(
    credentials: { clientId: string; apiKey: string },
    organizationId?: string,
  ): Promise<string> {
    // Check cache first
    const cachedToken = await this.ctx.storage.get<string>('workos:cached_access_token')
    const cachedExpiry = await this.ctx.storage.get<number>('workos:cached_token_expiry')
    const cachedOrg = await this.ctx.storage.get<string | undefined>('workos:cached_token_org')

    if (cachedToken && cachedExpiry && cachedExpiry > Date.now() + 30_000 && cachedOrg === organizationId) {
      return cachedToken
    }

    // Need to refresh
    const refreshToken = await this.ctx.storage.get<string>('workos:refresh_token')
    if (!refreshToken) {
      throw new Error('No WorkOS refresh token stored — user must re-authenticate')
    }

    try {
      const result = await refreshWorkOSAccessToken(
        credentials.clientId,
        credentials.apiKey,
        refreshToken,
        organizationId,
      )

      // Store rotated refresh token
      if (result.refresh_token) {
        await this.ctx.storage.put('workos:refresh_token', result.refresh_token)
      }

      // Cache access token
      const expiresIn = result.expires_in ?? 300
      await this.ctx.storage.put('workos:cached_access_token', result.access_token)
      await this.ctx.storage.put('workos:cached_token_expiry', Date.now() + expiresIn * 1000)
      await this.ctx.storage.put('workos:cached_token_org', organizationId)

      return result.access_token
    } catch (err) {
      // If refresh failed with 401 (token revoked/expired), clear stored tokens
      if (err instanceof Error && err.message.includes('401')) {
        await this.clearWorkOSRefreshToken()
      }
      throw err
    }
  }
}
