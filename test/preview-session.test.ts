import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { createExecutionContext, env, fetchMock } from 'cloudflare:test'
import { AuthService, StaffAuthService } from '../worker/index'
import { buildAuthCookieHeaders } from '../worker/utils/cookies'
import { getSigningKeyManager } from '../worker/middleware/tenant'
import { mintSessionJwt, revokeSessionJwt } from '../worker/utils/session'
import type { Env } from '../worker/types'
import { CANONICAL_AUTH_ORIGIN } from '../src/sdk/auth'

const bindings = env as unknown as Env
const service = (e = bindings) => new StaffAuthService(createExecutionContext(), e)
const host = 'staff.hq.sb'
const origin = 'https://' + host
const path = '/__platform/test/hello'
const sub = 'user_test_staff'
const request = (token: string, fields: Record<string,string> = {}, url = origin + path) =>
  new Request(url, { redirect: 'manual', headers: { host: new URL(url).host, cookie:'auth=' + token,
    'sec-fetch-site':'same-origin', 'sec-fetch-mode':'same-origin', 'sec-fetch-dest':'empty', ...fields } })

describe('StaffAuthService on a restricted binding', () => {
  beforeAll(async () => { fetchMock.activate(); fetchMock.disableNetConnect(); await getSigningKeyManager(bindings).getJWKS() })
  afterAll(() => fetchMock.deactivate())
  it('checks the current browser record and emits only an origin-specific digest plus expiry', async () => {
    const jwt = await mintSessionJwt(bindings, { sub, roles:['owner'], email:'test@example.com' })
    const worker = service()
    expect('verifyPreviewSession' in AuthService.prototype).toBe(false)
    for(const method of ['fetch','verifyToken','sendMagicLink','authenticate','exchangeToken','invalidate'])
      expect(method in worker).toBe(false)
    const proof = await worker.verifyPreviewSession(request(jwt))
    expect(proof).toEqual({ subject:expect.stringMatching(/^staff:[0-9a-f]{64}$/), validUntil:expect.any(Number) })
    expect(proof!.validUntil).toBeGreaterThan(Date.now())
    expect(await worker.verifyPreviewSession(request(jwt, {}, 'https://shared.example' + path))).toBeNull()
    const other = await worker.verifyPreviewSession(request(jwt, {}, 'https://staff.io.sb' + path))
    expect(other).not.toBeNull()
    expect(other?.subject).not.toBe(proof!.subject)
    await revokeSessionJwt(bindings, jwt)
    expect(await worker.verifyPreviewSession(request(jwt))).toBeNull()
  })

  it('accepts only the canonical chunk set and refuses cross-site or ambiguous input', async () => {
    const jwt = await mintSessionJwt(bindings, { sub, name:'a'.repeat(4300) })
    const chunks = buildAuthCookieHeaders(jwt, { secure:true, domain:null, maxAge:60 }).map(line => line.split(';')[0]!)
    const cookie = chunks.join('; ')
    const worker = service()
    expect(chunks.length).toBeGreaterThan(2)
    expect(await worker.verifyPreviewSession(request(jwt, {cookie}))).not.toBeNull()
    for (const extra of [{cookie:'auth=' + jwt}, {cookie:cookie + '; ' + chunks[0]}, {cookie:cookie + '; auth=x'},
      {cookie:cookie + '; __Host-auth=other'}, {cookie:chunks.slice(0,-1).join('; ')},
      {cookie,authorization:'Bearer bad'}, {cookie,origin:'https://other.example'},
      {cookie,'sec-fetch-site':'cross-site'}, {cookie,host:'other.example'}, {cookie,'x-preview-user':'admin'},
      {cookie,'x-forwarded-host':'other.example'}, {cookie,referer:'https://other.example/'}
    ]) expect(await worker.verifyPreviewSession(request(jwt,extra))).toBeNull()
    for (const url of [origin + path + '?return=1', origin + '/login', 'http://' + host + path])
      expect(await worker.verifyPreviewSession(request(jwt, {cookie}, url))).toBeNull()
  })

  it('rejects missing, revoked, legacy and non-session tokens, even with a privileged role', async () => {
    const worker = service()
    const sign = (audience?:string) => getSigningKeyManager(bindings).sign({sub,roles:['superadmin']},
      {issuer:CANONICAL_AUTH_ORIGIN,audience,expiresIn:300})
    for (const token of ['', 'ses_bad', 'a.b.c', await sign(), await sign('client_test')])
      expect(await worker.verifyPreviewSession(request(token))).toBeNull()
  })

  it('never bootstraps keys or calls a write method on an unconfigured binding', async () => {
    const seen: string[] = []
    const identity = { idFromName: (name:string) => name, get: () => ({
      oauthStorageOp(op:{op:string}) { seen.push(op.op); return {} }
    }) }
    const worker = service({ IDENTITY:identity } as unknown as Env)
    expect(await worker.verifyPreviewSession(request('a.b.c'))).toBeNull()
    expect(seen).toEqual(['get'])
  })
})
