/**
 * H4 (security review 2026-10): the session cookie was scoped to whole parent
 * domains, so `Domain=.svc.st` on acme.svc.st handed the bearer to every other
 * tenant of that zone.
 *
 * Now a host on a zone whose subdomains belong to different owners gets a
 * host-only cookie, and a sign-in there clears the copy an earlier release
 * left on the parent domain.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest'
import { SELF, fetchMock } from 'cloudflare:test'
import { getRootDomain } from '../worker/utils/cookies'

const BASE = 'https://id.org.ai'
const WORKOS = 'https://api.workos.com'

function setCookieLines(res: Response): string[] {
  return res.headers.getSetCookie()
}

let seq = 0
function mockWorkOSAuthenticate(orgId: string): string {
  const id = `user_01H4COOKIESCOPE${++seq}`
  fetchMock
    .get(WORKOS)
    .intercept({ method: 'POST', path: '/user_management/authenticate' })
    .reply(
      200,
      JSON.stringify({
        access_token: 'at_opaque_workos',
        user: { id, email: `${id.toLowerCase()}@example.com`, first_name: 'Ada', last_name: 'Lovelace' },
        organization_id: orgId,
        authentication_method: 'GitHubOAuth',
      }),
      { headers: { 'content-type': 'application/json' } },
    )
  return id
}

beforeAll(() => {
  fetchMock.activate()
  fetchMock.disableNetConnect()
  fetchMock.get(WORKOS).intercept({ path: /^\/user_management\/users\// }).reply(500, '').persist()
  fetchMock.get(WORKOS).intercept({ path: /^\/organizations\// }).reply(500, '').persist()
})

afterAll(() => {
  fetchMock.deactivate()
})

describe('the session cookie is not shared with tenant hosts', () => {
  it('hosts on shared base zones and multi-tenant platform zones get a host-only cookie', () => {
    expect(getRootDomain('acme.svc.st')).toBeNull()
    expect(getRootDomain('svc.st')).toBeNull()
    expect(getRootDomain('api.sb')).toBeNull()
    expect(getRootDomain('acme.api.sb')).toBeNull()
    expect(getRootDomain('acme.hq.com.ai')).toBeNull()
    expect(getRootDomain('foo.workers.do')).toBeNull()
    expect(getRootDomain('dotdo.workers.dev')).toBeNull()
    // workers.dev is a public suffix: one account's scripts share its subdomain, as browsers already enforce.
    expect(getRootDomain('preview.dotdo.workers.dev')).toBe('.dotdo.workers.dev')
    // A Startup's own subdomains still share its cookie, never its neighbours'.
    expect(getRootDomain('auth.acme.svc.st')).toBe('.acme.svc.st')
  })

  it('estate apexes keep their shared cookie (auth.<apex> to apex)', () => {
    expect(getRootDomain('auth.headless.ly')).toBe('.headless.ly')
    expect(getRootDomain('auth.startups.new')).toBe('.startups.new')
    expect(getRootDomain('oauth.do')).toBe('.oauth.do')
    expect(getRootDomain('id.org.ai')).toBeNull()
    expect(getRootDomain('auth.org.ai')).toBeNull()
  })

  it('a sign-in completed on a tenant host sets a host-only cookie and clears the old parent-domain one', async () => {
    const origin = 'https://acme.svc.st'
    const login = await SELF.fetch(`${origin}/login?provider=GitHubOAuth&continue=%2Fapp`, { redirect: 'manual' })
    expect(login.status).toBe(302)
    const state = new URL(login.headers.get('location')!).searchParams.get('state')!
    mockWorkOSAuthenticate('org_01H4TENANT')
    const cb = await SELF.fetch(`${BASE}/api/callback?code=wos_code&state=${encodeURIComponent(state)}`, { redirect: 'manual' })
    const bounce = new URL(cb.headers.get('location')!)
    expect(bounce.origin).toBe(origin)
    const redeem = await SELF.fetch(`${origin}/callback?_auth_code=${bounce.searchParams.get('_auth_code')}`, { redirect: 'manual' })
    expect(redeem.status).toBe(302)
    const lines = setCookieLines(redeem)
    const set = lines.find((l) => /^auth=[^;]+;/.test(l) && !/Max-Age=0/.test(l))!
    expect(set).toBeTruthy()
    expect(set).not.toMatch(/Domain=/i)
    expect(lines.some((l) => l.startsWith('auth=;') && /Domain=\.svc\.st/.test(l) && /Max-Age=0/.test(l))).toBe(true)
  })
})
