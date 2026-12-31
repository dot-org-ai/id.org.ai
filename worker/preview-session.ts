// StaffAuthService only. A proof of an existing session is neither an operator
// role nor a preview lease. Never pass the proof, cookie or request to Test.
import { decodeJwt } from 'jose'
import { ID_ORG_AI_SESSION_AUDIENCE } from '../src/sdk/auth/token-class'
import { SigningKeyManager } from '../src/sdk/jwt/signing'
import { getStubForIdentity } from './middleware/tenant'
import { verifyIdentityTokenWithEnv } from './routes/auth-verify'
import { buildAuthCookieHeaders, getRootDomain, parseCookieValue } from './utils/cookies'
import type { Env } from './types'

type PreviewSession = { subject: string; validUntil: number }

function credential(request: Request, env: Env): string | null {
  if (!(request instanceof Request) || request.method !== 'GET' || request.body || request.redirect !== 'manual') return null
  const url = new URL(request.url)
  const h = request.headers
  // The legacy credential is a bearer. Never enable this additional path
  // where the issuer normally shares the session across sibling hosts.
  if (!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(url.hostname) ||
      getRootDomain(url.hostname, env.SESSION_COOKIE_SHARED_ZONES) !== null ||
      url.href !== 'https://' + url.hostname + url.pathname ||
      !/^\/__platform\/test\/[a-z0-9][a-z0-9-]{0,47}$/.test(url.pathname) ||
      h.get('host') !== url.hostname || h.get('sec-fetch-site') !== 'same-origin' ||
      h.get('sec-fetch-mode') !== 'same-origin' || h.get('sec-fetch-dest') !== 'empty' ||
      (h.has('origin') && h.get('origin') !== url.origin) ||
      (h.has('referer') && new URL(h.get('referer')!).origin !== url.origin)) return null
  for (const name of h.keys()) {
    if (/auth|^x-(?:platform|preview|original|rewrite|forwarded-host|http-method|host|user)|^cf-access|^forwarded$|^upgrade$|^range$/i.test(name)) return null
  }
  const cookie = h.get('cookie')
  if (!cookie || cookie.length > 16384 || cookie.includes(',')) return null
  const parts = cookie.split(/;\s*/).filter(x => /^(?:auth|__Host-auth|wos-session)(?:[.=]|$)/i.test(x))
  const token = parseCookieValue(cookie, 'auth')
  if (!token || !/^[\w-]+\.[\w-]+\.[\w-]+$/.test(token)) return null
  // Compare against the unique wire encoding, including the issuer's count marker.
  const canonical = buildAuthCookieHeaders(token, { secure: true, domain: null, maxAge: 0 }).map(x => x.split(';')[0])
  return JSON.stringify(parts.sort()) === JSON.stringify(canonical.sort()) ? token : null
}

async function existingKeys(env: Env) {
  // A new read on every verification observes key withdrawal. Refuse a
  // missing set before SigningKeyManager's ordinary bootstrap can run.
  return new SigningKeyManager(async op => {
    if (op.op !== 'get') throw Error('Read only')
    const result = await getStubForIdentity(env, 'oauth').oauthStorageOp(op)
    if (!Array.isArray(result.value) || !result.value.length) throw Error('No signing keys')
    return result
  }).getJWKS()
}

export async function previewSession(request: Request, env: Env): Promise<PreviewSession | null> {
  try {
    const token = credential(request, env)
    if (!token) return null
    const verified = await verifyIdentityTokenWithEnv(token, env, existingKeys)
    if (!verified.valid) return null
    // Only modern sessions backed by the issuer's own live browser record.
    const { sub, sid, aud, iat, exp } = decodeJwt(token)
    if (aud !== ID_ORG_AI_SESSION_AUDIENCE || typeof sid !== 'string' || !/^bs_[0-9a-f]{48}$/.test(sid) ||
        typeof sub !== 'string' || !/^[a-zA-Z0-9_:-]{1,128}$/.test(sub) ||
        typeof iat !== 'number' || !Number.isSafeInteger(iat) || iat * 1000 > Date.now() ||
        typeof exp !== 'number' || !Number.isSafeInteger(exp) || !Number.isSafeInteger(exp * 1000)) return null
    const scoped = JSON.stringify(['id.org.ai/preview/v1', new URL(request.url).origin, sub])
    const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(scoped))
    const subject = 'staff:' + Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2, '0')).join('')
    return exp * 1000 > Date.now() ? { subject, validUntil: exp * 1000 } : null
  } catch {
    return null
  }
}
