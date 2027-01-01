/**
 * POST /api/claim: a GitHub Actions run proves who pushed, and the identity
 * gets that person as its owner. The rules are those of `src/sdk/claim/policy`.
 * Only the verified GitHub token says who and where; the body names the claim
 * token and nothing else.
 */
import * as jose from 'jose'
import { isClaimEvent, missingGitHubOIDCClaims, parseGitHubOIDC } from '../../src/sdk/claim/policy'
import { envName, identityIn, sha256 } from './codec'
import type { ClaimResult, Env } from './types'

const GITHUB = 'https://token.actions.githubusercontent.com'
const githubKeys = jose.createRemoteJWKSet(new URL(`${GITHUB}/.well-known/jwks`))

const STATUS = { unknown: 404, frozen: 403, expired: 410, already_claimed: 409, other_repository: 403 } as const

const refuse = (status: number, reason: string) => Response.json({ ok: false, reason }, { status })

/** `keys` is a parameter for tests. The Worker never passes it. */
export async function handleClaim(request: Request, env: Env, keys: jose.JWTVerifyGetKey = githubKeys): Promise<Response> {
  const bearer = /^Bearer (\S+)$/i.exec(request.headers.get('authorization') ?? '')?.[1]
  if (!bearer) return refuse(401, 'github_token_required')
  if (!env.ISSUER) throw new Error('ISSUER is not set')

  let payload: jose.JWTPayload
  try {
    ;({ payload } = await jose.jwtVerify(bearer, keys, { issuer: GITHUB, audience: env.ISSUER, algorithms: ['RS256'], requiredClaims: ['exp'] }))
  } catch (err) {
    // A bad token is the caller's fault. Failing to fetch GitHub's keys is not.
    const token = err instanceof jose.errors.JOSEError && !['ERR_JOSE_GENERIC', 'ERR_JWKS_TIMEOUT', 'ERR_JWKS_INVALID'].includes(err.code)
    return token ? refuse(401, 'github_token_invalid') : refuse(503, 'github_keys_unavailable')
  }

  const github = parseGitHubOIDC(payload)
  if (missingGitHubOIDCClaims(github).length > 0) return refuse(401, 'github_token_incomplete')
  if (!isClaimEvent(github.eventName)) return refuse(403, 'event_not_allowed')
  // An owner is a person. GitHub reserves this suffix for Apps, which many people share.
  if (github.githubUsername.endsWith('[bot]')) return refuse(403, 'person_required')

  const body = (await request.json().catch(() => null)) as { claimToken?: unknown } | null
  const id = identityIn('clm', envName(env), body?.claimToken)
  if (!id) return refuse(400, 'claim_token_invalid')

  const result: ClaimResult = await env.IDENTITIES.getByName(id).claim(await sha256(body!.claimToken as string), github)
  if (!result.ok) return refuse(STATUS[result.reason], result.reason)
  // If this fails the run fails, and running it again finishes the job.
  if (result.status === 'claimed') await env.GATE.getByName('gate').release(id)
  return Response.json(result)
}
