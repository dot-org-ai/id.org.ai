/**
 * Refresh token rotation, as one step.
 *
 * Two processes sharing a sign-in refresh at the same expiry, and a client
 * whose answer was lost asks again. Both repeat a token that has just been
 * rotated. For REFRESH_GRACE_MS such a repeat gets the same successor, at most
 * MAX_REPEATS times; after that time it is a replay, and the provider ends the
 * sign-in. Introspection agrees with the token endpoint meanwhile.
 */

/**
 * How long after its first rotation a refresh token may be repeated. Never
 * extended. A server that gives up on an answer after 8 s and tries again 15 s
 * later comes back 23 s after the rotation.
 */
export const REFRESH_GRACE_MS = 30_000
/** How many repeats one rotation answers. */
export const MAX_REPEATS = 10

/** Kept on a rotated token's record. Older builds ignore it and see only `revoked`. */
export interface Rotation {
  at: number
  /** The successor's id. Served only within the grace. */
  to: string
  /** What the rotating request asked for; a repeat must ask for the same. */
  request: string
  /** Repeats so far, one past MAX_REPEATS at most. */
  repeats?: number
}

interface Rotatable {
  id: string
  revoked: boolean
  rotated?: Rotation
}

export interface RotateRefreshTokenInput<T extends Rotatable = Rotatable> {
  id: string
  request: string
  successor: T
  /** Written with the successor: its revocation indexes. */
  index: Record<string, unknown>
}

export type RotateRefreshTokenResult<T extends Rotatable = Rotatable> =
  | { outcome: 'rotated' }
  /** An exact repeat within the grace: the successor already stored. */
  | { outcome: 'repeated'; successor: T; afterMs: number; repeats: number }
  /** An exact repeat within the grace, past MAX_REPEATS. The sign-in goes on. */
  | { outcome: 'refused'; afterMs: number; repeats: number; first: boolean }
  /** Spent: the sign-in must end. */
  | { outcome: 'replayed' }
  /** An older build is rotating this token, or stopped half way. */
  | { outcome: 'claimed' }

/**
 * Whether the grace may still be open. For a Worker, whose clock can be a
 * little behind the Durable Object's that stamped `at`; only
 * `rotateRefreshToken` there decides, and it gives none to a negative age.
 */
export function mayBeWithinGrace(rotation: Rotation | undefined): boolean {
  return rotation !== undefined && Date.now() - rotation.at <= REFRESH_GRACE_MS
}

/** The scopes a refresh asks for, whatever their order or repetition. None (or an empty parameter): the grant's. */
export function requestedScopes(scope: string | undefined, granted: string[]): string[] {
  const asked = scope?.split(/\s+/).filter(Boolean) ?? []
  return [...new Set(asked.length ? asked : granted)].sort()
}

/**
 * Retire a refresh token and store its successor in a single write, or answer
 * the successor it already has. Atomic when run inside the Durable Object:
 * its input gate holds other calls while a read is pending, and the one
 * `put` stores every entry or none.
 */
export async function rotateRefreshToken<T extends Rotatable>(
  storage: { get(key: string): Promise<unknown>; put(entries: Record<string, unknown>): Promise<void> },
  { id, request, successor, index }: RotateRefreshTokenInput<T>,
): Promise<RotateRefreshTokenResult<T>> {
  const token = (await storage.get(`refresh:${id}`)) as T | undefined
  if (!token) return { outcome: 'replayed' }
  const now = Date.now()
  if (token.revoked) {
    const { rotated } = token
    const afterMs = now - (rotated?.at ?? 0)
    if (!rotated || afterMs < 0 || afterMs > REFRESH_GRACE_MS || rotated.request !== request) return { outcome: 'replayed' }
    const next = (await storage.get(`refresh:${rotated.to}`)) as T | undefined
    if (!next || next.revoked) return { outcome: 'replayed' }
    const before = rotated.repeats ?? 0
    const repeats = Math.min(before + 1, MAX_REPEATS + 1)
    if (repeats > before) await storage.put({ [`refresh:${id}`]: { ...token, rotated: { ...rotated, repeats } } })
    return repeats > MAX_REPEATS ? { outcome: 'refused', afterMs, repeats, first: repeats > before } : { outcome: 'repeated', successor: next, afterMs, repeats }
  }
  // The claim older builds make before they rotate (IdentityDO.consumeBudget):
  // honoured and left for them, so both can run during a deploy or a rollback.
  const claimKey = `rt-rotation:${id}`
  if (await storage.get(claimKey)) return { outcome: 'claimed' }
  await storage.put({
    [`refresh:${successor.id}`]: successor,
    ...index,
    [claimKey]: { count: 1, windowStartedAt: now },
    [`refresh:${id}`]: { ...token, revoked: true, rotated: { at: now, to: successor.id, request } },
  })
  return { outcome: 'rotated' }
}
