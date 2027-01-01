/**
 * Refresh token rotation, as one step.
 *
 * Two processes sharing a sign-in refresh at the same expiry, and a client
 * whose answer was lost asks again. Both repeat a token that has just been
 * rotated. For REFRESH_GRACE_MS such a repeat gets the same successor; after
 * that it is a replay, and the provider ends the sign-in.
 */

/** How long after its first rotation a refresh token may be repeated. Never extended. */
export const REFRESH_GRACE_MS = 10_000

/** Kept on a rotated token's record. Older builds ignore it and see only `revoked`. */
export interface Rotation {
  at: number
  /** The successor's id. Served only within the grace. */
  to: string
  /** What the rotating request asked for; a repeat must ask for the same. */
  request: string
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
  | { outcome: 'repeated'; successor: T; afterMs: number }
  /** Spent: the sign-in must end. */
  | { outcome: 'replayed' }
  /** An older build is rotating this token, or stopped half way. */
  | { outcome: 'claimed' }

export function isWithinGrace(rotation: Rotation | undefined, now = Date.now()): rotation is Rotation {
  return rotation !== undefined && now - rotation.at <= REFRESH_GRACE_MS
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
    if (!isWithinGrace(token.rotated, now) || token.rotated.request !== request) return { outcome: 'replayed' }
    const next = (await storage.get(`refresh:${token.rotated.to}`)) as T | undefined
    return next && !next.revoked ? { outcome: 'repeated', successor: next, afterMs: now - token.rotated.at } : { outcome: 'replayed' }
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
