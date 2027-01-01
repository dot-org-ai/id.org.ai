/** Stop using a token this long before it expires. Below the 30s at which /api/widget-token stops serving its cached one. */
const EXPIRY_MARGIN_MS = 20_000
/** Lifetime assumed for a token whose expiry can't be read. */
const FALLBACK_FRESH_MS = 4 * 60 * 1000
export const MIN_REFRESH_MS = 5_000
export const ERROR_REFRESH_MS = 60_000

/** How many ms after `since` the token is still safe to use; 0 when it is already (nearly) expired. */
export function tokenFreshFor(token: string | undefined, since: number): number {
  if (!token) return 0
  const exp = expiryOf(token)
  return exp === null ? FALLBACK_FRESH_MS : Math.max(0, exp - EXPIRY_MARGIN_MS - since)
}

/** The JWT's `exp` in ms, or null when the token is not a JWT with one. */
function expiryOf(token: string): number | null {
  try {
    const payload = JSON.parse(atob(token.split('.')[1]!.replace(/-/g, '+').replace(/_/g, '/')))
    return typeof payload.exp === 'number' ? payload.exp * 1000 : null
  } catch {
    return null
  }
}
