/** Key and token formats, hashing and input checks. Nothing here touches storage. */

const HEX_ID = /^[0-9a-f]{32}$/
export const CLAIM_WINDOW_MS = 30 * 24 * 60 * 60 * 1000

export function randomHex(bytes: number): string {
  return hex(crypto.getRandomValues(new Uint8Array(bytes)))
}

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
}

export async function sha256(text: string): Promise<string> {
  return hex(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))))
}

/** Constant-time comparison of two SHA-256 hashes in hex. */
export function sameHash(a: string, b: string): boolean {
  const [x, y] = [new TextEncoder().encode(a), new TextEncoder().encode(b)]
  return x.byteLength === y.byteLength && crypto.subtle.timingSafeEqual(x, y)
}

/** `ENV` has no default: a deployment that does not say what it is does not run. */
export function envName(env: { ENV: string }): string {
  if (!/^[a-z]{2,16}$/.test(env.ENV ?? '')) throw new Error('ENV is not set')
  return env.ENV
}

/**
 * `ida_<env>_<identity id>_<secret>` for keys, `clm_<env>_…` for claim tokens.
 * The identity id routes the check to its object without a lookup. A key does not
 * begin like any other id.org.ai credential (ses_, oai_, hly_sk_, sk_, clm_). A
 * claim token shares `clm_`, and the environment after it tells the two apart.
 */
export function mint(kind: 'ida' | 'clm', env: string, identityId: string): string {
  return `${kind}_${env}_${identityId}_${randomHex(32)}`
}

/** The identity id inside a well-formed key or claim token of this deployment, or null. */
export function identityIn(kind: 'ida' | 'clm', env: string, value: unknown): string | null {
  if (typeof value !== 'string' || value.length > 160) return null
  const [k, e, id, secret, ...rest] = value.split('_')
  return k === kind && e === env && HEX_ID.test(id) && /^[0-9a-f]{64}$/.test(secret ?? '') && rest.length === 0 ? id : null
}

export function isIdentityId(value: unknown): value is string {
  return typeof value === 'string' && HEX_ID.test(value)
}

export function isText(value: unknown, max = 200): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= max
}

export function isStartup(value: unknown): value is string {
  if (!isText(value, 512) || /\s/.test(value)) return false
  try {
    return ['https:', 'http:'].includes(new URL(value).protocol)
  } catch {
    return false
  }
}

/** How long an unclaimed key may work: a whole number of seconds, at most the claim window. */
export function isLife(value: unknown): value is number {
  return Number.isInteger(value) && (value as number) > 0 && (value as number) * 1000 <= CLAIM_WINDOW_MS
}

/** The /48 around a /64 from `ipBucket`: one site, whose owner has 65,536 of those. Null for IPv4. */
export function ipv6Site(bucket: string): string | null {
  return bucket.endsWith('::/64') ? `${bucket.split(':').slice(0, 3).join(':')}::/48` : null
}

/** The address a limit counts: an IPv4 address, or the /64 an IPv6 address is in. Null if it is neither. */
export function ipBucket(ip: unknown): string | null {
  if (!isText(ip, 45)) return null
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) {
    const parts = ip.split('.').map(Number)
    return parts.every((n) => n <= 255) ? parts.join('.') : null
  }
  if (!/^[0-9a-f:.]+$/i.test(ip) || !ip.includes(':')) return null
  let host: string
  try {
    host = new URL(`http://[${ip}]`).hostname.slice(1, -1) // canonical, lower case, no dotted tail
  } catch {
    return null
  }
  const [head, tail] = host.split('::')
  const left = head ? head.split(':') : []
  const right = tail ? tail.split(':') : []
  const groups = tail === undefined ? left : [...left, ...Array(8 - left.length - right.length).fill('0'), ...right]
  const n = groups.map((g) => parseInt(g, 16))
  // ::ffff:a.b.c.d is an IPv4 address, not one shared /64.
  if (n.slice(0, 5).every((g) => g === 0) && n[5] === 0xffff) return [n[6] >> 8, n[6] & 255, n[7] >> 8, n[7] & 255].join('.')
  return `${n.slice(0, 4).map((g) => g.toString(16)).join(':')}::/64`
}
