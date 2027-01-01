/**
 * The local issuer's only way out. Imported before the worker, so the worker's
 * own code, unmodified, runs with the internet replaced:
 *
 *   - loopback (the WorkOS stub) passes;
 *   - the test clients' Client ID Metadata Documents are answered here, because
 *     the worker rightly refuses to fetch one from a loopback address;
 *   - anything else is refused, so a test can never reach a deployed host.
 */
import { CIMD_CLIENT } from './fixtures'

const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]'])
const realFetch = globalThis.fetch

globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
  const url = new URL(typeof input === 'string' || input instanceof URL ? input : input.url)
  if (LOOPBACK.has(url.hostname)) return realFetch(input, init)
  if (url.href === CIMD_CLIENT.client_id) {
    return new Response(JSON.stringify(CIMD_CLIENT), { headers: { 'content-type': 'application/json', 'cache-control': 'max-age=300' } })
  }
  throw new Error(`test issuer: outbound request refused: ${url.origin}`)
}) as typeof fetch
