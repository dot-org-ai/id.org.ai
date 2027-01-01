/**
 * Loaded into every CLI under test, before its own code (NODE_OPTIONS=--import).
 *
 * The published clients name https://id.org.ai in their code, and the older ones
 * ignore ID_ORG_AI_URL when refreshing. So that the real code runs unpatched,
 * this sends that one origin to the local issuer, records the calls, and refuses
 * every other host. It also refuses to start unless HOME is the test's own.
 */
import { appendFileSync, realpathSync } from 'node:fs'
import { Socket } from 'node:net'
import { homedir } from 'node:os'
import { connectToOneAddress, freshConnections } from './connections.mjs'

const { TEST_ISSUER, TEST_HOME, TEST_CALLS } = process.env
if (!TEST_ISSUER || !TEST_HOME || realpathSync(homedir()) !== realpathSync(TEST_HOME)) {
  console.error('client test: refusing to run a client outside its temporary HOME')
  process.exit(97)
}

// Stop with the test run, however that ends, so nothing writes to its temp folder afterwards.
const parent = process.ppid
setInterval(() => process.ppid !== parent && process.exit(98), 100).unref()

const LOOPBACK = new Set(['localhost', '127.0.0.1', '::1', '[::1]'])

// Below every HTTP library: no connection leaves this machine.
const connect = Socket.prototype.connect
Socket.prototype.connect = function (...args) {
  const first = Array.isArray(args[0]) ? args[0][0] : args[0]
  const host = typeof first === 'object' && first !== null ? (first.path ? undefined : (first.host ?? 'localhost')) : typeof args[1] === 'string' ? args[1] : 'localhost'
  if (host !== undefined && !LOOPBACK.has(host)) throw new Error(`client test: connection refused: ${host}`)
  return connect.apply(this, args)
}

connectToOneAddress()

/** Why a request got no answer: the codes of the network error, one per address tried. */
const reason = (err) => [err.cause?.code ?? err.code ?? String(err), ...(err.cause?.errors ?? []).map((e) => `${e.code} ${e.address}`)].join(', ')

const realFetch = freshConnections(globalThis.fetch)
globalThis.fetch = async (input, init) => {
  const request = new Request(input, init)
  const url = new URL(request.url)
  const target = url.origin === 'https://id.org.ai' ? new URL(url.pathname + url.search, TEST_ISSUER) : url
  const body = request.method === 'GET' ? undefined : await request.clone().text()
  const log = (outcome) => appendFileSync(TEST_CALLS, `${JSON.stringify({ method: request.method, path: url.pathname, body: Object.fromEntries(new URLSearchParams(body ?? '')), ...outcome })}\n`)
  try {
    const response = await realFetch(target, { method: request.method, headers: request.headers, body, redirect: request.redirect })
    log({ status: response.status })
    return response
  } catch (err) {
    log({ error: reason(err) })
    throw err
  }
}
