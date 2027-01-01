/**
 * Another Worker in the same account, bound to the `oauth` Worker twice, as
 * Workers that leave sign-in to it are:
 *
 *   "services": [
 *     { "binding": "OAUTH", "service": "oauth", "entrypoint": "AuthService" },
 *     { "binding": "AUTH_HTTP", "service": "oauth" }
 *   ]
 *
 * It reports what a caller of each binding gets.
 */
export default {
  async fetch(request, env) {
    const url = new URL(request.url)
    if (url.pathname === '/__consumer/authenticate') {
      const { args } = await request.json()
      try {
        return Response.json({ answer: await env.OAUTH.authenticate(...args) })
      } catch (err) {
        return Response.json({ threw: String(err) })
      }
    }
    // Anything else is proxied as it came, under the host the visitor used.
    const host = request.headers.get('x-visited-host')
    const headers = new Headers(request.headers)
    headers.delete('x-visited-host')
    const target = host ? `https://${host}${url.pathname}${url.search}` : request.url
    return env.AUTH_HTTP.fetch(new Request(target, { method: request.method, headers, body: request.body, redirect: 'manual' }))
  },
}
