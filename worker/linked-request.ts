// A Request is context, not proof of origin by itself. Only trusted edge
// Workers may bind these entrypoints. Never accept a serialized substitute,
// forwarded host headers, a client-supplied return origin or a bearer token.
const dns = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/
export function linkedURL(request: Request) {
  if (!(request instanceof Request) || request.headers.has('authorization')) return null
  const url = new URL(request.url)
  if (url.protocol !== 'https:' || url.username || url.password || url.port ||
      url.href.includes('#') || !dns.test(url.hostname) || request.headers.get('host') !== url.hostname) return null
  return url
}

export function linkedCookie(request: Request, name: string) {
  const pairs = request.headers.get('cookie')?.split(';').map(pair => pair.trim()) ?? []
  if (name === '__Host-auth' && pairs.some(pair => /^auth(?:[.\s=]|$)/.test(pair))) return ''
  const cookies = pairs
    .filter(pair => pair === name || pair.startsWith(name + '=') || pair.startsWith(name + '.') ||
      pair.startsWith(name + ' ') || pair.startsWith(name + '\t'))
  return cookies.length === 1 && cookies[0]!.startsWith(name + '=') ? cookies[0]!.slice(name.length + 1) : ''
}
