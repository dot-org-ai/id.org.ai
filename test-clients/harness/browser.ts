/**
 * The person's browser: a cookie jar that follows redirects on the issuer and
 * the WorkOS stub, submits the pages' own forms, and stops, without requesting
 * it, at the first redirect to anywhere else (the client's callback).
 */
import { inject } from 'vitest'

export interface Form {
  action: string
  fields: URLSearchParams
}

const decode = (s: string) =>
  s
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&#x([0-9a-f]+);/gi, (_, h: string) => String.fromCodePoint(parseInt(h, 16)))
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&')

const attr = (tag: string, name: string) => {
  const m = tag.match(new RegExp(`\\s${name}="([^"]*)"`))
  return m ? decode(m[1]!) : undefined
}

/** What a failed page says, short enough for a test report. */
export const titleOf = (html: string) => html.match(/<title>([^<]*)/)?.[1] ?? html.slice(0, 300)

/** The page's first POST form, with its hidden fields as rendered. */
export function readForm(html: string): Form {
  const form = html.match(/<form\b[^>]*method="post"[^>]*>[\s\S]*?<\/form>/i)?.[0]
  if (!form) throw new Error(`no form on the page: ${titleOf(html)}`)
  const fields = new URLSearchParams()
  for (const [tag] of form.matchAll(/<input\b[^>]*>/g)) {
    const name = attr(tag, 'name')
    if (name && attr(tag, 'type') === 'hidden') fields.append(name, attr(tag, 'value') ?? '')
  }
  return { action: attr(form.slice(0, form.indexOf('>') + 1), 'action') ?? '', fields }
}

let browsers = 0

export class Browser {
  /** Its own address (invented), as Cloudflare would report it: the issuer budgets guesses per IP. */
  private readonly ip = `192.0.${2 + Number(process.env.VITEST_POOL_ID ?? 0)}.${(browsers++ % 250) + 1}`
  private jars = new Map<string, Map<string, string>>()
  private readonly local = new Set([new URL(inject('issuer')).origin, new URL(inject('workos')).origin])

  cookie(name: string, origin = inject('issuer')): string | undefined {
    return this.jars.get(new URL(origin).origin)?.get(name)
  }

  /** One request, no redirects followed. */
  async request(url: string, init: RequestInit = {}): Promise<Response> {
    const { origin } = new URL(url)
    if (!this.local.has(origin)) throw new Error(`the test browser does not leave this machine: ${origin}`)
    const jar = this.jars.get(origin) ?? new Map<string, string>()
    this.jars.set(origin, jar)
    const headers = new Headers(init.headers)
    headers.set('x-test-ip', this.ip)
    if (!headers.has('accept')) headers.set('accept', 'text/html')
    if (jar.size) headers.set('cookie', [...jar].map(([k, v]) => `${k}=${v}`).join('; '))
    const res = await fetch(url, { ...init, headers, redirect: 'manual' })
    for (const line of res.headers.getSetCookie()) {
      const [pair, ...flags] = line.split(';')
      const eq = pair!.indexOf('=')
      const [name, value] = [pair!.slice(0, eq).trim(), pair!.slice(eq + 1)]
      if (value === '' || flags.some((f) => /^\s*max-age=0\s*$/i.test(f))) jar.delete(name)
      else jar.set(name, value)
    }
    return res
  }

  /** Follow redirects until a page, or until one leaves this machine (`left`). */
  async visit(url: string, init?: RequestInit): Promise<{ url: string; status: number; html: string; left?: URL }> {
    let res = await this.request(url, init)
    for (let hops = 0; hops < 12; hops++) {
      const location = res.headers.get('location')
      if (res.status < 300 || res.status >= 400 || !location) return { url, status: res.status, html: await res.text() }
      const next = new URL(location, url)
      if (!this.local.has(next.origin)) return { url, status: res.status, html: '', left: next }
      url = next.href
      res = await this.request(url)
    }
    throw new Error(`too many redirects, last ${url}`)
  }

  submit(page: { url: string }, form: Form) {
    return this.visit(new URL(form.action, page.url).href, { method: 'POST', body: form.fields })
  }

  /** Sign in through the WorkOS stub as `email`, straight to the provider. */
  async signIn(email: string): Promise<void> {
    const url = new URL('/login', inject('issuer'))
    url.search = new URLSearchParams({ provider: 'GoogleOAuth', login_hint: email, continue: '/health' }).toString()
    const page = await this.visit(url.href)
    if (page.status !== 200 || !this.cookie('auth')) throw new Error(`sign-in as ${email} ended at ${page.url} (${page.status}): ${titleOf(page.html)}`)
  }

  /** Open a device link and press Approve (or Deny), for a workspace if given. */
  async decideDevice(link: string, decision: 'approve' | 'deny' = 'approve', orgId?: string): Promise<void> {
    const page = await this.visit(link)
    const form = readForm(page.html)
    form.fields.set('decision', decision)
    if (orgId) form.fields.set('org_id', orgId)
    const done = await this.submit(page, form)
    if (done.status !== 200) throw new Error(`device decision answered ${done.status}: ${titleOf(done.html)}`)
  }

  /**
   * Open an authorization link and answer it if asked. Returns the callback the
   * client receives, and whether the person saw a consent screen.
   */
  async authorize(link: string, approved: 'true' | 'false' = 'true'): Promise<{ callback: URL; asked: boolean }> {
    const page = await this.visit(link)
    if (page.left) return { callback: page.left, asked: false }
    const form = readForm(page.html)
    form.fields.set('approved', approved)
    const done = await this.submit(page, form)
    if (!done.left) throw new Error(`consent answered ${done.status}: ${titleOf(done.html)}`)
    return { callback: done.left, asked: true }
  }
}
