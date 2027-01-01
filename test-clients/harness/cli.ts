/** Runs a published CLI, as installed from npm, in its own temporary HOME. */
import { spawn } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { inject } from 'vitest'
import type { Browser } from './browser'
import type { Tokens } from './issuer'

const here = (path: string) => fileURLToPath(new URL(path, import.meta.url))
const bin = (pkg: string, file: string) => here(`../node_modules/${pkg}/${file}`)

export const CLIS = {
  'auto.dev 0.1.29': bin('auto-dev-sdk-0.1.29', 'dist/cli/index.js'),
  'auto.dev 0.1.18': bin('auto-dev-sdk-0.1.18', 'dist/cli/index.js'),
  'auto.dev 0.1.0': bin('auto-dev-sdk-0.1.0', 'dist/cli/index.js'),
  'id.org.ai 0.3.1': bin('id-org-ai-0.3.1', 'dist/sdk/cli/index.js'),
  'oauth.do 0.3.3': bin('oauth-do-0.3.3', 'dist/cli.js'),
} as const
export type Cli = keyof typeof CLIS

export interface StoredToken {
  accessToken: string
  refreshToken?: string
  expiresAt?: number
}
export interface Call {
  method: string
  path: string
  body: Record<string, string>
  status: number
}

/** One person's machine: the home folder every CLI on it shares. */
export class Machine {
  readonly home = mkdtempSync(join(inject('tmp'), 'home-'))
  readonly files = [join(this.home, '.id.org.ai', 'token'), join(this.home, '.oauth.do', 'token')]
  private readonly callLog = join(this.home, 'calls.jsonl')

  async run(cli: Cli, args: string[], onOutput?: (output: string) => void, env: Record<string, string> = {}): Promise<{ code: number | null; output: string }> {
    const child = spawn(process.execPath, [CLIS[cli], ...args], {
      cwd: this.home,
      stdio: ['ignore', 'pipe', 'pipe'],
      // Nothing inherited: no real HOME, no AUTODEV_API_KEY, no DO_TOKEN.
      env: {
        PATH: `${here('./shims')}:${dirname(process.execPath)}:/usr/bin:/bin`,
        HOME: this.home,
        XDG_CONFIG_HOME: join(this.home, '.config'),
        XDG_DATA_HOME: join(this.home, '.local', 'share'),
        XDG_CACHE_HOME: join(this.home, '.cache'),
        TMPDIR: this.home,
        BROWSER: here('./shims/xdg-open'),
        NO_COLOR: '1',
        NODE_OPTIONS: `--import=${here('./preload.mjs')}`,
        TEST_ISSUER: inject('issuer'),
        TEST_HOME: this.home,
        TEST_CALLS: this.callLog,
        ...env,
      },
    })
    let raw = ''
    const text = () => raw.replace(/\x1b\[[0-9;]*m/g, '')
    for (const stream of [child.stdout, child.stderr]) {
      stream.on('data', (d: Buffer) => {
        raw += d.toString()
        onOutput?.(text())
      })
    }
    const late = setTimeout(() => child.kill('SIGKILL'), 20_000)
    const code = await new Promise<number | null>((resolve, reject) => {
      child.once('error', reject)
      child.once('close', resolve)
    })
    clearTimeout(late)
    return { code, output: text() }
  }

  /** `count` processes of one CLI that all refresh at the same moment, with the token they all read. */
  runTogether(cli: Cli, args: string[], count: number) {
    const TEST_TOGETHER = JSON.stringify([join(this.home, `together-${crypto.randomUUID()}`), count])
    return Promise.all(Array.from({ length: count }, () => this.run(cli, args, undefined, { TEST_TOGETHER })))
  }

  /** `login`, with the person deciding in their browser as soon as the link is printed. */
  async login(cli: Cli, browser: Browser, decision: 'approve' | 'deny' = 'approve') {
    let decided: Promise<void> | undefined
    const result = await this.run(cli, ['login'], (output) => {
      const link = output.match(/http:\/\/localhost:\d+\/device\?code=[A-Z0-9]{4}-[A-Z0-9]{4}/)?.[0]
      // A rejection here is reported below, after the CLI has stopped.
      if (link && !decided) (decided = browser.decideDevice(link, decision)).catch(() => {})
    })
    if (!decided) throw new Error(`${cli} printed no device link:\n${result.output}`)
    await decided
    return result
  }

  get token(): StoredToken | undefined {
    return existsSync(this.files[0]!) ? (JSON.parse(readFileSync(this.files[0]!, 'utf8')) as StoredToken) : undefined
  }

  /** Write the file as the CLIs write it: both copies, private to the user. */
  store(token: StoredToken): void {
    for (const file of this.files) {
      mkdirSync(dirname(file), { recursive: true, mode: 0o700 })
      writeFileSync(file, JSON.stringify(token), { mode: 0o600 })
    }
  }

  storeGrant(t: Tokens): void {
    this.store({ accessToken: t.access_token, refreshToken: t.refresh_token, expiresAt: Date.now() + t.expires_in * 1000 })
  }

  /** What the client sees an hour later. */
  passAnHour(): void {
    this.store({ ...this.token!, expiresAt: Date.now() - 1000 })
  }

  mode(file: string): string {
    return (statSync(file).mode & 0o777).toString(8)
  }

  /** The requests made since the last time this was read. */
  calls(): Call[] {
    if (!existsSync(this.callLog)) return []
    const calls = readFileSync(this.callLog, 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l) as Call)
    writeFileSync(this.callLog, '')
    return calls
  }
}
