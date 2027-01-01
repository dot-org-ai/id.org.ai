/**
 * One local issuer per run: test-visual/workos-stub.mjs for WorkOS and
 * scripts/dev-worker.mjs for the worker, both on free loopback ports, with
 * state, HOME and config in a temp folder that is deleted afterwards.
 */
import { spawn, type ChildProcess } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import type { TestProject } from 'vitest/node'

const ROOT = fileURLToPath(new URL('../../', import.meta.url))

declare module 'vitest' {
  export interface ProvidedContext {
    issuer: string
    workos: string
    tmp: string
  }
}

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = createServer()
    s.once('error', reject)
    s.listen(0, '127.0.0.1', () => {
      const { port } = s.address() as AddressInfo
      s.close(() => resolve(port))
    })
  })
}

/** Start a process in its own group, so everything it spawns stops with it. */
function start(name: string, script: string, args: string[], env: NodeJS.ProcessEnv) {
  const child: ChildProcess = spawn(process.execPath, [join(ROOT, script), ...args], { cwd: ROOT, env, detached: true, stdio: ['ignore', 'pipe', 'pipe'] })
  let log = ''
  const keep = (d: Buffer) => {
    log = (log + d.toString()).slice(-20_000)
    if (process.env.ISSUER_LOG) process.stderr.write(d)
  }
  child.stdout!.on('data', keep)
  child.stderr!.on('data', keep)
  return {
    async ready(url: string, timeoutMs: number) {
      const end = Date.now() + timeoutMs
      while (Date.now() < end) {
        if (child.exitCode !== null) break
        const ok = await fetch(url, { signal: AbortSignal.timeout(2000) }).then((r) => r.ok, () => false)
        if (ok) return
        await new Promise((r) => setTimeout(r, 150))
      }
      throw new Error(`${name} did not answer ${url}\n${log}`)
    },
    /** Stop the group, and wait until all of it is gone. */
    async stop() {
      const signal = (sig: NodeJS.Signals | 0) => {
        try {
          return process.kill(-child.pid!, sig)
        } catch {
          return false
        }
      }
      const start = Date.now()
      signal('SIGTERM')
      while (signal(0)) {
        if (Date.now() - start > 5000) signal('SIGKILL')
        await new Promise((r) => setTimeout(r, 50))
      }
    },
  }
}

export default async function setup(project: TestProject) {
  // realpath: macOS's /var is a link, and the CLI guard compares real paths.
  const tmp = realpathSync(mkdtempSync(join(tmpdir(), 'id-org-ai-clients-')))
  const home = join(tmp, 'issuer-home')
  mkdirSync(home)
  const [stubPort, port] = [await freePort(), await freePort()]
  const workos = `http://127.0.0.1:${stubPort}`
  const issuer = `http://localhost:${port}`

  // Nothing is inherited but PATH: no CLOUDFLARE_*, no WORKOS_*, no real HOME.
  const env: NodeJS.ProcessEnv = { PATH: process.env.PATH, HOME: home, XDG_CONFIG_HOME: join(home, '.config'), TMPDIR: tmp, CI: '1', NO_COLOR: '1', WRANGLER_SEND_METRICS: 'false', CLOUDFLARE_CF_FETCH_ENABLED: 'false' }
  const envFile = join(tmp, 'issuer.env')
  writeFileSync(
    envFile,
    Object.entries({
      WORKOS_API_BASE: workos,
      WORKOS_API_KEY: 'sk_test_local_stub',
      WORKOS_CLIENT_ID: 'client_local_stub',
      REDIRECT_URI: `${issuer}/api/callback`,
      AUTH_SECRET: 'test-only-auth-secret',
      JWKS_SECRET: 'test-only-jwks-secret',
    })
      .map(([k, v]) => `${k}=${v}\n`)
      .join(''),
  )

  const stub = start('workos-stub', 'test-visual/workos-stub.mjs', [], { ...env, STUB_PORT: String(stubPort) })
  const worker = start(
    'issuer',
    'scripts/dev-worker.mjs',
    [join(ROOT, 'test-clients/harness/issuer-entry.ts'), '--config', 'wrangler.jsonc', '--env-file', envFile, '--persist-to', join(tmp, 'state'), '--inspector-port', '0', '--show-interactive-dev-session=false'],
    { ...env, PORT: String(port) },
  )
  const teardown = async () => {
    await Promise.all([worker.stop(), stub.stop()])
    rmSync(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 })
  }
  try {
    await stub.ready(`${workos}/__stub/state`, 10_000)
    await worker.ready(`${issuer}/.well-known/jwks.json`, 60_000)
  } catch (err) {
    await teardown()
    throw err
  }
  project.provide('issuer', issuer)
  project.provide('workos', workos)
  project.provide('tmp', tmp)
  return teardown
}
