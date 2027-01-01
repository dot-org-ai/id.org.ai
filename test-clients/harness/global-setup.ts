/**
 * One local issuer per run (servers.mjs), on free loopback ports, with HOME and
 * every file it or a CLI writes in a temp folder that goes away with the run.
 */
import { execFileSync, spawn } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import type { TestProject } from 'vitest/node'
import { redact, redactOutput } from './redact'

declare module 'vitest' {
  export interface ProvidedContext {
    issuer: string
    workos: string
    tmp: string
  }
}

const PREFIX = 'id-org-ai-clients-'
/** Names the run that made a temp folder, by process id. Only folders that have it are ever swept. */
const OWNER = '.id-org-ai-test-clients-owner'

const alive = (pid: number) => {
  try {
    return process.kill(pid, 0)
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'EPERM'
  }
}

/** Clean up after runs that could not do it themselves (everything killed at once). */
function sweep(base: string): void {
  for (const name of readdirSync(base)) {
    const dir = join(base, name)
    if (!name.startsWith(PREFIX) || !existsSync(join(dir, OWNER))) continue
    if (alive(Number(readFileSync(join(dir, OWNER), 'utf8')))) continue
    for (const line of execFileSync('ps', ['-axo', 'pid=,command='], { encoding: 'utf8' }).split('\n')) {
      const [, pid, command] = line.match(/^\s*(\d+)\s+(.*)$/) ?? []
      if (!command?.startsWith(`${join(dir, 'workerd')} `)) continue
      try {
        process.kill(Number(pid), 'SIGKILL')
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== 'ESRCH') throw err // it has exited since
      }
    }
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 })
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

export default async function setup(project: TestProject) {
  redactOutput(process.stdout, process.stderr)
  // realpath: macOS's /var is a link, and the CLI guard compares real paths.
  const base = realpathSync(tmpdir())
  sweep(base)
  const tmp = mkdtempSync(join(base, PREFIX))
  writeFileSync(join(tmp, OWNER), String(process.pid))
  const home = join(tmp, 'issuer-home')
  mkdirSync(home)
  const [stubPort, port] = [await freePort(), await freePort()]

  const servers = spawn(process.execPath, [fileURLToPath(new URL('./servers.mjs', import.meta.url)), JSON.stringify({ tmp, port, stubPort })], {
    // Nothing is inherited but PATH: no CLOUDFLARE_*, no WORKOS_*, no real HOME.
    env: { PATH: process.env.PATH, HOME: home, XDG_CONFIG_HOME: join(home, '.config'), TMPDIR: tmp, CI: '1', NO_COLOR: '1' },
    // Its own group: Ctrl-C reaches the test run, and the servers stop after it.
    detached: true,
    stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
  })
  let log = ''
  for (const stream of [servers.stdout!, servers.stderr!]) {
    stream.on('data', (d: Buffer) => {
      log = (log + d.toString()).slice(-20_000)
      if (process.env.ISSUER_LOG) process.stderr.write(d)
    })
  }
  const stopped = new Promise<void>((resolve) => servers.once('exit', () => resolve()))
  const teardown = async () => {
    if (servers.connected) servers.disconnect()
    await stopped
  }
  const ready = await Promise.race([
    new Promise<true>((resolve) => servers.once('message', () => resolve(true))),
    stopped.then(() => 'stopped' as const),
    new Promise<string>((resolve) => setTimeout(resolve, 60_000, 'was not ready in 60 s').unref()),
  ])
  if (ready !== true) {
    await teardown()
    rmSync(tmp, { recursive: true, force: true })
    throw new Error(`the local issuer ${ready}:\n${redact(log)}`)
  }
  project.provide('issuer', `http://localhost:${port}`)
  project.provide('workos', `http://127.0.0.1:${stubPort}`)
  project.provide('tmp', tmp)
  return teardown
}
