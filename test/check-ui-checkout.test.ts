import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'

const script = resolve(__dirname, '../scripts/check-ui-checkout.mjs')

describe('check-ui-checkout', () => {
  let root: string
  let upstream: string
  let ui: string

  const git = (cwd: string, ...args: string[]) =>
    execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false', ...args], { cwd, stdio: 'pipe' })
  const commit = (cwd: string, text: string) => {
    mkdirSync(join(cwd, 'packages'), { recursive: true })
    writeFileSync(join(cwd, 'packages/a.txt'), text)
    git(cwd, 'add', '.')
    git(cwd, 'commit', '-m', text)
  }
  const check = (env: Record<string, string> = {}) => {
    const r = spawnSync('node', [script, ui], { encoding: 'utf8', env: { ...process.env, ALLOW_STALE_UI: '', ...env } })
    return { status: r.status, out: r.stdout + r.stderr }
  }

  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'ui-checkout-'))
    upstream = join(root, 'upstream')
    ui = join(root, 'ui')
    mkdirSync(upstream)
    git(upstream, 'init', '-b', 'main')
    commit(upstream, 'one')
    git(root, 'clone', upstream, ui)
  })
  afterEach(() => rmSync(root, { recursive: true, force: true }))

  it('passes when the checkout is origin/main', () => {
    expect(check().status).toBe(0)
  })

  it('stops when origin/main has moved on, without a fetch first', () => {
    commit(upstream, 'two')
    const r = check()
    expect(r.status).toBe(1)
    expect(r.out).toContain('1 commit(s) behind origin/main')
  })

  it('stops on commits that are not on origin/main', () => {
    commit(ui, 'local')
    const r = check()
    expect(r.status).toBe(1)
    expect(r.out).toContain('not on origin/main')
  })

  it('stops on uncommitted changes under packages/, not on ones elsewhere', () => {
    writeFileSync(join(ui, 'notes.txt'), 'x')
    expect(check().status).toBe(0)
    writeFileSync(join(ui, 'packages/a.txt'), 'edited')
    const r = check()
    expect(r.status).toBe(1)
    expect(r.out).toContain('uncommitted changes')
  })

  it('stops when it cannot compare: no remote, or no checkout', () => {
    rmSync(upstream, { recursive: true })
    expect(check().out).toContain('could not fetch')
    expect(check().status).toBe(1)
    rmSync(join(ui, '.git'), { recursive: true })
    expect(check().out).toContain('not a git checkout')
    expect(check().status).toBe(1)
  })

  it('ALLOW_STALE_UI=1 lets a stale checkout through, with a warning', () => {
    commit(upstream, 'two')
    const r = check({ ALLOW_STALE_UI: '1' })
    expect(r.status).toBe(0)
    expect(r.out).toContain('behind origin/main')
  })
})
