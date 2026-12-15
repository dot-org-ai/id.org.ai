#!/usr/bin/env node
/**
 * Runs first in `pnpm run deploy`. build:dash builds the dashboard from the
 * sibling .studio/ui checkout, so a stale checkout ships an old dashboard over
 * the one committed here. Stops the deploy unless that checkout is
 * origin/main with no local edits under packages/.
 *
 *   node scripts/check-ui-checkout.mjs [path to the ui checkout]
 *   ALLOW_STALE_UI=1 pnpm run deploy     # ship what is there anyway
 */
import { execFileSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const ui = resolve(process.argv[2] || fileURLToPath(new URL('../../../.studio/ui', import.meta.url)))
const git = (...args) => execFileSync('git', ['-C', ui, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()

function problem() {
  // An empty submodule folder has no .git; git would then answer for the parent repo.
  if (!existsSync(resolve(ui, '.git'))) return 'it is not a git checkout'
  try {
    git('fetch', '--quiet', 'origin', '+refs/heads/main:refs/remotes/origin/main')
  } catch (e) {
    return `could not fetch origin/main to compare: ${String(e.stderr || e.message).trim()}`
  }
  const [ahead, behind] = git('rev-list', '--left-right', '--count', 'HEAD...origin/main').split(/\s+/).map(Number)
  if (behind) return `it is ${behind} commit(s) behind origin/main`
  if (ahead) return `it has ${ahead} commit(s) that are not on origin/main`
  if (git('status', '--porcelain', '--', 'packages')) return 'it has uncommitted changes under packages/'
  return null
}

const found = problem()
if (!found) {
  console.log(`ui checkout is origin/main (${git('rev-parse', '--short', 'HEAD')})`)
} else if (process.env.ALLOW_STALE_UI === '1') {
  console.warn(`ALLOW_STALE_UI=1: deploying although the ui checkout is not origin/main: ${found}`)
} else {
  console.error(`Deploy stopped. The dashboard is built from ${ui}, and ${found}.

Get it onto a clean, current main, then deploy again:
  cd ${ui} && git switch main && git pull --ff-only && pnpm install --frozen-lockfile

To ship what is there anyway: ALLOW_STALE_UI=1 pnpm run deploy`)
  process.exit(1)
}
