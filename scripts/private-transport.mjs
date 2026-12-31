// Source-only staging. Never invoke Wrangler or load deployment variables.
import { execFileSync } from 'node:child_process'
import { mkdirSync, writeFileSync } from 'node:fs'
import { isAbsolute, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { build } from 'esbuild'

const root = fileURLToPath(new URL('../', import.meta.url))
const git = (...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8' }).trim()
const [revision, suffix, out] = process.argv.slice(2)
if (!/^[a-f0-9]{40}$/.test(revision) || !/^[a-f0-9]{12}$/.test(suffix) || !out || !isAbsolute(out))
  throw Error('Specify the reviewed commit, 12 lowercase hex digits and an absolute new directory')
if (git('rev-parse','HEAD') !== revision || git('status','--porcelain','--untracked-files=all'))
  throw Error('A clean checkout at the reviewed commit is required')

const worker = { main: 'worker.mjs', compatibility_date: '2025-01-01',
  compatibility_flags: ['nodejs_compat'], workers_dev: false, preview_urls: false,
  no_bundle: true, observability: { enabled: false } }
const issuer = 'id-test-oauth-' + suffix
const stages = [
  ['oauth', 'worker/private-transport.ts', ['AuthService','default'], { ...worker, name: issuer }],
  ['auth', 'workers/auth/private.ts', ['AuthRPC','default'], { ...worker, name: 'id-test-auth-' + suffix,
    services: [{ binding: 'OAUTH', service: issuer, entrypoint: 'AuthService' }] }],
]

mkdirSync(out, { mode: 0o700 })
for (const [name, entry, expected, config] of stages) {
  const dir = join(out, name)
  const artifact = await build({ absWorkingDir: root, entryPoints: [entry], bundle: true, write: false,
    format: 'esm', platform: 'browser', external: ['cloudflare:workers','node:*'], metafile: true,
    minify: false, sourcemap: false, logLevel: 'silent' })
  const modules = Object.values(artifact.metafile.outputs)
  if (modules.length !== 1 || JSON.stringify(modules[0].exports.sort()) !== JSON.stringify(expected))
    throw Error('Unexpected transport exports')
  mkdirSync(dir, { mode: 0o700 })
  writeFileSync(join(dir, 'worker.mjs'), artifact.outputFiles[0].contents, { flag: 'wx', mode: 0o600 })
  writeFileSync(join(dir, 'wrangler.json'), JSON.stringify(config, null, 2) + '\n', { flag: 'wx', mode: 0o600 })
}
console.log(JSON.stringify({ revision, names: stages.map(([,,,config]) => config.name) }))
