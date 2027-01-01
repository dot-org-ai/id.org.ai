/**
 * The local issuer and the WorkOS stub, in one process of their own.
 *
 * The worker runs straight in Miniflare. `wrangler dev` puts a proxy in front,
 * and that proxy answers a POST with 503 when its connection to the worker had
 * just been idle for five seconds, which is how often the CLIs poll.
 *
 * However the test run ends (finished, failed, Ctrl-C, killed), the channel to
 * it closes, and this process stops the servers and removes the temp folder.
 */
import { readFileSync, rmSync, symlinkSync } from 'node:fs'
import { createRequire } from 'node:module'
import { join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ROOT = fileURLToPath(new URL('../../', import.meta.url))
const { tmp, port, stubPort, consumerPort } = JSON.parse(process.argv[2])

// Started under a name in the temp folder, so that the next run can tell a
// workerd of ours from any other (global-setup.ts, sweep).
const require = createRequire(import.meta.url)
symlinkSync(createRequire(require.resolve('miniflare'))('workerd').default, join(tmp, 'workerd'))
process.env.MINIFLARE_WORKERD_PATH = join(tmp, 'workerd')

let mf
let stopping
function stop() {
  stopping ??= (async () => {
    setTimeout(() => process.exit(1), 10_000).unref()
    await mf?.dispose().catch(() => {})
    // A CLI that was running stops when its test run does; then nothing writes here.
    await new Promise((r) => setTimeout(r, 300))
    rmSync(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 })
    process.exit(0)
  })()
}
process.on('disconnect', stop)
for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(signal, stop)

process.env.STUB_PORT = String(stubPort)
await import(pathToFileURL(join(ROOT, 'test-visual/workos-stub.mjs')).href)

const { build } = await import('esbuild')
const { Miniflare } = await import('miniflare')
const { config, vars } = await import('./worker-config.mjs')

const { outputFiles } = await build({
  entryPoints: [join(ROOT, 'test-clients/harness/issuer-entry.ts')],
  bundle: true,
  write: false,
  format: 'esm',
  target: 'es2022',
  conditions: ['workerd', 'worker', 'browser'],
  external: ['cloudflare:*', 'node:*'],
  // Node built-ins some modules import by their bare names; the runtime has them as node:*.
  alias: { fs: 'node:fs', 'fs/promises': 'node:fs/promises', os: 'node:os', path: 'node:path', crypto: 'node:crypto' },
  tsconfig: join(ROOT, 'worker/tsconfig.json'),
  logLevel: 'error',
})

const issuer = `http://localhost:${port}`
// The runtime itself opens connections to this machine only (see also outbound.ts).
const outboundService = { network: { allow: ['local'] } }
const compatibility = { compatibilityDate: config.compatibility_date, compatibilityFlags: config.compatibility_flags }
const oauth = {
  name: 'oauth',
  modules: [{ type: 'ESModule', path: 'issuer.mjs', contents: outputFiles[0].text }],
  ...compatibility,
  durableObjects: { IDENTITY: { className: 'IdentityDO', useSQLite: true } },
  kvNamespaces: ['SESSIONS'],
  assets: { directory: join(ROOT, 'worker/public'), binding: 'ASSETS', routerConfig: { invoke_user_worker_ahead_of_assets: true, has_user_worker: true }, assetConfig: { html_handling: config.assets.html_handling, not_found_handling: config.assets.not_found_handling } },
  outboundService,
  bindings: {
    ...vars,
    WORKOS_API_BASE: `http://127.0.0.1:${stubPort}`,
    WORKOS_API_KEY: 'sk_test_local_stub',
    WORKOS_CLIENT_ID: 'client_local_stub',
    REDIRECT_URI: `${issuer}/api/callback`,
    AUTH_SECRET: 'test-only-auth-secret',
    JWKS_SECRET: 'test-only-jwks-secret',
  },
}
const consumer = {
  name: 'consumer',
  modules: [{ type: 'ESModule', path: 'consumer.mjs', contents: readFileSync(new URL('./consumer.mjs', import.meta.url), 'utf8') }],
  ...compatibility,
  serviceBindings: { OAUTH: { name: 'oauth', entrypoint: 'AuthService' }, AUTH_HTTP: 'oauth' },
  unsafeDirectSockets: [{ host: '127.0.0.1', port: consumerPort }],
  outboundService,
}
mf = new Miniflare({
  host: '127.0.0.1',
  port,
  cf: false, // no request for a sample `request.cf`
  workers: [oauth, consumer],
})
await mf.ready
if (stopping) await mf.dispose()
else process.send?.('ready')
