import { defineWorkersConfig } from '@cloudflare/vitest-pool-workers/config'
import { fileURLToPath } from 'node:url'

const here = (path: string) => fileURLToPath(new URL(path, import.meta.url))

export default defineWorkersConfig({
  root: here('.'),
  test: {
    include: ['test/**/*.test.ts'],
    poolOptions: {
      workers: {
        wrangler: { configPath: here('./wrangler.jsonc') },
        miniflare: {
          // The real RPC path: a service binding to this Worker's own named
          // entrypoint. The symbol is miniflare's kCurrentWorker, which the
          // repo cannot import without adding a dependency.
          serviceBindings: { KEYS: { name: Symbol.for('miniflare.kCurrentWorker') as unknown as string, entrypoint: 'IdentityKeys' } },
          // Small numbers, so that tests reach every limit.
          bindings: { IP_LIMIT_PER_HOUR: '3', NETWORK_LIMIT_PER_HOUR: '5', MAX_UNCLAIMED_PER_STARTUP: '6', MAX_UNCLAIMED: '8' },
        },
      },
    },
  },
})
