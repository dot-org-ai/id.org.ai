import { defineWorkersConfig } from '@cloudflare/vitest-pool-workers/config'
import { fileURLToPath } from 'node:url'

const here = (path: string) => fileURLToPath(new URL(path, import.meta.url))

// The real RPC path: a service binding to one of this Worker's own entrypoints.
// The symbol is miniflare's kCurrentWorker, which the repo cannot import
// without adding a dependency.
const self = (entrypoint: string) => ({ name: Symbol.for('miniflare.kCurrentWorker') as unknown as string, entrypoint })

export default defineWorkersConfig({
  root: here('.'),
  test: {
    include: ['test/**/*.test.ts'],
    poolOptions: {
      workers: {
        wrangler: { configPath: here('./wrangler.jsonc') },
        miniflare: {
          serviceBindings: { KEYS: self('IdentityKeys'), PURCHASES: self('IdentityPurchases'), OPERATOR: self('IdentityOperator') },
          // Small numbers, so that tests reach every limit.
          bindings: { IP_LIMIT_PER_HOUR: '3', IPV6_SITE_LIMIT_PER_HOUR: '4', NETWORK_LIMIT_PER_HOUR: '5', MAX_UNCLAIMED_PER_STARTUP: '6', MAX_UNCLAIMED: '8' },
        },
      },
    },
  },
})
