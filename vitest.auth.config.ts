/**
 * The auth worker (workers/auth), in the Workers runtime: it exports an RPC
 * entrypoint from `cloudflare:workers` and keeps results in the Cache API.
 * No wrangler.jsonc here, so its service binding to id.org.ai stays out of it;
 * each test hands the worker the bindings it needs.
 */
import { defineWorkersConfig } from '@cloudflare/vitest-pool-workers/config'

export default defineWorkersConfig({
  test: {
    include: ['workers/auth/**/*.test.ts'],
    poolOptions: {
      workers: { miniflare: { compatibilityDate: '2025-01-01', compatibilityFlags: ['nodejs_compat'] } },
    },
  },
})
