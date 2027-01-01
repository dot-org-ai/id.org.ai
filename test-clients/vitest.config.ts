import { defineConfig } from 'vitest/config'

// No retries: a flaky client flow is a finding, not noise.
export default defineConfig({
  test: {
    include: ['*.test.ts'],
    globalSetup: ['./harness/global-setup.ts'],
    testTimeout: 30_000,
    hookTimeout: 30_000,
    retry: 0,
  },
})
