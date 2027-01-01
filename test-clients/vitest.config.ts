import { defineConfig } from 'vitest/config'

// No retries: a flaky client flow is a finding, not noise.
export default defineConfig({
  test: {
    include: ['*.test.ts'],
    setupFiles: ['./harness/setup.ts'],
    globalSetup: ['./harness/global-setup.ts'],
    testTimeout: 60_000,
    hookTimeout: 60_000,
    retry: 0,
  },
})
