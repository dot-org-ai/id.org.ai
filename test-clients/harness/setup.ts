/** Runs in the test process before each test file: its own requests, the MCP client's and Auth.js's. */
import { connectToOneAddress, freshConnections } from './connections.mjs'

const done = Symbol.for('id-org-ai-test-clients-connections')
if (!(done in globalThis)) {
  Object.assign(globalThis, { [done]: true })
  connectToOneAddress()
  globalThis.fetch = freshConnections(globalThis.fetch)
}
