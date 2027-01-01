# Client regression tests

Code that real clients run, against a local issuer: this repo's worker in Miniflare, and a WorkOS stub.
Nothing here needs a secret, and every CLI runs with a temporary `HOME`.

| File | Client |
| --- | --- |
| `cli.test.ts` | `@auto.dev/sdk` 0.1.0, 0.1.18 and 0.1.29, from npm |
| `cli-shared-token.test.ts` | the same, sharing a token file with `id.org.ai` 0.3.1 and `oauth.do` 0.3.3 |
| `mcp.test.ts` | the official MCP TypeScript client, with a small resource server |
| `refresh.test.ts` | a server refreshing `auto_dev_cli` tokens unattended |
| `web.test.ts` | Auth.js signing in as `auto_dev_web` |
| `keys-orgs.test.ts` | API keys and organization switching over HTTP |

```bash
pnpm install                                         # in the repo root, once
cd test-clients
pnpm install --ignore-workspace --ignore-scripts     # its own lockfile, so the product's does not change
pnpm test                                            # ISSUER_LOG=1 shows the worker's log
```

A test whose name starts with "today:" pins behaviour we do not endorse. When a change fixes it, change the test with it.
Released versions are pinned exactly. Add new ones next to the old: people keep old clients for a long time.

## What is kept off the network

- The worker: `fetch` answers only loopback addresses, and the runtime refuses connections to any other address.
- The CLIs: TCP connections opened by Node, in the CLI and in Node processes it starts with the environment it was given.
  A CLI's calls to `https://id.org.ai` go to the local issuer.

Not covered: programs that are not Node (such as `curl`), UDP including DNS lookups, and child processes started with a
clean environment. The commands tested here start no program but the browser, which is a shim that does nothing. The test
files themselves are not fenced in.

## Known differences from production

- The harness reads each request's body before the worker answers. A worker that refuses a POST without reading its body can
  have the connection closed by the local runtime, so these tests cannot see that.
- Every request uses a connection of its own, and `localhost` means `127.0.0.1` only. Reused connections are not tested.

## Cleaning up

The servers run in one process that stops them and removes the temp folder when the test run ends, including on Ctrl-C,
`SIGTERM` or a killed test run. If that process is killed too, the next run removes what is left, and only folders this
harness marked as its own.
