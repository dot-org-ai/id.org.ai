# Client regression tests

Code that real clients run, against a local issuer: this repo's worker under `wrangler dev` and a WorkOS stub.
Nothing here needs a secret or reaches a deployed host, and every CLI runs with a temporary `HOME`.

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
