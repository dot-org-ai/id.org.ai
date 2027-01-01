# Running the Test identity issuer

This page is for the operator. The contract for callers is in [README.md](README.md).

## Settings and controls

| Setting | Meaning |
|---|---|
| `ENV` | The environment. No default: without it nothing runs |
| `ISSUER` | This Worker's public address, and the audience a GitHub token must name |
| `IP_LIMIT_PER_HOUR`, `IPV6_SITE_LIMIT_PER_HOUR`, `NETWORK_LIMIT_PER_HOUR` | New registrations in any 60 minutes from one IPv4 address or IPv6 /64, one IPv6 /48, and one network |
| `MAX_UNCLAIMED_PER_STARTUP`, `MAX_UNCLAIMED` | Identities holding a place at one time |

`setRegistrationStop({ stopped: true })` stops all registration. With `startup` it stops only that one. The two are separate, so each must be lifted by itself. Keys that exist keep working. It also blocks repeats: an agent that lost its reply cannot fetch its key with the same `requestId` until the stop is lifted, and 10 minutes after its first request that is too late. If the identity was paid for, it has 30 days from its first request.

`revoke({ identityId, keyId })` turns off one key, and `freeze({ identityId })` all keys of an identity, for good. `listKeys({ identityId })` gives each key's `keyId`, `startup`, `createdAt` and `status` (`active`, `claim_required`, `expired` or `revoked`), and never a secret.

These calls and `applyPurchase` need only an id. They do not prove who asks, so never pass on a request from outside to them.

## What the limits do not stop

An identity holds a place while its **free** key works. A claim, a purchase, a freeze or the end of its last live key gives the place back.

Somebody with N addresses can hold up to N × `IP_LIMIT_PER_HOUR` × (`claimWithinSeconds` in hours) places. With the settings here and 24 hour keys that is 240 places for each IPv4 address, so **five addresses can fill one startup** (1,000 places) within a day, and 21 can fill them all (5,000). New agents then get `capacity`. Agents that are registered, paid or claimed are not touched.

What helps: a shorter `claimWithinSeconds`, freezing the identities that did it, lower limits, and passing `network`. Stopping registration for that startup protects the overall cap, so that other startups stay open.

## Before live

Not built yet:

- **A person must be able to list and revoke the keys of an agent they claimed**, with proof from the person and not from a key. Today only the operator can.
- **An operator must be able to issue a new key** to an agent that lost its only key or had it stolen, also when it paid and never received one within 30 days. Today that identity can be frozen but not recovered.
- **`issueKey` needs a rate limit.**
- **Separate Workers must hold the three bindings.** If one Worker holds them all, a mistake in it can do everything.

## Test, deploy, smoke check

**Deploy the issuer before any Worker that binds to it.** To remove it, delete those Workers first.

Records written by commit `22d4d3d` cannot be read by later versions: a good key then answers `wrong_startup`. Do not upgrade an issuer that holds such records. None is running.

Run these in the repo root. Put Platform's `bin/wrangler-lock` in front of every Wrangler command, as shown.

```sh
pnpm typecheck && pnpm test:keys

export CLOUDFLARE_ACCOUNT_ID=b6641681fe423910342b9ffa1364c76d
LOCK="$PLATFORM_ROOT/bin/wrangler-lock --"
CONFIG=workers/keys/wrangler.jsonc

$LOCK pnpm exec wrangler deploy --dry-run -c $CONFIG
$LOCK pnpm exec wrangler deploy -c $CONFIG

# HTTP: 401 github_token_required, then 404 not_found
curl -s -X POST https://test-identity-keys.dotdo.workers.dev/api/claim
curl -s -X POST https://test-identity-keys.dotdo.workers.dev/verify

# RPC: the README's example, from a local Worker with remote bindings. It freezes its identity at the end. Nothing else is deployed.
$LOCK pnpm exec wrangler dev -c workers/keys/smoke/wrangler.jsonc --port 8799
curl -s http://localhost:8799   # in a second terminal: { "ok": true, "passed": [ 17 steps ] }
# Stop `wrangler dev` at once: it holds the lock while it runs.
```

In zsh, run `setopt sh_word_split` first, or write `$LOCK` out. The address assumes the account's subdomain is `dotdo.workers.dev`. If `wrangler deploy` prints another one, change `ISSUER` and deploy again. The smoke check cannot claim: for that, push the workflow in [README.md](README.md) to a real repository.
