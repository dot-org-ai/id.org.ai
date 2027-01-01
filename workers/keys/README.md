# Test identity issuer

An agent registers itself and gets a key for one startup. A person can claim the agent through GitHub. The platform checks, extends and revokes keys.

This Worker is `test-identity-keys`. It is for **Test only**: it has no production config, route or domain. What is inside may be replaced later. The contract on this page is the part to build on.

- **RPC**: bind to the `IdentityKeys` entrypoint. This is the only way to register, verify, issue, revoke, freeze, bind, apply a purchase or stop registration.
- **HTTP**: `POST /api/claim`, for GitHub Actions. Nothing else is served.

```jsonc
"services": [{ "binding": "KEYS", "service": "test-identity-keys", "entrypoint": "IdentityKeys" }]
```

[`types.ts`](types.ts) has every input and answer. All times are epoch **milliseconds**, except names that end in `Seconds`.

## Worked example

```ts
const startup = 'https://lei.example.com' // the definition's $id, compared exactly

// Monday 09:00. The free key works for 24 hours.
const r = await env.KEYS.register({ startup, claimWithinSeconds: 86400, ip, network: 'AS64500', requestId })
// { ok: true, id, keyId, key: 'ida_test_…', expiresAt, claimToken: 'clm_test_…', claimUrl }

await env.KEYS.verify({ key: r.key, startup })
// { valid: true, id, keyId, level: 'key', expiresAt }

// Monday 11:00. The agent buys 365 days.
await env.KEYS.applyPurchase({
  eventId, env: 'test', startup, identityId: r.id, purchaseId, offer: 'year', revision: 1,
  purchasedAt, expiresAt: purchasedAt + 365 * 86400_000,
}) // { ok: true, expiresAt }

// Later its owner claims it through GitHub. Same key, same id.
await env.KEYS.verify({ key: r.key, startup })
// { valid: true, id, keyId, level: 'account', owner }
```

`id` is the agent. It never changes. `owner` is the id of the person who claimed it. One GitHub user id always gives the same `owner`. Names and email addresses are never used to match people.

## These must hold

Each line is a test.

| Do this | Result |
|---|---|
| Check a key at another startup | `{ valid: false, reason: 'wrong_startup' }` |
| Revoke a key, then check it | `{ valid: false, reason: 'revoked' }`, also after a purchase or a claim |
| Send an `eventId` again with different contents, even for another identity | `{ ok: false, reason: 'event_conflict' }` and nothing changes |
| Buy 365 days at 11:00 for an unclaimed 24 hour key | The key still works the next day |
| Claim an identity | `id` is the same before and after |
| Buy 365 days, and have a person claim on day 200 | Same `id`, the same key works, level `account` |
| Call `issueKey` or `bindClaim` knowing only an identity id | `{ ok: false, reason: 'unknown' }`: no key and no binding. Only the agent's own key is proof |
| Push the claim to a branch that is not the default | The claim is `pending`; the key is still level `key` |
| Break the object that holds the key | `verify` **throws**. It never answers valid or invalid. Refuse paid calls |

## Checking a key

`verify({ key, startup })` asks the identity's own object each time. There is no cache, so a revoked key stops at once.

| `reason` | Meaning |
|---|---|
| `unknown` | Not a key of this issuer, or its identity was deleted |
| `wrong_startup` | The key belongs to another startup |
| `revoked` | The key was revoked, or its identity was frozen |
| `claim_required` | The free or paid time is over. Claim it or buy, and the **same key** works again |
| `expired` | The time is over, and so is the claim window |

- `claimWithinSeconds` is how long an unclaimed key works. It is not how long a person has to claim.
- **The claim window** ends 30 days after registration, or when the last thing the identity bought ends, at any startup, if that is later. So a paying identity can always be claimed.
- After a claim, keys have no expiry and level `account`.
- An identity nobody claimed is deleted 30 days after its claim window ends. Its keys then answer `unknown`.

## Registering

Success is `{ ok: true, … }`. A refusal is `{ ok: false, reason, retryAfterSeconds? }`.

| `reason` | Meaning |
|---|---|
| `rate_limited` | Too many from this address or network. IPv6 addresses count by /64. Has `retryAfterSeconds` |
| `capacity` | Too many unclaimed identities, at this startup or overall. Has `retryAfterSeconds`, at most an hour, since a place can come free at any time |
| `stopped` | The operator stopped registration |
| `request_invalid` | An input is missing or malformed |
| `request_conflict` | This `requestId` was used with another startup or time |
| `request_used` | This `requestId` can no longer be repeated |

### If the reply is lost

Send the same `requestId`, `startup` and `claimWithinSeconds` again. You get the **same identity and expiry**, with a **new key and a new claim token**. The ones you never received stop working at once. This uses no limit and makes no second identity.

It works for 10 minutes, and only while the identity is untouched. After a successful check, a purchase, a claim, a binding, a further key, a revoke or a freeze, the answer is `request_used`.

**`requestId` is a secret.** Use at least 32 random characters and never log it. Until first use, whoever knows it can replace the key. After first use it is worth nothing. We store only its hash, and forget it after 30 days.

If several repeats run at the same moment, all succeed and only the last one's key works. Use the newest reply, or repeat once more.

## Rotating a key

`issueKey({ key, startup })` gives the holder of a **valid** key another one, for the same identity, startup and expiry. It gives no extra free time. Both keys work until the operator revokes one.

- If the key is not valid, the answer has the same `reason` as `verify`.
- To use another startup, an agent registers there. That makes a separate identity.
- An identity can have 100 keys, revoked ones included: then `too_many_keys`.
- A repeat makes another key. If a reply is lost, the unseen key cannot be recovered.

## Purchases

- A purchase sets the expiry of that identity's unclaimed keys at that startup to the later of the two. It never shortens.
- Send the same event as often as you like. It counts once.
- Events for another `env` are refused with `wrong_env`. Malformed events get `event_invalid`. Times in seconds are malformed.
- A paid identity no longer counts as unclaimed for the caps, at any startup.
- Name the startup where the identity has its key. A purchase for another startup is recorded and keeps the identity claimable, but gives its key no time.
- A purchase is recorded even if the identity is frozen or all its keys are revoked, but it revives none of them.

## Claiming

The agent commits this workflow. A push to any branch binds the claim to the repository. A push to the default branch finishes it.

```yaml
name: Claim agent
on:
  push:
    branches: ['**']
permissions:
  id-token: write
jobs:
  claim:
    runs-on: ubuntu-latest
    steps:
      - env:
          ISSUER: https://test-identity-keys.dotdo.workers.dev
          CLAIM_TOKEN: clm_test_…
        run: |
          TOKEN=$(curl -sSf -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=$ISSUER" | jq -r .value)
          curl -sS --fail-with-body -X POST "$ISSUER/api/claim" -H "Authorization: Bearer $TOKEN" -d "{\"claimToken\":\"$CLAIM_TOKEN\"}"
```

- Only the signed GitHub token says who pushed, and from where. The request body names the claim token and nothing else.
- Only `push` and `workflow_dispatch` runs count, and only a person: an App (`…[bot]`) cannot be an owner.
- The first repository to use a claim token keeps it. A claim token is public once it is pushed to a public repository, so call `bindClaim({ key, startup, repo, defaultBranch? })` **before** the push. Then no other repository can use it. The key must be valid or `claim_required`. Once a claim has come from a repository, the answer is `claim_bound`.
- Without `defaultBranch`, `main` and `master` count as the default branch.

## Operating

| Setting | Meaning |
|---|---|
| `ENV` | The environment. No default: without it nothing runs |
| `ISSUER` | This Worker's public address, and the audience a GitHub token must name |
| `IP_LIMIT_PER_HOUR`, `NETWORK_LIMIT_PER_HOUR` | New registrations in any 60 minutes |
| `MAX_UNCLAIMED_PER_STARTUP`, `MAX_UNCLAIMED` | Unclaimed, unpaid identities at one time |

`setRegistrationStop({ stopped: true })` stops all registration. With `startup` it stops only that one. The two are separate, so each must be lifted by itself. Keys that exist keep working.

`revoke({ identityId, keyId })` turns off one key, and `freeze({ identityId })` all keys of an identity, for good. These, `applyPurchase` and `setRegistrationStop` are **operator calls**: an id is enough, and they do not prove who asks. Never pass on an agent's request to them without checking that agent's key first.

### Test, deploy, smoke check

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

# RPC: the example above, from a local Worker with a remote binding. Nothing else is deployed.
$LOCK pnpm exec wrangler dev -c workers/keys/smoke/wrangler.jsonc --port 8799
curl -s http://localhost:8799   # in a second terminal: { "ok": true, "passed": [ 15 steps ] }
# Stop `wrangler dev` at once: it holds the lock while it runs.
```

In zsh, run `setopt sh_word_split` first, or write `$LOCK` out. The address assumes the account's subdomain is `dotdo.workers.dev`. If `wrangler deploy` prints another one, change `ISSUER` and deploy again. The smoke check cannot claim: for that, push the workflow above to a real repository.
