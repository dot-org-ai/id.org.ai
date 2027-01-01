# Test identity issuer

An agent registers itself and gets a key for one startup. A person can claim the agent through GitHub. The platform checks, extends and revokes keys.

This Worker is `test-identity-keys`. It is for **Test only**: it has no production config, route or domain. What is inside may be replaced later. This page is the contract to build on. To run the Worker, see [OPERATING.md](OPERATING.md).

## Worked example

```ts
const startup = 'https://lei.example.com' // the definition's $id, compared exactly

// Monday 09:00. The free key works for 24 hours.
const r = await env.KEYS.register({ startup, claimWithinSeconds: 86400, ip, network: 'AS64500', requestId })
// { ok: true, id, keyId, key: 'ida_test_…', expiresAt, claimToken: 'clm_test_…', claimUrl }

await env.KEYS.verify({ key: r.key, startup })
// { valid: true, id, keyId, level: 'key', expiresAt }

// Monday 11:00. The agent buys 365 days.
await env.PURCHASES.applyPurchase({
  eventId, env: 'test', startup, identityId: r.id, purchaseId, offer: 'year', revision: 1,
  purchasedAt, expiresAt: purchasedAt + 365 * 86400_000,
}) // { ok: true, expiresAt }

// Later its owner claims it through GitHub. Same key, same id.
await env.KEYS.verify({ key: r.key, startup })
// { valid: true, id, keyId, level: 'account', owner }
```

`id` is the agent. It never changes. `owner` is the id of the person who claimed it. One GitHub user id always gives the same `owner`. Names and email addresses are never used to match people.

## What a key proves

| Use | Accept | Refuse |
|---|---|---|
| A free or paid call | `valid: true` | everything else, **`claim_required` too** |
| Checkout: who is buying? | `valid: true` and `claim_required`. Buy for the `id` in the answer | `unknown`, `revoked`, `expired`, `wrong_startup` |

A refund does not shorten anything: the time that was bought stays.

### The answers of `verify`

`verify({ key, startup })` asks the identity's own object each time. There is no cache, so a revoked key stops at once.

| `reason` | Meaning |
|---|---|
| `unknown` | Not a key of this issuer, or its identity was deleted |
| `wrong_startup` | The key belongs to another startup |
| `revoked` | The key was revoked, or its identity was frozen |
| `claim_required` | The free or paid time is over. Claim it or buy, and the **same key** works again. This answer also has `id` and `keyId` |
| `expired` | The time is over, and so is the claim window |

- `claimWithinSeconds` is how long an unclaimed key works. It is not how long a person has to claim.
- **The claim window** ends 30 days after registration, or 30 days after the last purchase ends if that is later. So a key that was paid for first answers `claim_required` for 30 days, then `expired`.
- After a claim, keys have no expiry and level `account`.
- An identity nobody claimed is deleted 30 days after its claim window ends. Its keys then answer `unknown`.

## These must hold

Each line is a test.

| Do this | Result |
|---|---|
| Check a key at another startup | `{ valid: false, reason: 'wrong_startup' }` |
| Revoke a key or freeze its identity, then check the key | `{ valid: false, reason: 'revoked' }`, also after a later purchase or claim |
| Call `freeze`, `revoke`, `listKeys` or `applyPurchase` on the `IdentityKeys` binding | The call fails: that entrypoint has no such method |
| Send an `eventId` again with different contents, even for another identity | `{ ok: false, reason: 'event_conflict' }` and nothing changes. If the new contents name an identity we do not know, or a startup where it has no key, the answer is `unknown` or `no_key_at_startup`, and nothing changes either |
| Buy 365 days at 11:00 for an unclaimed 24 hour key | The key still works the next day |
| Buy for a startup where the identity has no key | `no_key_at_startup`, and the event is not recorded. Correct it and send the same `eventId` |
| Claim an identity | `id` is the same before and after |
| Buy 365 days, and have a person claim on day 200 | Same `id`, the same key works, level `account` |
| Call `issueKey` or `bindClaim` knowing only an identity id | `{ ok: false, reason: 'unknown' }`: no key and no binding. Only the agent's own key is proof |
| Push the claim to a branch that is not the default | The claim is `pending`; the key is still level `key` |
| The agent of a `claim_required` key buys | The purchase goes to the `id` that `verify` gave, and the same key works again. It is **wrong** for checkout to refuse the key, or to make a new identity |
| The issuer cannot answer | `verify` **throws**. It never answers valid or invalid. Refuse paid calls |

## Bindings and types

There are three entrypoints, one for each kind of caller. A Worker can call only what its service binding names, so give each Worker only the binding it needs.

| Entrypoint | For | Methods |
|---|---|---|
| `IdentityKeys` | the platform | `register`, `verify`, `issueKey`, `revokeSelf`, `bindClaim` |
| `IdentityPurchases` | payments | `applyPurchase` |
| `IdentityOperator` | the operator | `revoke`, `freeze`, `listKeys`, `setRegistrationStop` |

```jsonc
"services": [{ "binding": "KEYS", "service": "test-identity-keys", "entrypoint": "IdentityKeys" }]
```

Over HTTP there is only `POST /api/claim`, for GitHub Actions. Agents cannot reach anything else, so the platform must offer them `register`, `issueKey`, `revokeSelf` and `bindClaim` itself.

[`types.ts`](types.ts) has every input and answer. It imports nothing. In another repo, copy it or import it at a pinned commit, and type each binding with its interface: `KEYS: IdentityKeysApi`, `PURCHASES: IdentityPurchasesApi`, `OPERATOR: IdentityOperatorApi`. All times are epoch **milliseconds**, except names that end in `Seconds`.

Deploy the issuer before any Worker that binds to it: a binding to a Worker that does not exist fails the deploy.

### When a call throws

Every method can throw, not only `verify`. Treat any throw as: the issuer is unavailable, and nobody knows if the call was done. **Do not match the message.** Ours is `identity_unavailable`, but a lost connection or a deploy throws the runtime's own text.

Use your own timeout, and send the call again: `register` with the same `requestId`, `applyPurchase` with the same `eventId`. `revoke`, `revokeSelf`, `freeze`, `bindClaim` and `setRegistrationStop` are also safe to repeat. A repeated `issueKey` makes another key.

## Registering

Success is `{ ok: true, … }`. A refusal is `{ ok: false, reason, retryAfterSeconds? }`.

| `reason` | Meaning |
|---|---|
| `rate_limited` | Too many from this address or network. IPv6 addresses count by /64, and by /48 with a higher limit. Has `retryAfterSeconds` |
| `capacity` | Too many identities with a working free key, at this startup or overall. Has `retryAfterSeconds`, at most an hour, since a place can come free at any time |
| `stopped` | The operator stopped registration. This also refuses a repeat of an earlier `requestId` |
| `request_invalid` | An input is missing or malformed. `field` names it. `claimWithinSeconds` is a whole number from 1 to 2,592,000 (30 days) |
| `request_conflict` | This `requestId` was used with another startup or time |
| `request_used` | This `requestId` can no longer be repeated |

### If the reply is lost

Send the same `requestId`, `startup` and `claimWithinSeconds` again. You get the **same identity and expiry**, with a **new key and a new claim token**. The ones you never received stop working at once. This uses no limit and makes no second identity.

It works for 10 minutes, and only until the key is used. After `verify` has answered valid or `claim_required`, or after a claim, a binding, a further key, a revoke or a freeze, the answer is `request_used`.

A purchase does not end it. If a purchase arrives for a key that nobody has shown us yet, the same `requestId` still gets a key for that identity, with the time that was bought. Then the 10 minutes do not count: the repeat works for 30 days from the first request. **After that the same `requestId` makes a new, unpaid identity**, so repeat a lost request soon.

**`requestId` is a secret.** Use at least 32 random characters and never log it. Until first use, whoever knows it can replace the key. After first use it is worth nothing. We store only its hash, and forget it after 30 days.

If several repeats run at the same moment, all succeed and only the last one's key works. Use the newest reply, or repeat once more.

## Rotating a key

Do it in this order:

1. `issueKey({ key, startup })` gives the holder of a **valid** key another one, for the same identity, startup and expiry. Both work.
2. Switch to the new key, and make one call with it.
3. `revokeSelf({ key, startup })` with the **old** key stops it.

If you stop the old key first and the new one is lost, the agent has no key.

- `revokeSelf` stops exactly the key presented, also if its time is over. It cannot name another key. If it could, somebody with one stolen key could stop all the others. This does not help an agent whose **only** key is stolen: the thief can call `issueKey` and then stop the old key. The operator can revoke the thief's key, but cannot issue a new one yet.
- Somebody with a stolen valid key can make more keys. So after a theft, the operator lists the keys with `listKeys` and revokes those that are not the agent's.
- If the key is not valid, `issueKey` has the same `reason` as `verify`.
- To use another startup, an agent registers there. That makes a separate identity.
- An identity can have 100 live keys: then `too_many_keys`. We remember 1,000 keys. After that the oldest revoked one is forgotten, and answers `unknown` instead of `revoked`.

## Purchases

- A purchase sets the expiry of that identity's keys to the later of the two. It never shortens.
- Send the same event as often as you like. It counts once.
- Events for another `env` are refused with `wrong_env`. Malformed events get `event_invalid`.
- `expiresAt` is at most 10 years after `purchasedAt`, and `purchasedAt` at most 5 minutes ahead of our clock. So times in seconds, microseconds or nanoseconds are refused.
- A paid identity no longer counts for the caps.
- Name the startup where the identity has its key. Otherwise the answer is `no_key_at_startup`.
- An `expired` identity can still be paid for, until it is deleted. Its key then works again and a person can claim it. Checkout refuses an `expired` key, so this matters only for a payment that arrives late. After the deletion the answer is `unknown`.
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
- The first repository to use a claim token keeps it. A claim token is public once it is pushed to a public repository, so call `bindClaim({ key, startup, repo, defaultBranch? })` **before** the push. Then no other repository can use it. The key must be valid or `claim_required`. For another repository than the one that has already used the token, the answer is `claim_bound`.
- Without `defaultBranch`, `main` and `master` count as the default branch. If a claim stays `pending` because the default branch has another name, call `bindClaim` with the same repository and its `defaultBranch`, then run the workflow again.

Success is `200` with `{ ok: true, status: 'claimed' | 'pending', id }`. A refusal is `{ ok: false, reason }`:

| Status | `reason` |
|---|---|
| 400 | `claim_token_invalid` |
| 401 | `github_token_required`, `github_token_invalid`, `github_token_incomplete` |
| 403 | `event_not_allowed`, `person_required`, `other_repository`, `frozen` |
| 404 | `unknown`: no such claim token, or it was replaced |
| 409 | `already_claimed`, by another person |
| 410 | `expired`: the claim window is over |
| 413 | `body_too_large`: over 16 KB |
| 503 | `github_keys_unavailable`, `identity_unavailable`. Run the workflow again |
