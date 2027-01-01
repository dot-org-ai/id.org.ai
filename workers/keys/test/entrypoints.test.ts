/** What each service binding can reach. A binding is the only thing that separates these callers. */
import { SELF } from 'cloudflare:test'
import { describe, expect, it } from 'vitest'
import { IdentityKeys, IdentityOperator, IdentityPurchases } from '../index'
import { check, env, purchase, register } from './helpers'

const ALLOWED = {
  KEYS: [IdentityKeys, ['register', 'verify', 'issueKey', 'bindClaim']],
  PURCHASES: [IdentityPurchases, ['applyPurchase']],
  OPERATOR: [IdentityOperator, ['revoke', 'freeze', 'setRegistrationStop']],
} as const
const everyMethod = Object.values(ALLOWED).flatMap(([, methods]) => methods as readonly string[])
/** Members of the runtime's own classes (`toString` and such belong to the local stub and are never sent) and of the objects behind the entrypoints, and likely helper names. */
const OTHERS = [
  'env', 'ctx', 'fetch', 'connect', 'scheduled', 'queue', 'alarm', 'tail', 'test', 'email', 'prototype', 'dup', 'then',
  'gate', 'identity', '#gate', '#identity', 'enrol', 'issue', 'bind', 'claim', 'purchase', 'reserve', 'confirm', 'release', 'setStop', 'value', 'handleClaim', 'mint',
]

describe.each(Object.entries(ALLOWED))('the %s binding', (name, [type, methods]) => {
  const binding = env[name as keyof typeof ALLOWED] as unknown as Record<string, (...args: unknown[]) => Promise<unknown>>

  it('reaches its own methods, and the class has no others to inherit', () => {
    expect(Object.getOwnPropertyNames(type.prototype).sort()).toEqual(['constructor', ...methods].sort())
    expect(Object.getPrototypeOf(type).name).toBe('WorkerEntrypoint')
  })

  it('reaches nothing else', async () => {
    const r = await register()
    const args = { ...purchase(r.id), key: r.key, keyId: r.keyId, stopped: true }
    for (const member of [...everyMethod, ...OTHERS].filter((m) => !(methods as readonly string[]).includes(m))) {
      await expect((async () => binding[member](member === 'fetch' ? 'https://x.example' : args))(), member).rejects.toThrow()
    }
    for (const field of ['env', 'ctx']) await expect((async () => await (binding[field] as unknown as Record<string, unknown>).ENV)(), field).rejects.toThrow()
    expect(await check(r.key)).toMatchObject({ valid: true, expiresAt: r.expiresAt })
    await register() // and nothing was stopped
  })
})

it('the public entrypoint has no methods', async () => {
  const r = await register()
  for (const member of everyMethod) {
    await expect((async () => (SELF as unknown as Record<string, (input: unknown) => Promise<unknown>>)[member]({ key: r.key, identityId: r.id }))(), member).rejects.toThrow()
  }
  expect(await check(r.key)).toMatchObject({ valid: true })
})
