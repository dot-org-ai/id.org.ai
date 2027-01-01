import { expect, it } from 'vitest'
import { smoke } from '../smoke'
import { env } from './helpers'

it('the hosted smoke check passes against this issuer', async () => {
  expect(await smoke(env)).toHaveLength(15)
})
