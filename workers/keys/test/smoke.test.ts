import { expect, it } from 'vitest'
import { smoke } from '../smoke'
import { keys } from './helpers'

it('the hosted smoke check passes against this issuer', async () => {
  expect(await smoke(keys)).toHaveLength(15)
})
