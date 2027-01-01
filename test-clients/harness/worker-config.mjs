/** worker/wrangler.jsonc, so the local issuer runs with production's settings. JSON with comments is JavaScript. */
import { readFileSync } from 'node:fs'
import { runInNewContext } from 'node:vm'

const text = readFileSync(new URL('../../worker/wrangler.jsonc', import.meta.url), 'utf8')
export const config = JSON.parse(JSON.stringify(runInNewContext(`(${text}\n)`)))
export const { vars } = config
