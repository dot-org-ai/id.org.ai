/** Output fit for a CI log: no tokens, codes or secrets, not even local ones. */
import type { Writable } from 'node:stream'

const ANSI = '\\x1b\\[[0-9;]*m'
// Where a token can start: not inside a word, but directly after a URL-encoded
// character (%3Dat_…), an escaped newline or a colour.
const START = `(?<=%[0-9A-Fa-f]{2}|\\\\[nrt]|${ANSI}|(?<![A-Za-z0-9_]))`
// A diff can colour the middle of a token, and a message can cut its end off.
const TOKEN = new RegExp(`${START}(hly_sk|sk|oai|ses|clm|rsm|at|rt|ac|cs|dc)_((?:[\\w-]|${ANSI})+)`, 'g')
const JWT = new RegExp(`${START}eyJ((?:[\\w.-]|${ANSI})+)`, 'g')
const USER_CODE = /\b[A-Z0-9]{4}-[A-Z0-9]{4}\b/g

const colours = (text: string) => (text.match(new RegExp(ANSI, 'g')) ?? []).join('')

export function redact(text: string): string {
  return text
    .replace(TOKEN, (_, prefix: string, rest: string) => `${prefix}_[redacted]${colours(rest)}`)
    .replace(JWT, (_, rest: string) => `[redacted JWT]${colours(rest)}`)
    .replace(USER_CODE, '[redacted code]')
}

/** Everything the test run prints goes through `redact`: failures, their diffs, and the servers' log. */
export function redactOutput(...streams: Writable[]): void {
  for (const stream of streams) {
    const write = stream.write.bind(stream) as (chunk: unknown, ...rest: unknown[]) => boolean
    stream.write = ((chunk: unknown, ...rest: unknown[]) => write(typeof chunk === 'string' ? redact(chunk) : chunk instanceof Uint8Array ? redact(Buffer.from(chunk).toString()) : chunk, ...rest)) as typeof stream.write
  }
}
