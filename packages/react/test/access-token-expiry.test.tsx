import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { act, render } from '@testing-library/react'
import { IdProvider } from '../src/provider'
import { useAuth } from '../src/hooks/use-auth'

const TTL = 300
const b64 = (o: object) => btoa(JSON.stringify(o)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
const jwt = (exp: number) => `${b64({ alg: 'none' })}.${b64({ exp })}.sig`
const expOf = (t: string) => JSON.parse(atob(t.split('.')[1]!)).exp as number
const nowS = () => Math.floor(Date.now() / 1000)

let auth: ReturnType<typeof useAuth>
let tokenFetches = 0
/** Seconds the next token the server hands out has left (it may serve a cached one). */
let left = TTL

function Probe() {
  auth = useAuth()
  return null
}

const tick = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms))

async function mount() {
  render(
    <IdProvider clientId='app_test' baseUrl='https://id.org.ai'>
      <Probe />
    </IdProvider>,
  )
  await tick(50) // session
  await tick(50) // first token
  expect(auth.accessToken).toBeTruthy()
}

describe('getAccessToken never returns an expired token', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    tokenFetches = 0
    left = TTL
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        if (url.includes('/api/session')) return Response.json({ user: { id: 'user_1' }, organizationId: null })
        tokenFetches++
        return Response.json({ token: jwt(nowS() + left) })
      }),
    )
  })
  afterEach(() => {
    vi.useRealTimers()
    vi.unstubAllGlobals()
  })

  it('fetches a new one after the machine slept past expiry (no timer ran)', async () => {
    await mount()
    vi.setSystemTime(Date.now() + (TTL + 176) * 1000)
    const token = await auth.getAccessToken()
    expect(expOf(token)).toBeGreaterThan(nowS())
  })

  it('goes by the token\'s own exp, not by when it was fetched', async () => {
    left = 60
    await mount()
    left = TTL
    vi.setSystemTime(Date.now() + 61_000)
    expect(expOf(await auth.getAccessToken())).toBeGreaterThan(nowS())
  })

  it('keeps the accessToken on the context fresh while the page stays open', async () => {
    await mount()
    await tick(20 * 60_000)
    expect(expOf(auth.accessToken!)).toBeGreaterThan(nowS())
    expect(tokenFetches).toBeLessThan(10)
  })

  it('reuses a live token', async () => {
    await mount()
    await auth.getAccessToken()
    await auth.getAccessToken()
    expect(tokenFetches).toBe(1)
  })

  it('does not hammer the server once the session has ended', async () => {
    await mount()
    vi.mocked(fetch).mockImplementation(async () => {
      tokenFetches++
      return new Response('{}', { status: 401 })
    })
    tokenFetches = 0
    await tick(15 * 60_000)
    expect(tokenFetches).toBeLessThanOrEqual(24) // once a minute, one retry each
  })
})
