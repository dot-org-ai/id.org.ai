/**
 * The one registry of registrations: request ids, rate limits, caps
 * and the operator stop. One object, and each method runs without awaiting, so
 * concurrent calls are decided one at a time.
 */
import { DurableObject } from 'cloudflare:workers'
import { CLAIM_WINDOW_MS, ipv6Site } from './codec'
import type { Env } from './env'
import type { LimitReason, Refused } from './types'

const HOUR_MS = 60 * 60 * 1000
/** How long a repeated request id can replace an unused key. */
export const REPEAT_MS = 10 * 60 * 1000

export interface Reservation {
  /** Used only if this request id is new. */
  newId: string
  requestHash: string
  startup: string
  claimWithinSeconds: number
  ip: string
  network?: string
}

export class RegistrationGate extends DurableObject<Env> {
  #sql: SqlStorage

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env)
    this.#sql = ctx.storage.sql
    this.#sql.exec(`
      CREATE TABLE IF NOT EXISTS requests (hash TEXT PRIMARY KEY, id TEXT NOT NULL, startup TEXT NOT NULL, life INTEGER NOT NULL, at INTEGER NOT NULL);
      CREATE INDEX IF NOT EXISTS requests_at ON requests (at);
      CREATE TABLE IF NOT EXISTS hits (bucket TEXT NOT NULL, at INTEGER NOT NULL);
      CREATE INDEX IF NOT EXISTS hits_bucket ON hits (bucket, at);
      CREATE INDEX IF NOT EXISTS hits_at ON hits (at);
      CREATE TABLE IF NOT EXISTS unclaimed (id TEXT PRIMARY KEY, startup TEXT NOT NULL, until INTEGER NOT NULL);
      CREATE INDEX IF NOT EXISTS unclaimed_startup ON unclaimed (startup);
      CREATE INDEX IF NOT EXISTS unclaimed_until ON unclaimed (until);
      CREATE TABLE IF NOT EXISTS stops (startup TEXT PRIMARY KEY);
    `)
  }

  /**
   * Admit a registration, or find the one this request id already made. A new
   * place lapses soon unless `confirm` follows, so a caller killed in between
   * leaks nothing; until then the same request id finds it and can finish.
   */
  reserve(r: Reservation): { ok: true; id: string; at: number; late: boolean } | Refused<LimitReason | 'request_conflict'> {
    const now = this.#prune()
    if (this.#stopped(r.startup)) return { ok: false, reason: 'stopped' }

    const [seen] = this.#sql.exec<{ id: string; startup: string; life: number; at: number }>('SELECT id, startup, life, at FROM requests WHERE hash = ?', r.requestHash)
    if (seen) {
      if (seen.startup !== r.startup || seen.life !== r.claimWithinSeconds) return { ok: false, reason: 'request_conflict' }
      return { ok: true, id: seen.id, at: seen.at, late: now >= seen.at + REPEAT_MS }
    }

    const buckets: Array<[string, number]> = [[`ip:${r.ip}`, limit(this.env, 'IP_LIMIT_PER_HOUR')]]
    const site = ipv6Site(r.ip)
    if (site) buckets.push([`ip:${site}`, limit(this.env, 'IPV6_SITE_LIMIT_PER_HOUR')])
    if (r.network) buckets.push([`network:${r.network}`, limit(this.env, 'NETWORK_LIMIT_PER_HOUR')])
    let wait = 0
    for (const [bucket, max] of buckets) {
      const { n, oldest } = this.#sql.exec<{ n: number; oldest: number | null }>('SELECT COUNT(*) AS n, MIN(at) AS oldest FROM hits WHERE bucket = ?', bucket).one()
      if (n >= max) wait = Math.max(wait, seconds((oldest ?? now) + HOUR_MS - now))
    }
    if (wait > 0) return { ok: false, reason: 'rate_limited', retryAfterSeconds: wait }
    const full = this.#full(r.startup, now)
    if (full) return full

    for (const [bucket] of buckets) this.#sql.exec('INSERT INTO hits VALUES (?, ?)', bucket, now)
    this.#sql.exec('INSERT INTO requests VALUES (?, ?, ?, ?, ?)', r.requestHash, r.newId, r.startup, r.claimWithinSeconds, now)
    this.#sql.exec('INSERT INTO unclaimed VALUES (?, ?, ?)', r.newId, r.startup, now + 2 * REPEAT_MS)
    return { ok: true, id: r.newId, at: now, late: false }
  }

  /**
   * The identity exists: it holds its place while its free key works. No row
   * means the place was already released, by a purchase for example.
   */
  confirm(id: string, until: number): void {
    this.#sql.exec('UPDATE unclaimed SET until = ? WHERE id = ?', until, id)
  }

  /** Claimed, paid, frozen or without a live key: it gives its place back. Safe to repeat. */
  release(id: string): void {
    this.#sql.exec('DELETE FROM unclaimed WHERE id = ?', id)
  }

  /** The operator stop, for one startup or (without one) for all. */
  setStop(startup: string | undefined, stopped: boolean): void {
    if (stopped) this.#sql.exec('INSERT OR IGNORE INTO stops VALUES (?)', startup ?? '')
    else this.#sql.exec('DELETE FROM stops WHERE startup = ?', startup ?? '')
  }

  #stopped(startup: string): boolean {
    return this.#sql.exec("SELECT 1 FROM stops WHERE startup IN ('', ?)", startup).toArray().length > 0
  }

  #full(startup: string, now: number): Refused<'capacity'> | null {
    const { here, all, next } = this.#sql
      .exec<{ here: number; all: number; next: number | null }>(
        `SELECT (SELECT COUNT(*) FROM unclaimed WHERE startup = ?) AS here,
                (SELECT COUNT(*) FROM unclaimed) AS "all",
                (SELECT MIN(until) FROM unclaimed) AS next`,
        startup,
      )
      .one()
    if (here < limit(this.env, 'MAX_UNCLAIMED_PER_STARTUP') && all < limit(this.env, 'MAX_UNCLAIMED')) return null
    // A place can come free at any time, so never say more than an hour.
    return { ok: false, reason: 'capacity', retryAfterSeconds: seconds(Math.min((next ?? now) - now, HOUR_MS)) }
  }

  #prune(): number {
    const now = Date.now()
    this.#sql.exec('DELETE FROM hits WHERE at <= ?', now - HOUR_MS)
    this.#sql.exec('DELETE FROM unclaimed WHERE until <= ?', now)
    this.#sql.exec('DELETE FROM requests WHERE at <= ?', now - CLAIM_WINDOW_MS)
    return now
  }
}

function seconds(ms: number): number {
  return Math.max(1, Math.ceil(ms / 1000))
}

/** A limit that is missing or malformed stops registration instead of lifting the limit. */
function limit(env: Env, name: 'IP_LIMIT_PER_HOUR' | 'IPV6_SITE_LIMIT_PER_HOUR' | 'NETWORK_LIMIT_PER_HOUR' | 'MAX_UNCLAIMED_PER_STARTUP' | 'MAX_UNCLAIMED'): number {
  if (!/^\d{1,9}$/.test(env[name] ?? '')) throw new Error(`${name} is not set`)
  return Number(env[name])
}
