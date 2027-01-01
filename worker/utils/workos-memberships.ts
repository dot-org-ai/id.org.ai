/**
 * A person's WorkOS organization memberships, as the session privilege re-read
 * needs them (worker/utils/session.ts, security review H4): asked fresh every
 * time, with the last answer standing in briefly when WorkOS can't be asked.
 */
import type { Env } from '../types'
import { tryListUserOrgMemberships, type WorkOSOrganizationMembership } from '../../src/sdk/workos/upstream'

/**
 * How long a person's last WorkOS answer may stand in when WorkOS can't be
 * asked (a 429, a 5xx, a network error). Past it the answer is "none".
 */
export const LAST_KNOWN_MAX_AGE_MS = 5 * 60 * 1000
/** How many people's last answers one isolate remembers. */
const LAST_KNOWN_MAX_PEOPLE = 1000

/** Each person's last WorkOS answer, per isolate. */
const lastKnown = new Map<string, { at: number; rows: WorkOSOrganizationMembership[] }>()

/** Drop every remembered answer (tests). */
export function clearLastKnownMemberships(): void {
  lastKnown.clear()
}

/**
 * The person's WorkOS memberships. WorkOS is asked every time, so a change
 * there shows on the very next call. When it can't be asked, the last answer
 * stands in for up to LAST_KNOWN_MAX_AGE_MS, so a 429 or an outage does not
 * strip every admin; with no recent answer the result is empty (fails closed).
 * The memory is per isolate: one that has not seen the person recently has
 * nothing to fall back on.
 */
export async function membershipsOrLastKnown(env: Env, workosUserId: string): Promise<WorkOSOrganizationMembership[]> {
  if (!workosUserId || !env.WORKOS_API_KEY) return []
  const rows = await tryListUserOrgMemberships(env.WORKOS_API_KEY, workosUserId)
  const now = Date.now()
  if (rows) {
    // Re-insert so the map stays in least-recently-answered order.
    lastKnown.delete(workosUserId)
    lastKnown.set(workosUserId, { at: now, rows })
    if (lastKnown.size > LAST_KNOWN_MAX_PEOPLE) {
      const oldest = lastKnown.keys().next()
      if (!oldest.done) lastKnown.delete(oldest.value)
    }
    return rows
  }
  const last = lastKnown.get(workosUserId)
  if (last && now - last.at <= LAST_KNOWN_MAX_AGE_MS) {
    console.warn(JSON.stringify({ event: 'session.privilege.stale', ageMs: now - last.at }))
    return last.rows
  }
  console.warn(JSON.stringify({ event: 'session.privilege.unavailable' }))
  return []
}
