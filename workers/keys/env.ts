import type { RegistrationGate } from './gate'
import type { FirstWrite, IdentityObject } from './identity'

export interface Env {
  ENV: string
  ISSUER: string
  IP_LIMIT_PER_HOUR: string
  IPV6_SITE_LIMIT_PER_HOUR: string
  NETWORK_LIMIT_PER_HOUR: string
  MAX_UNCLAIMED_PER_STARTUP: string
  MAX_UNCLAIMED: string
  IDENTITIES: DurableObjectNamespace<IdentityObject>
  GATE: DurableObjectNamespace<RegistrationGate>
  FIRST: DurableObjectNamespace<FirstWrite>
}
