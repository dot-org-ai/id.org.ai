// Run through wrangler-lock. No remote transport or provider registration.
// Only this local harness has a key provisioning driver or generated grants.
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { build } from 'esbuild'

const require = createRequire(import.meta.url)
const { Miniflare } = createRequire(require.resolve('wrangler'))('miniflare')
const origin = 'https://buyer.private.test'
const issuer = 'https://issuer.private.test'
const client = 'client_private'
const subject = 'user_private'
const organization = 'org_private'
const approval = {
  clientId: client, origin, issuer, organization, environment: 'test', providerEnvironment: 'test',
  privateIngress: true, binding: 'sandbox-owner-v1', validUntil: Date.now() + 300000,
  registeredCallback: issuer + '/api/callback',
}
const compile = async entry => (await build({
  ...(typeof entry === 'string' ? { entryPoints: [entry] } : { stdin: entry }),
  platform: 'browser', format: 'esm', write: false, bundle: true,
  external: ['cloudflare:workers', 'node:*'], logLevel: 'silent',
})).outputFiles[0].text

const driver = await compile({ resolveDir: process.cwd(), contents: `
  import { generateSigningKey, serializeSigningKey } from './src/sdk/jwt/signing'
  export default { async fetch(request, env) {
    const url = new URL(request.url)
    if (url.hostname === 'driver.invalid') {
      if (url.pathname === '/seed') {
        const store = env.OBJECTS.get(env.OBJECTS.idFromName('private-login'))
        await store.oauthStorageOp({op:'put',key:'private-test-signing-keys',
          value:[await serializeSigningKey(await generateSigningKey())]})
        return new Response(null,{status:204})
      }
      if (url.pathname === '/negative') {
        const result = await env.CLOSED.authenticate(null,'auth=test.test.test')
        const direct = await env.ISSUER.verifyToken('test.test.test')
        const denied = !result.ok && result.status === 401 && result.error === 'Invalid token' && direct.valid === false
        return new Response(null,{status:denied ? 200 : 500})
      }
      const service = url.pathname === '/missing' ? env.MISSING : env.AUTH
      const result = await service.authenticate(null, request.headers.get('cookie'))
      if (url.pathname === '/missing') return new Response(null,{status:result.status})
      return new Response(null,{status:result.ok && result.user.id==='user_private' &&
        result.user.organizationId==='org_private' ? 200 : 401})
    }
    const headers = new Headers(request.headers)
    headers.set('host',url.host)
    if (request.method === 'POST') headers.set('origin',url.origin)
    return env.AUTH_HTTP.fetch(new Request(request,{headers,redirect:'manual'}))
  }}
` })
const registry = `
  import { WorkerEntrypoint } from 'cloudflare:workers'
  export class Registry extends WorkerEntrypoint {
    async current() {
      return (await this.env.CONTROL.fetch('https://control.invalid/')).json()
    }
  }
  export default {fetch:()=>new Response(null,{status:404})}
`
let current = approval, exchanges = 0
const workos = async request => {
  if (request.url !== 'https://api.workos.com/user_management/authenticate' ||
      request.method !== 'POST') return new Response(null, {status: 403})
  const params = new URLSearchParams(await request.text())
  if (params.get('client_id') !== client || params.get('code') !== 'test-code' ||
      params.get('client_secret') !== 'sk_test_offline') return new Response(null, {status: 403})
  exchanges++
  return Response.json({ user: {id: subject, email: 'test@example.invalid'}, organization_id: organization,
    access_token: 'offline', authentication_method: 'GitHubOAuth' })
}
const isolated = {modules: true, compatibilityDate: '2025-01-01', compatibilityFlags: ['nodejs_compat'],
  outboundService: () => new Response(null, {status: 403})}
const stage = process.argv[2]
const staged = name => readFileSync(join(stage,name,'worker.mjs'),'utf8')
const auth = stage ? staged('auth') : await compile('workers/auth/private.ts')
const closed = stage ? staged('oauth') : await compile('worker/private-transport.ts')
const oauth = await compile('worker/private-issuer.ts')
const mf = new Miniflare({host: '127.0.0.1', cf: false, workers: [
  {...isolated, name: 'driver', script: driver,
    durableObjects: {OBJECTS: {className: 'IdentityDO', scriptName: 'issuer'}},
    serviceBindings: {AUTH_HTTP: 'issuer', AUTH: {name:'auth',entrypoint:'AuthRPC'},
      CLOSED: {name:'closed',entrypoint:'AuthRPC'}, ISSUER: {name:'unbound',entrypoint:'AuthService'},
      MISSING: {name:'missing',entrypoint:'AuthRPC'}}},
  {...isolated, name: 'closed', script: auth, serviceBindings: {OAUTH: {name:'unbound',entrypoint:'AuthService'}}},
  {...isolated, name: 'auth', script: auth, serviceBindings: {OAUTH: {name:'issuer',entrypoint:'AuthService'}}},
  {...isolated, name: 'missing', script: auth},
  {...isolated, name: 'registry', script: registry, serviceBindings: {CONTROL: () => Response.json(current)}},
  {...isolated, name: 'unbound', script: closed},
  {...isolated, name: 'issuer', script: oauth, durableObjects: {TEST_IDENTITY: 'IdentityDO'},
    bindings: {TEST_WORKOS_CLIENT_ID: client, TEST_WORKOS_API_KEY: 'sk_test_offline'},
    serviceBindings: {TEST_APPROVAL: {name:'registry',entrypoint:'Registry'}}, outboundService: workos},
]})
try {
  const app = await mf.getWorker('driver')
  const visit = (url, cookie = '', method = 'GET') => app.fetch(url,{method,headers:{cookie},redirect:'manual'})
  const cookie = (r, name) => r.headers.getSetCookie().find(s=>s.startsWith(name+'='))?.split(';')[0] ?? ''
  const check = async (url, status, credential = '', method = 'GET') => {
    const r = await visit(url, credential, method)
    assert.equal(r.status, status, new URL(url).pathname)
    return r
  }
  assert.equal((await (await mf.getWorker('unbound')).fetch(origin+'/login')).status,403)
  assert.equal((await (await mf.getWorker('auth')).fetch(origin+'/api/session')).status,404)
  assert.equal((await (await mf.getWorker('unbound')).fetch(origin+'/api/session')).status,403)
  await check('https://driver.invalid/negative',200)
  await check('https://driver.invalid/seed',204)
  const start = await check(origin+'/login',302)
  const marker = cookie(start,'__Host-id-test')
  const destination = new URL(start.headers.get('location'))
  assert.equal(destination.searchParams.get('redirect_uri'),approval.registeredCallback)
  const callback = approval.registeredCallback+'?code=test-code&state='+destination.searchParams.get('state')
  const exchange = await check(callback,302)
  await check(callback,403)
  const redeem = exchange.headers.get('location')
  await check(redeem,403)
  const result = await check(redeem,302,marker)
  await check(redeem,403,marker)
  assert.equal(result.headers.get('location'),origin+'/account')
  const jwt = cookie(result,'auth')
  await check('https://driver.invalid/verify',200,jwt)
  await check('https://driver.invalid/missing',503,jwt)
  await check(origin+'/api/session',200,jwt)
  await check(origin+'/logout',200,jwt,'POST')
  await check('https://driver.invalid/verify',401,jwt)
  await check(origin+'/api/session',401,jwt)
  current = null
  await check(origin+'/login',403)
  assert.equal(exchanges,1)
  console.log('Private HTTP, AuthRPC, AuthService, approval RPC and IdentityDO verified with one simulated exchange')
} finally {
  await mf.dispose()
}
