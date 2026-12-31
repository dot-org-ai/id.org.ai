// Disconnected workerd acceptance. The generated pair has no approval,
// provider, grants or login. A separate run adds disposable bindings only
// to this private local harness and checks that sessions survive a restart.
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { build } from 'esbuild'

const require = createRequire(import.meta.url)
const { Miniflare } = createRequire(require.resolve('wrangler'))('miniflare')
const stage = process.argv[2]
async function script(name, entry) {
  if (stage) return readFileSync(join(stage,name,'worker.mjs'),'utf8')
  return (await build({ entryPoints:[entry], platform:'browser', format:'esm',
    bundle:true, write:false, external:['cloudflare:workers','node:*'],logLevel:'silent' })).outputFiles[0].text
}
const oauth = await script('oauth','worker/private-persistent.ts')
const auth = await script('auth','workers/auth/private.ts')
if (stage) {
  const manifest = name => JSON.parse(readFileSync(join(stage,name,'wrangler.json'),'utf8'))
  const a = manifest('auth'), o = manifest('oauth')
  const base = { main:'worker.mjs', compatibility_date:'2025-01-01', compatibility_flags:['nodejs_compat'],
    workers_dev:false, preview_urls:false, no_bundle:true, observability:{enabled:false} }
  assert.match(o.name,/^id-persistent-oauth-[a-f0-9]{12}$/)
  assert.deepEqual(o,{...base,name:o.name,
    services:[{binding:'TEST_APPROVAL',service:o.name.replace('oauth-','authority-'),entrypoint:'TestApproval'}],
    durable_objects:{bindings:[{name:'TEST_IDENTITY',class_name:'TestIdentityDO'}]},
    migrations:[{tag:'private-test-v1',new_sqlite_classes:['TestIdentityDO']}]})
  assert.deepEqual(a,{...base,name:o.name.replace('oauth-','auth-'),
    services:[{binding:'OAUTH',service:o.name,entrypoint:'AuthService'}]})
}

const origin='https://buyer.private.test', issuer='https://issuer.private.test'
const control='https://control.invalid'
const approved={clientId:'client_private',origin,issuer,organization:'org_private',environment:'test',
  providerEnvironment:'test',privateIngress:true,binding:'assigned-v1',validUntil:Date.now()+300000,
  registeredCallback:issuer+'/api/callback'}
let approval=approved, upstream=0
const controlSource=`
  import { WorkerEntrypoint } from 'cloudflare:workers'
  export class TestApproval extends WorkerEntrypoint {
    async current(){return (await this.env.CONTROL.fetch('https://control.invalid')).json()}
  }
  export default {fetch:()=>new Response(null,{status:404})}
`
const driver=`
  export default {async fetch(request,env) {
    const url = new URL(request.url)
    if(url.origin==='https://control.invalid') {
      const setup=env.SETUP
      if(url.pathname==='/initialize') return Response.json(await setup.initialize())
      if(url.pathname==='/status') return Response.json(await setup.status())
      if(url.pathname==='/verify') {
        const r=await env.AUTH.authenticate(null,request.headers.get('cookie'))
        return new Response(null,{status:r.ok ? 200 : r.status})
      }
      if(url.pathname==='/boundaries') {
        const rejected=async op=>{try{await op();return false}catch{return true}}
        const own=env.OBJECTS.getByName('private-test-identity-v1')
        const other=env.OBJECTS.getByName('other')
        const checks=[
          ()=>setup.initialize('other'),()=>setup.status({}),
          ()=>own.initialize('other'),()=>own.status('other'),()=>other.initialize(),
          ()=>own.oauthStorageOp({op:'get',key:'unrelated'}),
          ()=>own.takeOnce({key:'unrelated'}),()=>own.putBrowserSession({}),
          ()=>own.getIdentity('unrelated'),
          ()=>env.OAUTH.initialize(),()=>env.AUTH.initialize(),
        ]
        for(const check of checks) if(!await rejected(check)) return new Response(null,{status:500})
        const http=await own.fetch('https://control.invalid/setup')
        return new Response(null,{status:http.status===403 ? 204 : 500})
      }
    }
    const headers=new Headers(request.headers)
    headers.set('host',url.host)
    if(request.method==='POST') headers.set('origin',url.origin)
    return env.HTTP.fetch(new Request(request,{headers,redirect:'manual'}))
  }}
`
const disabled = () => new Response(null,{status:403})
async function intercept(r) {
  upstream++
  if (r.url!=='https://api.workos.com/user_management/authenticate' || r.method!=='POST') return disabled()
  const body=new URLSearchParams(await r.text())
  if (body.get('code')!=='offline' || body.get('client_id')!==approved.clientId) return disabled()
  return Response.json({access_token:'offline',user:{id:'user_private',email:'test@example.invalid'},
    organization_id:approved.organization})
}
const settings={modules:true,compatibilityDate:'2025-01-01',compatibilityFlags:['nodejs_compat'],outboundService:disabled}
const root=mkdtempSync(join(tmpdir(),'test-signer-'))
let runtime,app
async function start(enabled=false) {
  if (runtime) await runtime.dispose()
  runtime=new Miniflare({host:'127.0.0.1',cf:false,durableObjectsPersist:root,workers:[
    {...settings,name:'issuer',script:oauth,durableObjects:{TEST_IDENTITY:{className:'TestIdentityDO',useSQLite:true}},
      serviceBindings:{TEST_APPROVAL:{name:'registry',entrypoint:'TestApproval'}},
      ...(enabled?{bindings:{TEST_WORKOS_CLIENT_ID:approved.clientId,TEST_WORKOS_API_KEY:'sk_test_offline'},
        outboundService:intercept}:{})},
    {...settings,name:'auth',script:auth,serviceBindings:{OAUTH:{name:'issuer',entrypoint:'AuthService'}}},
    {...settings,name:'registry',script:controlSource,serviceBindings:{CONTROL:()=>Response.json(enabled?approval:null)}},
    {...settings,name:'driver',script:driver,durableObjects:{
      OBJECTS:{className:'TestIdentityDO',scriptName:'issuer',useSQLite:true}},
      serviceBindings:{SETUP:{name:'issuer',entrypoint:'IdentitySetup'},HTTP:'issuer',
        OAUTH:{name:'issuer',entrypoint:'AuthService'},AUTH:{name:'auth',entrypoint:'AuthRPC'}}},
  ]})
  app=await runtime.getWorker('driver')
}
async function visit(url,status,cookie='',method='GET') {
  const r=await app.fetch(url,{method,headers:{cookie},redirect:'manual'})
  assert.equal(r.status,status,new URL(url).pathname)
  return r
}
const cookieFrom=(r,name)=>r.headers.getSetCookie().find(c=>c.startsWith(name+'='))?.split(';')[0]??''
async function report(url='/status') {
  const value=await (await visit(control+url,200)).json()
  assert.deepEqual(Object.keys(value).sort(),['bootstrapped','fingerprint','ready'])
  return value
}

try {
  await start()
  await visit(origin+'/initialize',403)
  await visit(origin+'/login',403)
  await visit(control+'/verify',401,'auth=test.test.test')
  await visit(control+'/boundaries',204)
  assert.deepEqual(await report(),{bootstrapped:false,ready:false,fingerprint:null})
  const receipts=await Promise.all(Array.from({length:6},()=>report('/initialize')))
  const first=receipts[0]
  assert.equal(first.bootstrapped,true)
  assert.equal(first.ready,true)
  assert.match(first.fingerprint,/^[0-9a-f]{64}$/)
  for (const r of receipts) assert.deepEqual(r,first)
  await start()
  assert.deepEqual(await report(),first)
  assert.deepEqual(await report('/initialize'),first)
  await visit(origin+'/login',403)
  await visit(origin+'/api/session',403)
  await visit(control+'/verify',401,'auth=test.test.test')
  assert.equal(upstream,0)

  // Local only. No activation code, registry or provider credentials enter
  // either staged Worker bundle or configuration.
  await start(true)
  const begin=await visit(origin+'/login',302)
  const marker=cookieFrom(begin,'__Host-id-test')
  const state=new URL(begin.headers.get('location')).searchParams.get('state')
  await start(true)
  const result=await visit(issuer+'/api/callback?code=offline&state='+state,302)
  const redirect=await visit(result.headers.get('location'),302,marker)
  const cookie=cookieFrom(redirect,'auth')
  await start(true)
  await visit(origin+'/api/session',200,cookie)
  await visit(control+'/verify',200,cookie)
  await visit(origin+'/logout',200,cookie,'POST')
  await start(true)
  await visit(origin+'/api/session',401,cookie)
  await visit(control+'/verify',401,cookie)
  assert.deepEqual(await report(),first)
  approval=null
  await visit(origin+'/login',403)
  assert.equal(upstream,1)
  console.log('Six initializers agreed. Identity and revocation survived cold starts. No live provider.')
} finally {
  if(runtime) await runtime.dispose()
  rmSync(root,{recursive:true,force:true})
}
