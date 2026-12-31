// Disconnected workerd only. No deployment, DNS lookup, live WorkOS,
// operator configuration or browser. Test drivers are never staged.
import assert from 'node:assert/strict'
import {createRequire} from 'node:module'
import {existsSync,mkdtempSync,readFileSync,rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {build} from 'esbuild'

const require=createRequire(import.meta.url)
const {Miniflare}=createRequire(require.resolve('wrangler'))('miniflare')
const stage=process.argv[2]
async function source(name,entry) {
  if (stage) return readFileSync(join(stage,name,'worker.mjs'),'utf8')
  return (await build({entryPoints:[entry],bundle:true,write:false,format:'esm',
    platform:'browser',external:['cloudflare:workers','node:*'],logLevel:'silent'})).outputFiles[0].text
}
const oauth=await source('oauth','worker/linked-issuer.ts')
const singleOnly=stage && !existsSync(join(stage,'auth'))
const auth=singleOnly?null:await source('auth','workers/auth/linked.ts')
if (stage) {
  const manifest=name=>JSON.parse(readFileSync(join(stage,name,'wrangler.json'),'utf8'))
  const oa=manifest('oauth')
  const base={main:'worker.mjs',compatibility_date:'2025-01-01',compatibility_flags:['nodejs_compat'],
    workers_dev:false,preview_urls:false,no_bundle:true,observability:{enabled:false}}
  assert.match(oa.name,/^id-linked-oauth-[a-f0-9]{12}$/)
  assert.deepEqual(oa,{...base,name:oa.name,
    services:[{binding:'TEST_APPROVAL',service:oa.name.replace('-oauth-','-authority-'),entrypoint:'TestApproval'}],
    durable_objects:{bindings:[{name:'TEST_IDENTITY',class_name:'TestIdentityDO'}]},
    migrations:[{tag:'private-test-v1',new_sqlite_classes:['TestIdentityDO']}]})
  if (!singleOnly) assert.deepEqual(manifest('auth'),{...base,name:oa.name.replace('-oauth-','-auth-'),
    services:[{binding:'OAUTH',service:oa.name,entrypoint:'AuthService'}]})
}

const issuer='https://issuer.private.test'
const policy={generation:crypto.randomUUID(),environment:'test',providerEnvironment:'test',privateIngress:true,issuer,
  clientId:'client_test',validUntil:Date.now()+600000,registeredCallback:issuer+'/api/callback'}
let current=policy,unexpected=0,exchanges=0
const reject=()=>{unexpected++;return new Response(null,{status:403})}
async function provider(request) {
  if (request.url!=='https://api.workos.com/user_management/authenticate' || request.method!=='POST' ||
      request.headers.has('cookie') || request.headers.has('cf-ray')) return reject()
  const query=new URLSearchParams(await request.text())
  if (query.get('client_id')!==policy.clientId || !['org','none'].includes(query.get('code'))) return reject()
  exchanges++
  return Response.json({access_token:'offline',user:{id:'user_test',email:'offline@example.invalid'},
    ...(query.get('code')==='org'?{organization_id:'org_test'}:{})})
}
const registry=`
  import {WorkerEntrypoint} from 'cloudflare:workers'
  export class TestApproval extends WorkerEntrypoint {
    async current(){return (await this.env.CONTROL.fetch('https://control.invalid')).json()}
  }
  export default {fetch:()=>new Response(null,{status:404})}
`
// Simulate the Cloudflare edge once, before the trusted linked Worker.
// Service callers below use only their original inbound Request.
const edge=`
  export default {fetch(request,env){
    const headers=new Headers(request.headers)
    headers.set('host',headers.get('x-test-host')??new URL(request.url).host)
    headers.delete('x-test-host')
    if(headers.has('x-test-origin')) headers.set('origin',headers.get('x-test-origin'))
    headers.delete('x-test-origin')
    headers.set('cf-ray','test-trace')
    return env.GATEWAY.fetch(new Request(request,{headers,cf:{colo:'TEST',hostMetadata:{synthetic:true}},redirect:'manual'}))
  }}
`
const gateway=`
  export default {async fetch(request,env) {
    const {pathname}=new URL(request.url)
    if(pathname==='/account'||pathname.startsWith('/orders/')){
      const result=await env.AUTH.authenticateRequest(request)
      return Response.json(result,{status:result.ok?200:result.status})
    }
    return env.OAUTH.fetch(request)
  }}
`
// A transparent test hop after AuthRPC checks the wire Request, not an
// application-supplied host argument, then passes it to the original OAUTH.
const trace=`
  import {WorkerEntrypoint} from 'cloudflare:workers'
  export class Trace extends WorkerEntrypoint {
    verifyRequest(r){
      if(!(r instanceof Request)||r.cf?.colo!=='TEST'||!r.cf?.hostMetadata?.synthetic||
         r.headers.get('cf-ray')!=='test-trace'||r.headers.get('host')!==new URL(r.url).hostname)
        throw Error('Missing original edge context')
      return this.env.ISSUER.verifyRequest(r)
    }
  }
  export default {fetch:()=>new Response(null,{status:404})}
`
const common={modules:true,compatibilityDate:'2025-01-01',compatibilityFlags:['nodejs_compat'],outboundService:reject}
const root=mkdtempSync(join(tmpdir(),'linked-login-'))
const named=(name,entrypoint)=>({name,entrypoint})
let runtime,app,bindings
async function start(enabled=true,mode='single') {
  const legacy=mode==='legacy',single=mode==='single'
  if (runtime) await runtime.dispose()
  runtime=new Miniflare({host:'127.0.0.1',cf:false,durableObjectsPersist:root,workers:[
    {...common,name:'issuer',script:oauth,durableObjects:{TEST_IDENTITY:{className:'TestIdentityDO',useSQLite:true}},
      serviceBindings:{TEST_APPROVAL:named('registry','TestApproval')},
      ...(enabled?{bindings:{TEST_WORKOS_CLIENT_ID:'client_test',TEST_WORKOS_API_KEY:'sk_test_offline'},
        outboundService:provider}:{})},
    {...common,name:'registry',script:registry,serviceBindings:{CONTROL:()=>Response.json(current)}},
    ...(single?[]:[
      {...common,name:'auth',script:auth,serviceBindings:{OAUTH:named('trace','Trace')}},
      {...common,name:'trace',script:trace,serviceBindings:{ISSUER:named('issuer','AuthService')}},
    ]),
    {...common,name:'gateway',script:legacy?gateway.replace('env.OAUTH.fetch','env.AUTH_HTTP.fetch'):gateway,
      serviceBindings:legacy?{AUTH:named('auth','AuthRPC'),AUTH_HTTP:'issuer'}:
        {AUTH:single?'issuer':'auth',OAUTH:named('issuer','AuthService')}},
    {...common,name:'edge',script:edge,serviceBindings:{GATEWAY:'gateway',SETUP:named('issuer','IdentitySetup'),
      AUTH:single?'issuer':named('auth','AuthRPC'),OAUTH:named('issuer','AuthService')}},
  ]})
  app=await runtime.getWorker('edge')
  bindings=await runtime.getBindings('edge')
}
const value=(r,name)=>r.headers.getSetCookie().find(v=>v.startsWith(name+'='))?.split(';')[0]
async function visit(url,status,cookie='',extra={},method='GET') {
  const response=await app.fetch(url,{method,headers:{cookie,...(extra.origin?{'x-test-origin':extra.origin}:extra)},redirect:'manual'})
  assert.equal(response.status,status,method+' '+new URL(url).pathname)
  if (status>=400) {
    assert.equal(response.headers.has('location'),false)
    assert.equal(response.headers.has('set-cookie'),false)
  }
  return response
}
async function exchange(origin,code='none',alias='/login') {
  const login=await visit(origin+alias,302,'',{'x-forwarded-host':'unrelated.example','forwarded':'host=other.test'})
  const marker=value(login,'__Host-id-test')
  assert.ok(marker)
  const destination=new URL(login.headers.get('location'))
  assert.equal(destination.searchParams.get('redirect_uri'),policy.registeredCallback)
  const providerReturn=policy.registeredCallback+'?code='+code+'&state='+destination.searchParams.get('state')
  const result=await visit(providerReturn,302)
  const ticket=result.headers.get('location')
  assert.equal(new URL(ticket).origin,origin)
  assert.equal(new URL(ticket).pathname,'/callback')
  assert.equal(result.headers.has('set-cookie'),false)
  return {providerReturn,marker,ticket}
}
async function signIn(origin,code,alias) {
  const {providerReturn,marker,ticket}=await exchange(origin,code,alias)
  await visit(providerReturn,403)
  const result=await visit(ticket,302,marker)
  await visit(ticket,403,marker)
  assert.equal(result.headers.get('location'),origin+'/account')
  const auth=value(result,'__Host-auth')
  assert.ok(auth)
  assert.equal(result.headers.getSetCookie().length,2)
  for (const header of result.headers.getSetCookie()) {
    assert.ok(header.includes('Path=/; Secure; HttpOnly; SameSite=Lax'))
    assert.ok(!header.toLowerCase().includes('domain='))
  }
  const user={id:'user_test',...(code==='org'?{organizationId:'org_test'}:{})}
  assert.deepEqual(await (await visit(origin+'/account',200,auth)).json(),{ok:true,user})
  assert.deepEqual(await (await visit(origin+'/api/session',200,auth)).json(),
    {user,...(code==='org'?{organizationId:'org_test'}:{})})
  return auth
}
const first='https://hq.sb',second='https://io.sb',deep='https://a.b.c.hq.sb'
try {
  await start(false)
  await visit(first+'/login',403)
  assert.equal((await bindings.SETUP.initialize()).ready,true)
  await visit(first+'/login',403)
  assert.equal((await bindings.AUTH.authenticateRequest({url:first+'/account'})).ok,false)
  assert.equal((await bindings.OAUTH.verifyRequest({url:first+'/account'})).valid,false)
  await assert.rejects(async()=>bindings.AUTH.authenticate(null,'auth=test.test.test'))
  await assert.rejects(async()=>bindings.OAUTH.verifyToken('test.test.test'))
  await start()
  for (const url of ['http://hq.sb/login',first+':444/login',first+'./login',
      first+'/login?continue=https://unrelated.example',issuer+'/login',first+'/api/callback'])
    await visit(url,403)
  await visit(first+'/login',403,'',{'x-test-host':'other.test'})
  await visit(first+'/login',403,'',{authorization:'Bearer invalid'})
  await visit(first+'/api/session',401)
  await visit(first+'/account',401)
  const crossed=await exchange(first)
  await visit(crossed.ticket.replace(first,second),403,crossed.marker)
  await visit(crossed.ticket,403,crossed.marker)
  const wrong=await exchange(second)
  await visit(wrong.ticket,403,'__Host-id-test='+crypto.randomUUID())
  await visit(wrong.ticket,403,wrong.marker)
  const duplicate=await exchange(first)
  await visit(duplicate.ticket,403,duplicate.marker+'; __Host-id-test.0=other')
  const a=await signIn(first,'none','/auth')
  const b=await signIn(second,'org')
  const c=await signIn(deep,'none')
  await start()
  for(const [site,session] of [[first,b],[second,a],[deep,a],[first,c]]) {
    await visit(site+'/account',401,session)
    await visit(site+'/api/session',401,session)
  }
  for(const input of [a+'; '+a,a+'; auth=legacy',a+'; __Host-auth.0=x',a.replace('__Host-auth=','auth=')])
    await visit(first+'/account',401,input)
  await visit(first+'/orders/offline',200,a)
  await visit(first+'/logout',403,a,{origin:second},'POST')
  await visit(first+'/account',200,a)
  const out=await visit(first+'/logout',200,a,{origin:first},'POST')
  assert.ok(out.headers.get('set-cookie')?.startsWith('__Host-auth=;'))
  if (!singleOnly) {
    await start(true,'split')
    assert.equal((await (await runtime.getWorker('auth')).fetch(first+'/account')).status,404)
    await visit(second+'/account',200,b)
  }
  // Reopen with named AUTH and default HTTP issuer bindings too.
  await start(true,singleOnly?'single':'legacy')
  await visit(first+'/account',401,a)
  await visit(second+'/account',200,b)
  const pending=await exchange(second)
  current=null
  await visit(second+'/account',401,b)
  // A new service approval must have a fresh lease. Never replay an old policy.
  current={...policy,generation:crypto.randomUUID()}
  await visit(pending.ticket,403,pending.marker)
  await visit(second+'/account',401,b)
  for (current of [null,{...policy,generation:''},{...policy,origin:first},{...policy,validUntil:Date.now()-1},
      {...policy,providerEnvironment:'production'},{...policy,privateIngress:false}]) {
    await visit(first+'/login',403)
    await visit(deep+'/account',401,c)
  }
  assert.equal(exchanges,7)
  assert.equal(unexpected,0)
  console.log('Linked HTTPS Test sign-in, original Request metadata, isolated domains and revocation verified offline.')
} finally {
  if(runtime) await runtime.dispose()
  rmSync(root,{recursive:true,force:true})
}
