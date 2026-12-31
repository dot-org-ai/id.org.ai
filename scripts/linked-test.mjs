// Fresh closed Test services only. No route list or host configuration.
// TEST_APPROVAL is the private service policy and returns null until enabled.
import { stage, suffix, worker } from './stage-private.mjs'

const issuer='id-linked-oauth-'+suffix
const [mode,...extra]=process.argv.slice(5)
if (extra.length || mode!==undefined && mode!=='--single') throw Error('Unexpected staging mode')
const services=[
  ['oauth','worker/linked-issuer.ts',['AuthService','IdentitySetup','TestIdentityDO','default'],{
    ...worker,name:issuer,
    services:[{binding:'TEST_APPROVAL',service:'id-linked-authority-'+suffix,entrypoint:'TestApproval'}],
    durable_objects:{bindings:[{name:'TEST_IDENTITY',class_name:'TestIdentityDO'}]},
    migrations:[{tag:'private-test-v1',new_sqlite_classes:['TestIdentityDO']}],
  }],
  ['auth','workers/auth/linked.ts',['AuthRPC','default'],{
    ...worker,name:'id-linked-auth-'+suffix,
    services:[{binding:'OAUTH',service:issuer,entrypoint:'AuthService'}],
  }],
]
await stage(mode==='--single'?services.slice(0,1):services)
