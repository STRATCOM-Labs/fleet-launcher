// Host-side, offline contract. Nothing here opens a channel, writes a ledger,
// supplies a task or accepts a worker receipt. Even a proposed intent has
// no effect until the existing host independently wins and verifies its CAS.
import {registered,registeredTime} from './compose-identity.mjs'
import {createHash} from 'node:crypto'
import {isPromise,isProxy} from 'node:util/types'
import {createComposeSimulation} from './compose-backend.mjs'
import {createLedger} from './claim-ledger.mjs'
import {verifiedGuard} from './storage.mjs'

const held=Object.freeze({state:'held',executable:false})
const digest=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex')
const pin=x=>typeof x==='string' && x.length===64 && /^[0-9a-f]+$/.test(x) && !/^0+$/.test(x)
const time=x=>Number.isSafeInteger(x) && x>0
function check(value){if(value!==true)throw Error('held')}
// A synchronous port must never advance on a promise. Observe rejection
// immediately, without awaiting, retrying or reading a foreign thenable.
const then=Promise.prototype.then
function sync(value){
  if(isPromise(value)){
    Reflect.apply(then,value,[undefined,()=>undefined])
    throw Error('held')
  }
  return value
}
const aborted=Object.getOwnPropertyDescriptor(AbortSignal.prototype,'aborted').get
function freeze(value){
  if(value && typeof value==='object'){
    for(const child of Object.values(value))freeze(child)
    Object.freeze(value)
  }
  return value
}
function field(obj,key){
  check(!!obj && typeof obj==='object' && !isProxy(obj))
  const d=Object.getOwnPropertyDescriptor(obj,key)
  check(d?.enumerable===true && Object.hasOwn(d,'value') && !isProxy(d.value))
  return d.value
}
function record(input,names){
  check(!!input && !isProxy(input) && Object.getPrototypeOf(input)===Object.prototype)
  const keys=names.split(' ')
  check(Reflect.ownKeys(input).length===keys.length)
  return Object.fromEntries(keys.map(k=>[k,field(input,k)]))
}
// Compare the complete normalized service without invoking getters or toJSON.
// An absent setting is never treated as proof of the required restriction.
function identical(value,want){
  if(want===null || typeof want!=='object')return check(Object.is(value,want))
  check(!!value && typeof value==='object' && !isProxy(value) &&
    Object.getPrototypeOf(value)===Object.getPrototypeOf(want) &&
    Array.isArray(value)===Array.isArray(want) &&
    Reflect.ownKeys(value).length===Reflect.ownKeys(want).length)
  if(Array.isArray(want))check(value.length===want.length)
  for(const key of Object.keys(want))identical(field(value,key),want[key])
}

// The reviewed image must contain this fixed worker entry point. The operator
// must establish its platform digest, absence of inherited credentials, volumes
// and unexpected environment, and verify effective restrictions independently.
// No image or runtime implementation is supplied by this contract.
function base(image){
  check(typeof image==='string' && image.length<=256 &&
    /^[a-z0-9]+(?:[.-][a-z0-9]+)*(?:\/[a-z0-9]+(?:[._-][a-z0-9]+)*)+@sha256:[a-f0-9]{64}$/.test(image) &&
    pin(image.slice(-64)))
  return {
    image,platform:'linux/amd64',pull_policy:'never',network_mode:'none',
    user:'65532:65532',privileged:false,read_only:true,cap_drop:['ALL'],
    security_opt:['no-new-privileges:true'],init:true,ipc:'private',
    working_dir:'/work',restart:'no',pids_limit:64,cpus:0.5,mem_limit:'256m',
    memswap_limit:'256m',logging:{driver:'none'},
    tmpfs:['/work:rw,noexec,nosuid,nodev,size=33554432,mode=0700,uid=65532,gid=65532',
      '/tmp:rw,noexec,nosuid,nodev,size=8388608,mode=0700,uid=65532,gid=65532']
  }
}
export function workerSpec(image){
  try{
    check(arguments.length===1)
    return freeze({...base(image),entrypoint:['/usr/local/bin/fleet-worker'],
      command:['--stdio-v1'],stdin_open:true,tty:false,healthcheck:{disable:true},
      shm_size:'8m',ulimits:{core:0,nofile:128}})
  }catch{return held}
}

const grantKeys='version account principal channel peer challenge plan policy epoch reservation workspace session incarnation owner approval operation claim mode slot spec issued expires authenticated isolated included legacyFenced fallback unspent clear exclusive imageVerified'
const entryKeys='id revision task scope queue profile role level lane operation stage owner receipt'
const reservationKeys='version plan epoch backend lane workspace session incarnation approval owner refId allocationHead head entry mode verified exclusive authenticated original settled clear expires'
function grant(host,approved){
  const a=record(field(host,'authorization'),grantKeys)
  check(((a.version===1 && a.account==='windows-virtual-service') ||
    (a.version===2 && registered(host,field(host,'authorization'),approved))) && a.channel==='stdio-v1' &&
    ['reserved','attached'].includes(a.mode) && a.fallback===false)
  for(const k of ['authenticated','isolated','included','legacyFenced','unspent','clear','exclusive','imageVerified'])
    check(a[k])
  const pins=[a.principal,a.peer,a.challenge,a.plan,a.policy,a.epoch,a.reservation,a.workspace,a.session,
    a.incarnation,a.owner,a.approval,a.operation,a.claim,a.slot,a.spec]
  check(pins.every(pin) && new Set(pins).size===pins.length)
  check(time(a.issued) && time(a.expires) && a.issued<a.expires &&
    pin(approved) && field(host,'approved')===approved && digest(a)===approved)
  return Object.freeze(a)
}
function reservation(raw){
  const r=record(raw,reservationKeys)
  r.entry=record(r.entry,entryKeys)
  for(const o of [r,r.entry]){
    for(const v of Object.values(o)){
      if(v===r.entry && o===r)continue
      check((typeof v==='string' && v.length<=256) || typeof v==='boolean' || time(v))
    }
  }
  return freeze(r)
}

// host.approved must be a protected pin supplied independently of the worker.
// The host authenticates the virtual service principal, exact peer incarnation,
// fresh challenge, normalized effective service, grants and canonical row under
// continuous custody. confirmIsolation must synchronously check all of them at
// the same instant, including the original storage guard. No local substitute.
// Require the original operator's frozen custody binding before any observation.
// Its signal must be revoked synchronously on ANY interruption (including
// transient changes, timeout or lost supervision), through the last read and
// use by the host. A freshly created signal cannot establish such custody.
//
// The fourth argument is an independent capability, supplied directly by the
// protected operator that admitted this exact binding. Never construct it
// from the mutable host projection. Its validator must compare the original
// object by identity, including signal, clock, peer and live authorization,
// and latch every interruption on that original signal through consumption.
// This module cannot establish the authenticity of the operator itself.
export function createWorkerIsolation(plan,lane,host,authority){
  let spent=false
  let root
  try{
    check(arguments.length===4)
    root=record(authority,'plan lane host reservation authorization approved custody space signal validate')
    check(Object.isFrozen(authority) && root.host===host && root.plan===plan &&
      root.lane===lane && typeof root.validate==='function' && pin(root.approved))
    anchored()
  }catch{spent=true}

  function anchored(){
    check(field(host,'custody')===root.custody && field(host,'authorization')===root.authorization &&
      field(host,'reservation')===root.reservation && field(host,'approved')===root.approved &&
      field(root.reservation,'space')===root.space && field(root.custody,'space')===root.space &&
      field(root.custody,'approved')===root.approved && field(root.custody,'signal')===root.signal &&
      Reflect.apply(aborted,root.signal,[])===false)
  }
  function validate(phase){
    anchored()
    check(sync(Reflect.apply(root.validate,authority,[phase]))===true)
    anchored()
  }
  async function inspect(frame){
    if(spent)return held
    spent=true
    try{
      check(arguments.length===1 && typeof lane==='string' && /^(writer|advisor|helper)-[1-3]$/.test(lane))
      anchored()
      const approved=root.approved,a=grant(host,approved)
      const attached=a.mode==='attached'
      if(attached){
        check(typeof frame==='string' && frame.length<=128 &&
          frame===JSON.stringify({version:1,kind:'ready',challenge:a.challenge}))
      }else check(frame===null)
      const h=field(host,'reservation'),confirm=field(host,'confirmIsolation')
      const keys=['port','space','expected','observe','now','confirm']
      const bound=Object.fromEntries(keys.map(k=>[k,field(h,k)]))
      check(typeof confirm==='function' && bound.expected===a.reservation)
      const portKeys=['owner','refId','snapshot','verify']
      const original=Object.fromEntries(portKeys.map(k=>[k,field(bound.port,k)]))
      const observed=[]
      const lease=field(host,'custody')
      const {signal,space,approved:leasePin}=record(lease,'signal space approved')
      check(Object.isFrozen(lease) && space===bound.space && leasePin===approved)
      function retained(){
        anchored()
        check(signal===root.signal && lease===root.custody &&
          keys.every(k=>field(h,k)===bound[k]) && field(host,'confirmIsolation')===confirm &&
          portKeys.every(k=>field(bound.port,k)===original[k]))
        grant(host,approved)
        anchored()
      }
      validate('inspect')
      retained()
      const initial=sync(bound.now.call(h))
      retained()
      if(a.version===2)check(registeredTime(host,field(host,'authorization'),approved,initial))
      check(time(initial) && a.issued<=initial && initial<a.expires)
      let r,decision,previous=initial
      function clock(){
        retained()
        const now=sync(bound.now.call(h))
        retained()
        if(a.version===2)check(registeredTime(host,field(host,'authorization'),approved,now))
        check(time(now) && now>=previous && now<a.expires)
        previous=now
        return now
      }
      async function guarded(fn,receiver,...args){
        retained()
        const value=await Reflect.apply(fn,receiver,args)
        retained()
        return value
      }
      const reader={owner:original.owner,refId:original.refId,
        snapshot:()=>guarded(original.snapshot,bound.port),
        verify:query=>guarded(original.verify,bound.port,query)}
      const projection={...bound,port:reader,now:clock,
        async observe(){
          const raw=await guarded(bound.observe,h)
          const next=reservation(raw)
          observed.push(raw)
          check(digest(next)===a.reservation)
          r=next
          return next
        },
        confirm(q,space){
          retained()
          check(space===bound.space && q.expected===a.reservation && q.entry===a.claim &&
            sync(bound.confirm.call(h,q,space))===true)
          retained()
          decision=q
          return true
        }}
      // Only a plan issued by the original planner can pass this boundary.
      const result=await createComposeSimulation(plan,projection).inspect(lane)
      retained()
      check(result.state==='simulated' && result.action===(attached?'reattach':'create') &&
        decision?.head===r.head && r.mode===a.mode && plan.digest===a.plan && plan.policy===a.policy &&
        plan.epoch===a.epoch && plan.planned<=a.issued && a.expires<=r.expires &&
        plan.backend==='compose' && plan.profile==='opencode-go' && plan.provider==='opencode' &&
        ['synthetic','public'].includes(plan.trust) && plan.slots.length<=3)
      const slot=plan.slots.find(s=>s.lane===lane)
      check(digest(slot)===a.slot && r.entry.operation===a.operation && digest(r.entry)===a.claim)
      for(const k of ['workspace','session','incarnation','owner','approval'])check(a[k]===r[k])
      const service=plan.compose.services[lane]
      identical(service,base(service.image))
      const spec=workerSpec(service.image)
      check(spec!==held && digest(spec)===a.spec)
      const effective=attached?spec:null
      function current(){
        retained()
        check(observed.length===2 && observed.every(raw=>digest(reservation(raw))===a.reservation))
        identical(field(host,'effective'),effective)
        anchored()
      }
      const binding=digest(['compose-ready/v1',approved,decision.head,a.claim,frame])
      const intent=attached?freeze({...r.entry,stage:'intent',receipt:binding}):null
      const now=clock()
      current()
      const q=freeze({...decision,now,approved,reservation:a.reservation,operation:a.operation,
        principal:a.principal,peer:a.peer,challenge:a.challenge,session:a.session,incarnation:a.incarnation,
        claim:a.claim,spec:a.spec,mode:a.mode,expires:a.expires,binding})
      check(sync(confirm.call(host,q,bound.space))===true)
      clock()
      current()
      // Isolation confirmation can overlap a withdrawal. Check the original
      // allocation at its pre-claim head, then synchronously confirm the same
      // committed claim under continuous host custody. Never readmit or write.
      const guard=verifiedGuard(bound.space,r.approval)
      check(guard.check({head:decision.allocationHead,entry:r.entry})===true)
      retained()
      const finalDecision=freeze({...decision,now:clock()})
      current()
      check(sync(bound.confirm.call(h,finalDecision,guard))===true)
      clock()
      current()

      // Verify the canonical claim again after the last clock callback.
      // This port exposes no write capability. No observation can recover a
      // revoked interval. Check the original grant on each side of both
      // final validators, always against the retained pre-claim head.
      const audit=createLedger({
        owner:original.owner,refId:original.refId,
        snapshot:()=>{current();return reader.snapshot()},
        verify:query=>{current();return reader.verify(query)},
        compareAndSet:()=>{throw Error('disabled')}
      })
      const view=await audit.read()
      current()
      check(view.state==='ok' && view.head===decision.head &&
        view.entries.some(e=>e.operation===a.operation && digest(e)===a.claim))
      const allocation=freeze({head:decision.allocationHead,entry:r.entry})
      function originalAllocation(){
        current()
        check(verifiedGuard(bound.space,r.approval)===guard && guard.check(allocation)===true)
        // The guard calls the host's storage source. Check the exact original
        // authority again after those calls, including any latched withdrawal.
        current()
      }
      originalAllocation()
      validate('verified')
      originalAllocation()
      // No spec or intent crosses the async gap. The original host alone
      // may synchronously unwrap once, still under the same exclusion.
      // No callable can be invoked between the last passive check and return.
      const candidate=attached?freeze({state:'proposed',executable:false,expectedHead:r.head,intent}):
        freeze({state:'specified',executable:false,spec})
      let used=false
      function disclose(caller){
        if(used)return held
        used=true
        try{
          check(arguments.length===1 && caller===authority)
          originalAllocation()
          validate('disclose')
          originalAllocation()
          return candidate
        }catch{return held}
      }
      return Object.freeze({state:'pending',executable:false,disclose})
    }catch{return held}
  }
  return Object.freeze({inspect})
}
