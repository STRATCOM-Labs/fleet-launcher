// Planning and read-only simulation. The operator owns all state and effects.
import {createHash} from 'node:crypto'
import {isProxy} from 'node:util/types'
import {createLedger} from './claim-ledger.mjs'
import {verifiedGuard} from './storage.mjs'

const held = Object.freeze({state:'held',executable:false})
const digest = x => createHash('sha256').update(JSON.stringify(x)).digest('hex')
const pin = x => typeof x==='string' && /^[a-f0-9]{64}$/.test(x) && !/^0+$/.test(x)
const number = (x,min=0,max=Number.MAX_SAFE_INTEGER) =>
  Number.isSafeInteger(x) && !Object.is(x,-0) && x>=min && x<=max
const requireTrue = x => { if(x!==true)throw Error('held') }
function freeze(x){
  if(x && typeof x==='object'){
    for(const v of Object.values(x))freeze(v)
    Object.freeze(x)
  }
  return x
}
function field(x,k){
  requireTrue(!!x && !isProxy(x))
  const d=Object.getOwnPropertyDescriptor(x,k)
  requireTrue(d?.enumerable===true && Object.hasOwn(d,'value'))
  return d.value
}
function keys(x){
  requireTrue(!!x && !isProxy(x) && Object.getPrototypeOf(x)===Object.prototype)
  const names=Reflect.ownKeys(x)
  requireTrue(names.length<=32 && names.every(k=>typeof k==='string' && /^[A-Za-z][A-Za-z0-9]*$/.test(k)))
  return names
}
function exact(x,names){
  const k=keys(x), expected=names.split(' ')
  requireTrue(k.length===expected.length && k.every(n=>expected.includes(n)))
  return x
}
function copy(x,depth=0){
  requireTrue(depth<6 && !isProxy(x))
  if(x===null || typeof x==='boolean' || number(x))return x
  if(typeof x==='string'){requireTrue(x.length<=256);return x}
  if(Array.isArray(x)){
    requireTrue(Object.getPrototypeOf(x)===Array.prototype && x.length<=3 &&
      Reflect.ownKeys(x).length===x.length+1)
    return Array.from({length:x.length},(_,i)=>copy(field(x,String(i)),depth+1))
  }
  return Object.fromEntries(keys(x).map(k=>[k,copy(field(x,k),depth+1)]))
}
const roles = ['writer','helper','advisor']
const plans = new WeakSet() // provenance only, never occupancy or authority
function service(image){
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
function checkLimits(l,p,now){
  exact(l,'refId profileDigest epoch authenticated verified protected exclusive legacyFenced approvalCurrent clear included fallback paused capacity occupied goActive helperLimit helpersActive budget committed issued expires')
  requireTrue(typeof l.refId==='string' && /^[A-Za-z0-9_+-]{8,240}={0,2}$/.test(l.refId))
  requireTrue(pin(l.epoch) && l.profileDigest===digest(p) && l.profileDigest!==l.epoch)
  for(const key of ['authenticated','verified','protected','exclusive','legacyFenced','approvalCurrent','clear','included'])
    requireTrue(l[key])
  requireTrue(l.fallback===false && l.paused===false && number(now,1) && number(l.issued,1) &&
    number(l.expires,1) && l.issued<=now && now<l.expires)
  requireTrue(number(l.capacity,1,64) && number(l.occupied,0,l.capacity) &&
    number(l.goActive,0,Math.min(l.occupied,3)) && number(l.helperLimit,0,64) &&
    number(l.helpersActive,0,Math.min(l.occupied,l.helperLimit)) &&
    number(l.budget,1) && number(l.committed,0,l.budget))
}

// limits must be supplied by the already authenticated operator. The digest
// binds the exact compact JSON profile, including ordered role definitions.
export function planBackend(profile,limits,overrides,now){
  try{
    const p=exact(copy(profile),'version site backend profile provider image trust includedOnly fallback roles')
    const l=copy(limits), local=copy(overrides)
    checkLimits(l,p,now)
    requireTrue(p.version===1 && p.includedOnly===true && p.fallback===false &&
      ['public','synthetic'].includes(p.trust) && Array.isArray(p.roles))
    const compose=p.backend==='compose'
    if(compose){
      requireTrue(p.site==='home' && p.profile==='opencode-go' && p.provider==='opencode')
      requireTrue(typeof p.image==='string' &&
        /^[a-z0-9]+(?:[.-][a-z0-9]+)*(?:\/[a-z0-9]+(?:[._-][a-z0-9]+)*)+@sha256:[a-f0-9]{64}$/.test(p.image) &&
        pin(p.image.slice(-64)))
    }else{
      requireTrue(p.backend==='native' && p.site==='work' && p.profile==='claude-enterprise' &&
        p.provider==='anthropic' && p.image===null)
    }
    const selected=new Set(), slots=[], services={}
    let budget=0, helpers=0
    for(const row of p.roles){
      const {role,model,level,count,capability,budget:cost}=exact(row,'role capability level model count budget')
      requireTrue(roles.includes(role) && !selected.has(role) && number(count,0,64))
      selected.add(role)
      requireTrue(capability===(role==='advisor'?'review':'propose') &&
        ['L1','L2','L3'].includes(level) && number(cost,1) && typeof model==='string' &&
        /^[a-z0-9]+(?:[._-][a-z0-9]+)*$/.test(model) && model.length<=80 &&
        !['auto','default','latest'].includes(model))
      const n=Object.hasOwn(local,role)?local[role]:count
      requireTrue(number(n,0,count))
      if(role==='helper')helpers=n
      budget+=cost*n
      requireTrue(number(budget) && budget<=l.budget-l.committed)
      for(let i=1;i<=n;i++){
        const lane=role+'-'+i
        const workspace=digest(['workspace/v1',l.epoch,l.profileDigest,lane])
        slots.push({lane,role,model,level,capability,budget:cost,workspace})
        if(compose)services[lane]=service(p.image)
      }
    }
    requireTrue(keys(local).every(k=>selected.has(k)) && slots.length>0 &&
      slots.length<=l.capacity-l.occupied && helpers<=l.helperLimit-l.helpersActive &&
      (!compose || slots.length<=3-l.goActive))
    const body={version:1,profile:p.profile,provider:p.provider,backend:p.backend,trust:p.trust,
      planned:now,refId:l.refId,epoch:l.epoch,issued:l.issued,expires:l.expires,policy:digest(l),budget,slots,
      compose:compose?{services}:null}
    const result=freeze({state:'planned',executable:false,...body,digest:digest(body)})
    plans.add(result)
    return result
  }catch{return held}
}

// A host projection never reaches the worker. Pin the original placement
// independently of the observer, then verify the actual canonical claim
// and previously admitted storage grant. No allocation, send or teardown.
export function createComposeSimulation(plan,host){
  let used=false
  async function inspect(lane){
    if(used)return held
    used=true
    try{
      requireTrue(plans.has(plan) && plan.backend==='compose')
      const slot=plan.slots.find(s=>s.lane===lane)
      requireTrue(!!slot)
      const port=field(host,'port'), expected=field(host,'expected')
      const space=field(host,'space'), observe=field(host,'observe'), clock=field(host,'now')
      requireTrue(pin(expected) && typeof observe==='function' && typeof clock==='function')
      const confirm=field(host,'confirm')
      requireTrue(typeof confirm==='function' && !isProxy(confirm))
      const now=clock.call(host)
      const r=exact(copy(await observe.call(host)),
        'version plan epoch backend lane workspace session incarnation approval owner refId allocationHead head entry mode verified exclusive authenticated original settled clear expires')
      requireTrue(digest(r)===expected && r.version===1 && r.plan===plan.digest && r.epoch===plan.epoch &&
        r.backend==='compose' && r.lane===lane && r.workspace===slot.workspace &&
        ['reserved','attached'].includes(r.mode))
      const ids=[r.owner,r.session,r.incarnation,r.approval,r.workspace]
      requireTrue(ids.every(pin) && new Set(ids).size===ids.length)
      for(const k of ['verified','exclusive','authenticated','original','settled','clear'])requireTrue(r[k])
      requireTrue(number(now,1) && number(r.expires,1) && now>=plan.planned && now<r.expires && r.expires<=plan.expires)
      const owner=field(port,'owner'), refId=field(port,'refId')
      const snapshot=field(port,'snapshot'), verify=field(port,'verify')
      requireTrue(refId===plan.refId && refId===r.refId && r.allocationHead!==r.head)
      requireTrue(owner===r.owner && typeof snapshot==='function' && typeof verify==='function')
      const ledger=createLedger({owner,refId,snapshot:()=>snapshot.call(port),
        verify:q=>verify.call(port,q),compareAndSet:()=>{throw Error('disabled')}})
      const view=await ledger.read()
      requireTrue(view.state==='ok' && view.head===r.head)
      const entry=view.entries.find(e=>e.operation===r.entry.operation)
      requireTrue(entry?.stage==='claimed' && entry.owner===owner && entry.profile===plan.profile &&
        entry.role===slot.role && entry.level===slot.level && entry.lane===lane && digest(entry)===digest(r.entry))
      const guard=verifiedGuard(space,r.approval)
      const check=()=>requireTrue(guard.check({head:r.allocationHead,entry}))
      check()
      requireTrue(digest(copy(await observe.call(host)))===expected)
      const again=await ledger.read()
      requireTrue(again.state==='ok' && digest(again)===digest(view))
      check()
      const end=clock.call(host)
      requireTrue(number(end,now) && end<r.expires && field(host,'expected')===expected &&
        field(host,'port')===port && field(host,'space')===space && field(host,'now')===clock &&
        field(host,'observe')===observe && field(port,'verify')===verify &&
        field(port,'snapshot')===snapshot && field(port,'owner')===owner && field(port,'refId')===refId)
      // Single synchronous comparison under the host's existing exclusion.
      // Host compares its original grant object and admission/commit pair,
      // live time, canonical claim and unbroken custody in one decision.
      requireTrue(field(host,'confirm')===confirm)
      requireTrue(confirm.call(host,freeze({expected,refId,allocationHead:r.allocationHead,
        head:view.head,entry:digest(entry),now:end}),space))
      return freeze({state:'simulated',action:r.mode==='attached'?'reattach':'create',executable:false})
    }catch{return held}
  }
  return Object.freeze({inspect})
}
