// Detached v2. Registration is supplied by the existing protected operator.
// A registration, account digest or signed document alone is insufficient.
// inspect must independently verify fresh possession, the selected release,
// current ledger, approval and exclusive generation as one protected view.
// register must retain the invalidator and call it synchronously BEFORE loss.
// No key handling, provider discovery, trust enrollment or service startup.
import {createHash} from 'node:crypto'
import {isPromise,isProxy} from 'node:util/types'
const active=new WeakMap()
const retired=new WeakSet()
const variant='compose-windows-host/v2'
const digest=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex')
const check=ok=>{if(ok!==true)throw Error('held')}
function fields(x,names){
  if(isPromise(x)){
    Promise.prototype.then.call(x,undefined,()=>undefined)
    throw Error('held')
  }
  const keys=names.split(' ')
  check(x!==null && typeof x==='object' && !isProxy(x) && Object.isFrozen(x) &&
    Object.getPrototypeOf(x)===Object.prototype && Reflect.ownKeys(x).length===keys.length)
  for(const name of keys){
    const d=Object.getOwnPropertyDescriptor(x,name)
    check(d?.enumerable===true && Object.hasOwn(d,'value') && !isProxy(d.value))
  }
  return x
}
export function legacyIdentity(id){return id.account==='windows-virtual-service'}
export function registered(host,raw,approved){
  const b=active.get(host)
  return b!==undefined && b.current() && b.raw===raw && b.approved===approved
}
export function registeredTime(host,raw,approved,now){
  return registered(host,raw,approved) && active.get(host).sample(now)
}
export function registerIdentity(source,provider,policy,ticket,onLoss){
  const id=policy.identity,g=ticket.grant
  const {principal,signer,repository,installation,owner,profile,session,generation,capability,model}=id
  const scope={principal,signer,repository,installation,owner,profile,session,generation,capability,model}
  fields(source,'provider policy variant register inspect')
  check(source.provider===provider && source.policy===policy && source.variant===variant &&
    typeof source.register==='function' && typeof source.inspect==='function' &&
    id.account===digest([variant,scope,policy.issued,policy.expires]) && g.entry.owner===owner &&
    generation===g.generation && policy.ledger.owner===owner)
  let dead=false,checking=false,last=0,original,host
  function close(){dead=true}
  function invalidate(){if(!dead){close();onLoss()}}
  const r=fields(source.register(invalidate),
    'version identity ledger policy provider ticket owner generation issued expires variant approval')
  check(!dead && r.version===2 && !retired.has(r) && r.identity===id && r.ledger===policy.ledger && r.policy===policy &&
    r.provider===provider && r.ticket===ticket && r.owner===owner && r.generation===generation &&
    r.variant===variant && r.approval===g.approval && Number.isSafeInteger(r.issued) &&
    Number.isSafeInteger(r.expires) && r.issued>=policy.issued && r.expires<=policy.expires && r.issued<r.expires)
  retired.add(r)
  // The storage observation may be later than the last possession proof.
  function sample(now){
    if(dead || !Number.isSafeInteger(now) || now<Math.max(last,r.issued) || now>=r.expires){
      invalidate()
      throw Error('held')
    }
    last=now
    return true
  }
  function observe(nonce,proof,v){
    if(dead || checking){invalidate();throw Error('held')}
    checking=true
    try{
      const p=fields(source.inspect(nonce,proof),
        'registration nonce proof head enrollment reservation approved challenge session incarnation assignment verified possessed exclusive variantApproved now')
      check(!dead && p.registration===r && p.nonce===nonce && p.proof===proof && p.head===v.head &&
        p.enrollment===v.enrollment && p.challenge===ticket.challenge && p.session===session &&
        p.incarnation===ticket.incarnation && p.assignment===g.entry.operation &&
        p.verified===true && p.possessed===true && p.exclusive===true && p.variantApproved===true &&
        Number.isSafeInteger(p.now) && p.now===v.now && p.now>=Math.max(last,r.issued) && p.now<r.expires)
      sample(p.now)
      if(p.enrollment===null)check(!original && p.approved===null && p.reservation===null)
      else{
        const e=p.enrollment
        const a=fields(e.authorization,'version account principal channel peer challenge plan policy epoch reservation workspace session incarnation owner approval operation claim mode slot spec issued expires authenticated isolated included legacyFenced fallback unspent clear exclusive imageVerified')
        check((!original || original===e) && a.version===2 && a.account===id.account && a.principal===principal &&
          a.owner===owner && a.approval===r.approval && a.session===session && a.incarnation===p.incarnation &&
          a.challenge===p.challenge && a.operation===p.assignment && a.claim===digest(g.entry) &&
          a.reservation===p.reservation && p.reservation===digest(e.reservation) &&
          p.approved===e.approved && e.approved===digest(a) && !dead)
        original=e
      }
    }catch{invalidate();throw Error('held')}
    finally{checking=false}
  }
  function bind(candidate){
    check(!host && !dead && !!original && !active.has(candidate) && Object.isFrozen(candidate) &&
      candidate.authorization===original.authorization && candidate.approved===original.approved)
    host=candidate
    active.set(host,Object.freeze({raw:original.authorization,approved:original.approved,sample,current:()=>!dead}))
  }
  return Object.freeze({observe,bind,close,sample})
}
