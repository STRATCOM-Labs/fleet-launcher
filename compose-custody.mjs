// Host-side, synchronous storage custody for the inert Compose handoff.
// No grant creation, dispatch, ledger write, release or lease renewal here.
import {isPromise,isProxy} from 'node:util/types'
import {verifiedGuard} from './storage.mjs'

const freeze=Object.freeze
const held=freeze({state:'held'})
const used=new WeakMap()
const positive=x=>Number.isSafeInteger(x) && x>0
const pin=(x,n=64)=>typeof x==='string' && x.length===n && /^[a-f0-9]+$/.test(x) && !/^0+$/.test(x)
function check(value){if(value!==true)throw Error('held')}
function data(x,key){
  const d=Object.getOwnPropertyDescriptor(x,key)
  check(d?.enumerable===true && Object.hasOwn(d,'value') && !isProxy(d.value))
  return d.value
}
function record(x,fields){
  check(x!==null && typeof x==='object' && !isProxy(x) &&
    Object.getPrototypeOf(x)===Object.prototype && Object.isFrozen(x))
  const names=fields.split(' ')
  check(Reflect.ownKeys(x).length===names.length)
  for(const name of names)data(x,name)
  return x
}
// Inspect immutable evidence only. Keep the actual table, never synthesize
// another one from the assignment. The existing guard validates its schema.
function immutable(table){
  let remaining=65536
  function visit(x,depth){
    check(--remaining>=0 && depth<=10)
    if(typeof x==='string'){check(x.length<=1024);return}
    if(typeof x==='boolean' || Number.isSafeInteger(x))return
    check(x!==null && typeof x==='object' && !isProxy(x) && Object.isFrozen(x))
    const array=Array.isArray(x)
    check(Object.getPrototypeOf(x)===(array?Array.prototype:Object.prototype))
    const keys=Reflect.ownKeys(x)
    check(keys.length<=4097 && (!array || keys.length===x.length+1))
    for(const key of keys){
      if(array && key==='length')continue
      check(typeof key==='string' && key.length<=64)
      visit(data(x,key),depth+1)
    }
  }
  visit(table,0)
}
function synchronous(value){
  if(isPromise(value)){
    Promise.prototype.then.call(value,undefined,()=>undefined)
    throw Error('held')
  }
  return value
}
function original(grant){
  const g=record(grant,'space table issuer generation epoch approval head entry issued expires')
  const e=record(g.entry,'id revision task scope queue profile role level lane operation stage owner receipt')
  check(e.profile==='opencode-go' && e.stage==='claimed' && positive(e.revision) &&
    positive(g.generation) && positive(g.issued) && positive(g.expires) &&
    g.issued<g.expires && pin(g.head,40))
  for(const p of [e.id,e.task,e.scope,e.queue,e.operation,e.owner,e.receipt,g.issuer,g.epoch,g.approval])check(pin(p))
  const space=verifiedGuard(g.space,g.approval)
  const table=record(g.table,'version epoch authenticated disjoint durable complete legacyFenced issued expires volumes jobs')
  immutable(table)
  check(table.version===1 && table.epoch===g.epoch && positive(table.issued) &&
    positive(table.expires) && table.issued<=g.issued && g.expires<=table.expires)
  for(const k of ['authenticated','disjoint','durable','complete','legacyFenced'])check(table[k]===true)
  const jobs=table.jobs.filter(j=>j.operation===e.operation)
  check(jobs.length===1 && jobs[0].approval===g.approval)
  for(const k of ['id','revision','task','scope','queue','profile','role','level','lane'])check(jobs[0][k]===e[k])
  return space
}

// The host supplies a protected, independently provisioned authority and an
// independently pinned original grant. Never accept either from a worker,
// issue, settings payload or reconstructed journal. Identity is significant.
// acquire(invalidate) must atomically register the synchronous pre-withdrawal
// callback and consume an existing durable, exclusive one-use registration.
// Return only the original object, including the guard's actual frozen table.
// The host must fence older consumers and cover the entire interval since
// storage admission, across processes, restart and interrupted registration.
// inspect() independently returns the current frozen observation. No input
// is provided for echoing. The host owns the monotonic clock and must call
// invalidate BEFORE publishing loss, replacement, expiry or uncertainty.
// No async notifications or delayed polling. This module cannot establish
// those properties for a host. The WeakMap only suppresses local duplicates.
//
// Pin allocation as the immutable enumerable host.reservation.allocation for
// R3. Its protected operator supplies this same identity at each checkpoint.
// Run validate(allocation) before any short-circuiting checks in both the
// authority and operator validators. The host still must invalidate before
// loss becomes observable, even if neither validator will be called again.
// Neither this object nor its revocation callback belongs on the worker wire.
export function createComposeCustody(authority,grant){
  let terminal=false,busy=true,term
  function invalidate(){
    // No calls into the provider. Removal is permanent on the non-extensible
    // slot. If external tampering made it non-configurable, R3 also refuses.
    terminal=true
    return !term || Reflect.deleteProperty(term,'current')
  }
  try{
    check(arguments.length===2)
    const source=record(authority,'original acquire inspect')
    check(source.original===grant && typeof source.acquire==='function' && typeof source.inspect==='function')
    const space=original(grant)
    const prior=used.get(space)
    if(prior){prior.interrupt();return held}
    used.set(space,freeze({interrupt(){if(busy)invalidate()}}))
    const {approval,head,entry,table,generation,issued,expires}=grant
    term=Object.preventExtensions(Object.defineProperty({},'current',
      {value:table,enumerable:true,configurable:true,writable:false}))
    const allocation=freeze({space,approval,head,operation:entry.operation,table,term})
    let previous=issued
    function retained(){
      check(!terminal)
      const current=Object.getOwnPropertyDescriptor(term,'current')
      check(current?.configurable===true && current.enumerable && current.writable===false &&
        current.value===table)
    }
    function inspect(){
      retained()
      const v=record(synchronous(source.inspect()),
        'grant generation expires now original continuous authenticated exclusive durable legacyFenced clear')
      retained()
      check(v.grant===grant && v.generation===generation && v.expires===expires &&
        positive(v.now) && previous<=v.now && v.now<expires)
      for(const field of ['original','continuous','authenticated','exclusive','durable','legacyFenced','clear'])
        check(v[field]===true)
      previous=v.now
    }
    function validate(expected){
      if(terminal)return false
      if(busy || arguments.length!==1 || expected!==allocation){invalidate();return false}
      busy=true
      try{
        inspect()
        return true
      }catch{invalidate();return false}
      finally{busy=false}
    }
    check(synchronous(source.acquire(invalidate))===grant)
    inspect()
    // Recheck the admitted pre-claim head once. Never admit or claim again.
    check(space.check(freeze({head,entry}))===true)
    inspect()
    busy=false
    return freeze({state:'bound',allocation,validate})
  }catch{invalidate();return held}
}
