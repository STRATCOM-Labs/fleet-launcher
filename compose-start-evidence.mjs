// Offline, read-only validation of protected lifecycle observations.
// The caller supplies the existing trusted operator, which authenticates
// the complete history and must abort the original signal before loss of
// authority or any change to the pinned revision. These checks do not
// establish that trust or confer a right to start.
//
// Frozen plain objects with exact fields are required throughout. The anchor
// carries version, binding, revision, issued, expires and an AbortSignal.
// Bindings pin owner, generation, reservation, operation, lane, session and
// the approved image and specification as lowercase SHA-256 digests where
// applicable. All records must use that exact frozen binding object.
//
// source.now() supplies the protected monotonic clock in the same units as
// the validity window. source.inspect(anchor) supplies a synchronous view
// with the anchor fields, authenticated, exclusive, complete, state and
// the five evidence records below. Use null for records outside the state.
// Lifetimes are half-open. held is terminal for this port.

import {isPromise,isProxy} from 'node:util/types'

const freeze=Object.freeze
const held=freeze({state:'held'})
const disabled=freeze({inspect:()=>held})
const aborted=Object.getOwnPropertyDescriptor(AbortSignal.prototype,'aborted').get
const integer=n=>Number.isSafeInteger(n) && n>0
const pin=s=>typeof s==='string' && /^[a-f0-9]{64}$/.test(s) && !/^0+$/.test(s)
const recordKeys='absence attempt start observation resolution'
const anchorKeys='version binding revision issued expires signal'
const viewKeys=anchorKeys+' authenticated exclusive complete state '+recordKeys

function check(ok){
  if(ok!==true)throw Error('held')
}
function sync(value){
  if(isPromise(value)){
    Promise.prototype.then.call(value,undefined,()=>undefined)
    throw Error('held')
  }
  return value
}
function exact(value,shape){
  const keys=shape.split(' ')
  check(value!==null && typeof value==='object' && !isProxy(value) &&
    Object.getPrototypeOf(value)===Object.prototype && Object.isFrozen(value) &&
    Reflect.ownKeys(value).length===keys.length)
  for(const key of keys){
    const slot=Object.getOwnPropertyDescriptor(value,key)
    check(slot?.enumerable===true && Object.hasOwn(slot,'value') && !isProxy(slot.value))
  }
  return value
}
function clear(signal){
  check(Reflect.apply(aborted,signal,[])===false)
}
function validateAnchor(a){
  exact(a,anchorKeys)
  check(a.version===1 && [a.revision,a.issued,a.expires].every(integer) && a.issued<a.expires)
  const b=exact(a.binding,'owner generation reservation operation lane session image spec')
  check([b.owner,b.reservation,b.operation,b.session,b.image,b.spec].every(pin) &&
    integer(b.generation) && typeof b.lane==='string' && /^[a-z][a-z0-9-]{0,30}$/.test(b.lane))
  clear(a.signal)
}
function originalRecord(value,shape,binding){
  const original=exact(value,'binding '+shape)
  check(original.binding===binding)
  return original
}
function independentStart(view,attempt){
  const {binding}=view
  const start=originalRecord(view.start,'receipt previous incarnation durable',binding)
  const observed=originalRecord(view.observation,'receipt incarnation independent',binding)
  check(start.durable===true && observed.independent===true &&
    start.previous===attempt.receipt && start.receipt===observed.receipt &&
    start.incarnation===observed.incarnation && pin(start.receipt) && pin(start.incarnation))
  return start
}
function validateEvidence(view){
  const {binding,state,absence,attempt,start,observation,resolution}=view
  if(state==='never-started'){
    const original=originalRecord(absence,'proof noPriorStart independent',binding)
    check(pin(original.proof) && original.noPriorStart===true && original.independent===true &&
      attempt===null && start===null && observation===null && resolution===null)
    return [original.proof]
  }
  check(absence===null && (state==='started' || state==='resolved'))
  const first=originalRecord(attempt,'receipt durable',binding)
  check(first.durable===true && pin(first.receipt))
  const chain=[first.receipt]
  const final=state==='resolved'
    ?originalRecord(resolution,'receipt previous outcome settled independent',binding)
    :null
  const hasStart=state==='started' || final?.outcome==='started'
  if(hasStart){
    const original=independentStart(view,first)
    chain.push(original.receipt,original.incarnation)
  }else check(start===null && observation===null)
  if(final){
    check((final.outcome==='started' || final.outcome==='not-started') &&
      final.settled===true && final.independent===true && pin(final.receipt) &&
      final.previous===(hasStart?start.receipt:first.receipt))
    chain.push(final.receipt,final.outcome)
  }else check(resolution===null)
  check(new Set(chain).size===chain.length)
  return chain
}

export function createStartEvidence(source,anchor){
  let anchorView,read,clock
  try{
    check(arguments.length===2)
    validateAnchor(anchor)
    anchorView=anchor
    const input=exact(source,'inspect now')
    read=input.inspect
    clock=input.now
    check(typeof read==='function' && typeof clock==='function')
  }catch{return disabled}

  const {binding,revision,issued,expires,signal}=anchorView
  let stopped=false,reading=false,last=issued,original
  function retain(){
    check(!stopped)
    clear(signal)
  }
  function time(){
    retain()
    const value=sync(Reflect.apply(clock,source,[]))
    retain()
    check(integer(value) && value>=last && value<expires)
    last=value
    return value
  }
  function inspect(){
    if(stopped || reading || arguments.length!==0){
      stopped=true
      return held
    }
    reading=true
    try{
      const before=time()
      const v=exact(sync(Reflect.apply(read,source,[anchorView])),viewKeys)
      retain()
      check(v.version===1 && v.binding===binding && v.revision===revision && v.signal===signal &&
        v.authenticated===true && v.exclusive===true && v.complete===true &&
        integer(v.issued) && integer(v.expires) &&
        v.issued>=issued && v.issued<=before && v.expires>before && v.expires<=expires)
      const chain=validateEvidence(v)
      const key=JSON.stringify([v.state,v.issued,v.expires,...chain])
      check(original===undefined || original===key)
      check(time()<v.expires)
      original=key
      return freeze({state:v.state,binding,revision,issued:v.issued,expires:v.expires,signal,
        absence:v.absence,attempt:v.attempt,start:v.start,observation:v.observation,resolution:v.resolution})
    }catch{
      stopped=true
      return held
    }finally{reading=false}
  }
  return freeze({inspect})
}
