// Offline Compose bootstrap adapter. The protected operator supplies the
// existing pre-import port and the loader that can open the exact verified
// Entry. This adapter does not resolve a path, load supplied source text,
// establish authority or retry an uncertain operation.
import {addAbortListener} from 'node:events'
import {isPromise,isProxy} from 'node:util/types'
import {simulateImport} from './bootstrap-import.mjs'

const freeze=Object.freeze
const held=freeze({state:'held',executable:false})
const complete=freeze({state:'complete',executable:false})
const disabled=freeze({run:async()=>held,cancel:()=>held})
const aborted=Object.getOwnPropertyDescriptor(AbortSignal.prototype,'aborted').get
const promiseThen=Promise.prototype.then
const discard=()=>undefined
const time=value=>Number.isSafeInteger(value) && value>0
const profileName='opencode-go'

function check(condition){
  if(condition!==true)throw Error('held')
}
function nativePromise(value){
  return isPromise(value) && Object.getPrototypeOf(value)===Promise.prototype &&
    !Object.hasOwn(value,'then') && !Object.hasOwn(value,'constructor')
}
function sync(value){
  if(isPromise(value)){
    if(nativePromise(value))Reflect.apply(promiseThen,value,[discard,discard])
    throw Error('held')
  }
  check(!isProxy(value))
  return value
}
function exact(value,shape){
  sync(value)
  const keys=shape.split(' ')
  check(value!==null && typeof value==='object' && Object.isFrozen(value) &&
    Object.getPrototypeOf(value)===Object.prototype && Reflect.ownKeys(value).length===keys.length)
  for(const key of keys){
    const d=Object.getOwnPropertyDescriptor(value,key)
    check(d?.enumerable===true && Object.hasOwn(d,'value') && !isProxy(d.value))
  }
  return value
}
function methods(object,names){
  for(const name of names.split(' '))check(typeof object[name]==='function' && !isProxy(object[name]))
}
function retainedSignal(signal){
  check(signal!==null && typeof signal==='object' && !isProxy(signal) &&
    Object.getPrototypeOf(signal)===AbortSignal.prototype && Reflect.apply(aborted,signal,[])===false)
}

// prepare(capture) returns the existing verifier's original frozen port and
// binds the supplied inert capture as its simulate callback. observe(context)
// independently confirms that deployment and custody, using the same clock
// and original signal. open(context, gate, guard) must use gate once at the
// start of the already-approved Entry load. It returns {context,guard,entry}
// synchronously or in an ordinary Promise. The loader binds guard to Entry's
// original inspect port and forwards each authenticated observed time to it.
// Entry and the worker lifecycle remain behind the existing protected operator.
export function createComposeCommand(profile,operator){
  try{
    check(arguments.length===2 && profile===profileName)
    exact(operator,'prepare observe open')
    methods(operator,'prepare observe open')
  }catch{return disabled}

  let busy=false,stopped=false,inspecting=false,guardUses=0,last=0
  let context,entry,selector,subscription,wake,scopeExpiry

  function cancel(){
    if(stopped)return held
    stopped=true
    const release=wake
    wake=undefined
    release?.()
    subscription?.[Symbol.dispose]()
    subscription=undefined
    if(entry){
      try{sync(entry.cancel())}catch{}
    }
    return held
  }

  function active(){
    check(!stopped)
    retainedSignal(context.signal)
  }

  // Share one high-water mark with the accepted pre-import verifier.
  // Starting the command must not erase time already sampled at bootstrap.
  function sampleSelectorClock(){
    check(!stopped)
    retainedSignal(selector.signal)
    const observed=sync(selector.now())
    retainedSignal(selector.signal)
    check(!stopped && time(observed) && observed>=last)
    last=observed
    return observed
  }

  function current(observed=0){
    if(inspecting){cancel();throw Error('held')}
    inspecting=true
    try{
      active()
      check(observed===0 || (time(observed) && observed>=last))
      // Entry sampled the same protected clock before this handoff. Make
      // that observation the floor for the first subsequent selector sample.
      if(observed!==0)last=observed
      check(sync(selector.inspect())===context.policy)
      const before=sampleSelectorClock()
      const live=exact(sync(operator.observe(context)),
        'context profile signal host generation provenance now expires authenticated exclusive continuous immutable')
      check(live.context===context && live.profile===profile && live.signal===context.signal &&
        live.host===context.ticket.host && live.generation===context.ticket.generation &&
        live.provenance===context.ticket.provenance && live.authenticated===true &&
        live.exclusive===true && live.continuous===true && live.immutable===true &&
        time(live.now) && live.now>=before && time(live.expires) &&
        (scopeExpiry===undefined || live.expires===scopeExpiry))
      const after=sampleSelectorClock()
      check(after>=live.now)
      scopeExpiry=live.expires
      check(after>=Math.max(context.ticket.issued,context.policy.issued) &&
        after<Math.min(context.ticket.expires,context.policy.expires,scopeExpiry))
      active()
      return after
    }catch{cancel();throw Error('held')}
    finally{inspecting=false}
  }

  function guard(observed){
    try{
      check(arguments.length===1 && time(observed))
      const now=current(observed)
      guardUses++
      return now
    }catch{cancel();throw Error('held')}
  }

  function waitFor(value){
    if(!isPromise(value))return Promise.resolve({ok:!stopped,value})
    check(nativePromise(value))
    return new Promise(resolve=>{
      wake=()=>resolve({ok:false})
      Reflect.apply(promiseThen,value,[
        item=>resolve({ok:!stopped,value:item}),
        ()=>resolve({ok:false})
      ])
      if(stopped)wake()
    })
  }

  function prepare(){
    let image,policy,accepting=false
    const capture=verified=>{
      if(!accepting || stopped || image!==undefined){cancel();return false}
      image=exact(verified,'entry identity modules signal')
      return true
    }
    const original=exact(sync(operator.prepare(capture)),'selector ticket observe simulate')
    check(!stopped && original.simulate===capture)
    methods(original,'observe simulate')
    selector=exact(original.selector,'signal inspect review approved compose current now')
    methods(selector,'inspect review approved compose current now')
    const {signal}=selector
    check(!stopped)
    retainedSignal(signal)
    subscription=addAbortListener(signal,cancel)
    const port=freeze({...original,observe:()=>original.observe(),selector:freeze({
      signal,
      inspect(){
        const observed=sync(selector.inspect())
        check(policy===undefined || policy===observed)
        policy=observed
        return observed
      },
      review:()=>selector.review(),
      approved:(p,r)=>selector.approved(p,r),
      compose:()=>selector.compose(),
      current:(p,r,a)=>selector.current(p,r,a),
      now:sampleSelectorClock
    })})
    accepting=true
    let result
    try{result=simulateImport(port)}
    finally{accepting=false}
    const verdict=exact(result,'state executable')
    check(verdict.state==='simulated' && verdict.executable===false && image!==undefined &&
      image.entry==='compose-entry.mjs' && image.identity===original.ticket.identity &&
      image.signal===signal && policy.backend==='compose' && policy.profile===profile && policy.signal===signal)
    context=freeze({profile,ticket:original.ticket,policy,signal,image})
    current()
  }

  async function loadEntry(){
    let open=true,used=false
    const gate=()=>{
      if(!open || used){cancel();return false}
      used=true
      try{current();return true}catch{return false}
    }
    try{
      const answer=await waitFor(operator.open(context,gate,guard))
      check(answer.ok && used)
      active()
      const binding=exact(answer.value,'context guard entry')
      check(binding.context===context && binding.guard===guard)
      const original=exact(binding.entry,'run cancel')
      methods(original,'run cancel')
      // Retain the verified Entry so a failed final read can cancel it.
      entry=original
      current()
    }finally{
      wake=undefined
      open=false
    }
  }

  async function run(){
    if(arguments.length!==0 || stopped || busy)return cancel()
    busy=true
    try{
      if(entry===undefined){
        prepare()
        await loadEntry()
      }
      current()
      const before=guardUses
      const result=await waitFor(entry.run())
      check(result.ok)
      const verdict=exact(result.value,'state executable')
      check(verdict.state==='complete' && verdict.executable===false && guardUses>before)
      current()
      return complete
    }catch{return cancel()}
    finally{
      wake=undefined
      busy=false
    }
  }

  return freeze({run,cancel})
}
