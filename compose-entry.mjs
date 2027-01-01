// Offline entry only. The protected loader must authenticate this entry and
// its inventory externally before importing either. inspect() attests actual
// stable module identities and runtime bytes under uninterrupted custody.
// The same protected operator must signal withdrawal before any change.
// The adapter never accepts filenames, source text or executable commands.
import {isPromise,isProxy} from 'node:util/types'
import {inventory} from './compose-inventory.mjs'

const freeze=Object.freeze
const held=freeze({state:'held',executable:false})
const aborted=Object.getOwnPropertyDescriptor(AbortSignal.prototype,'aborted').get
const positive=v=>Number.isSafeInteger(v) && v>0
function check(value){if(value!==true)throw Error('held')}
function exact(obj,keys){
  if(isPromise(obj)){
    Promise.prototype.then.call(obj,undefined,()=>undefined)
    throw Error('held')
  }
  check(obj!==null && typeof obj==='object' && !isProxy(obj) &&
    Object.isFrozen(obj) && Object.getPrototypeOf(obj)===Object.prototype &&
    Reflect.ownKeys(obj).length===keys.length)
  for(const key of keys){
    const d=Object.getOwnPropertyDescriptor(obj,key)
    check(d?.enumerable===true && Object.hasOwn(d,'value') && !isProxy(d.value))
  }
  return obj
}
const expected=freeze({variant:inventory.variant,profile:'opencode-go',platform:'win32',
  arch:'x64',target:'linux/amd64',network:'none',profileDigest:inventory.profileDigest,
  acp:'stdio',inference:'host-mediated',delivery:'compose-stdio/v1',
  authenticated:true,signed:true,approved:true,exclusive:true,immutable:true,continuous:true,
  included:true,legacyFenced:true,fallback:false,service:false,directNetwork:false})
const keys=Object.keys(expected).concat('identity provider policy registration generation now issued expires files runtime binary'.split(' '))
export function openComposeEntry(source){
  let stopped=false,busy=false,inspecting=false,host,anchor,last=0,latest=0
  function cancel(){
    if(!stopped){stopped=true;host?.cancel()}
    return held
  }
  try{
    check(arguments.length===1)
    const {policy,registration,provider,signal}=exact(source,'provider policy registration signal inspect'.split(' '))
    check(typeof source.inspect==='function' && policy.signal===signal &&
      registration.provider===provider && registration.policy===policy &&
      registration.variant===inventory.variant && policy.identity.profile===expected.profile &&
      policy.plan.profile===expected.profile && policy.plan.trust==='synthetic' &&
      policy.plan.backend==='compose' && policy.plan.executable===false)
    // The host calls this synchronously at every original authority check.
    // Use the latest observed clock from either side. An invalid observation
    // permanently closes this entry, even if a later read appears healthy.
    function verify(observed=0){
      if(inspecting){cancel();throw Error('held')}
      inspecting=true
      try{
        const time=inspect()
        check(observed===0 || positive(observed))
        latest=Math.max(latest,time,observed)
        check(latest<Math.min(anchor.expires,policy.expires,policy.plan.expires))
        return latest
      }catch{cancel();throw Error('held')}
      finally{inspecting=false}
    }
    function inspect(){
      check(!stopped && !Reflect.apply(aborted,signal,[]))
      const v=exact(source.inspect(),keys)
      for(const [k,value] of Object.entries(expected))check(v[k]===value)
      check(v.policy===policy && v.provider===provider && v.registration===registration &&
        v.identity===policy.identity && positive(v.generation) && v.generation===v.identity.generation &&
        typeof v.runtime==='string' && Object.hasOwn(inventory.runtimes,v.runtime) &&
        v.binary===inventory.runtimes[v.runtime] && positive(v.now) && positive(v.issued) &&
        positive(v.expires) && v.now>=Math.max(last,v.issued,policy.issued) &&
        v.now<Math.min(v.expires,policy.expires))
      const names=Object.keys(inventory.files)
      exact(v.files,names)
      for(const name of names)check(v.files[name]===inventory.files[name])
      if(anchor){
        for(const k of keys)if(k!=='now')check(anchor[k]===v[k])
      }else anchor=v
      last=v.now
      check(!stopped && !Reflect.apply(aborted,signal,[]))
      return last
    }
    verify()
    async function run(){
      if(arguments.length || busy || stopped)return cancel()
      busy=true
      try{
        verify()
        if(!host){
          const {createComposeHost}=await import('./compose-host.mjs')
          verify()
          host=createComposeHost(provider,policy,registration,verify)
        }
        verify()
        const result=await host.run()
        verify()
        if(result.state!=='complete' || result.executable!==false)return cancel()
        return result
      }catch{return cancel()}
      finally{busy=false}
    }
    return freeze({run,cancel})
  }catch{return freeze({run:async()=>held,cancel:()=>held})}
}
