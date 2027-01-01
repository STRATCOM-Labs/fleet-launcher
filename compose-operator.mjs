// Offline bridge for the existing protected Compose operator. The caller
// outside the candidate supplies authenticated capabilities. This module
// neither issues an approval nor upgrades receipt evidence.
//
// The access port has deployment, prepare(capture), observe(deployment,
// context, selection), bind(context, next), select(context, previous), and
// receipts(context, selection). All object records are frozen and exact.
// bind uses the already-approved loader and creates the original Entry
// source with provider.next === next, before authenticating that provider
// and its registration. select is a protected read-only selection. It
// supplies the original ticket and Go provider for the SAME mediated
// effect. observe independently corroborates that binding and includes its
// earliest protected expiry. priorClear attests all earlier reservations,
// excluding only the exact current selection, are independently reconciled.
// receipts only reads the settled original.

import {isPromise,isProxy} from 'node:util/types'

const freeze=Object.freeze
const profileName='opencode-go'
const variant='compose-windows-host/v2'
const held=freeze({state:'held',executable:false})
const complete=freeze({state:'complete',executable:false})
const none=()=>null
const disabled=freeze({prepare:none,observe:none,open:async()=>null})
const aborted=Object.getOwnPropertyDescriptor(AbortSignal.prototype,'aborted').get
const promiseThen=Promise.prototype.then
const integer=n=>Number.isSafeInteger(n) && n>0
const pin=(s,n=64)=>typeof s==='string' && s.length===n && /^[a-f0-9]+$/.test(s) && !/^0+$/.test(s)

function check(ok){
  if(ok!==true)throw Error('held')
}
function promise(value){
  return isPromise(value) && Object.getPrototypeOf(value)===Promise.prototype &&
    !Object.hasOwn(value,'then') && !Object.hasOwn(value,'constructor')
}
function sync(value){
  if(isPromise(value)){
    if(promise(value))Reflect.apply(promiseThen,value,[none,none])
    throw Error('held')
  }
  check(!isProxy(value))
  return value
}
function field(value,key){
  check(value!==null && typeof value==='object' && !isProxy(value) && Object.isFrozen(value))
  const d=Object.getOwnPropertyDescriptor(value,key)
  check(d?.enumerable===true && Object.hasOwn(d,'value') && !isProxy(d.value))
  return d.value
}
function exact(value,shape){
  sync(value)
  const keys=shape.split(' ')
  check(value!==null && typeof value==='object' && Object.isFrozen(value) &&
    Object.getPrototypeOf(value)===Object.prototype && Reflect.ownKeys(value).length===keys.length)
  for(const key of keys)field(value,key)
  return value
}
function methods(value,names){
  for(const n of names.split(' '))check(typeof field(value,n)==='function')
}
// Do not assimilate a value from a protected port as a thenable.
function read(value){
  if(!isPromise(value))return Promise.resolve({value:sync(value)})
  check(promise(value))
  return new Promise((resolve,reject)=>{
    Reflect.apply(promiseThen,value,[result=>resolve({value:result}),()=>reject(Error('held'))])
  })
}

export function createComposeOperator(access){
  let deployment
  try{
    check(arguments.length===1)
    exact(access,'deployment prepare observe bind select receipts')
    methods(access,'prepare observe bind select receipts')
    deployment=exact(access.deployment,'profile host principal generation signal ticket')
    const {profile,host,principal,generation,signal,ticket}=deployment
    check(profile===profileName && pin(host) && pin(principal) && integer(generation) &&
      field(ticket,'host')===host && field(ticket,'generation')===generation &&
      integer(field(ticket,'issued')) && integer(field(ticket,'expires')) && ticket.issued<ticket.expires &&
      !isProxy(signal) && Reflect.apply(aborted,signal,[])===false)
  }catch{return disabled}

  const {principal,host,generation,ticket,signal}=deployment
  let context=null,selection=null,entry,source,previous
  let state='fresh',last=0,deadline=ticket.expires,reportedExpiry
  let inspecting=false,running=false,selecting=false,selectedThisRun=false
  const offered=new Set()

  function stop(){
    if(state!=='held'){
      state='held'
      try{if(entry)sync(entry.cancel())}catch{}
    }
    return null
  }

  function active(){
    check(state!=='held' && Reflect.apply(aborted,signal,[])===false)
  }
  function narrow(expires){
    check(integer(expires))
    deadline=Math.min(deadline,expires)
    check(last<deadline)
  }

  function live(observed=0){
    if(inspecting){stop();throw Error('held')}
    inspecting=true
    try{
      active()
      check(observed===0 || (integer(observed) && observed>=last))
      if(observed!==0)last=observed
      const v=exact(sync(access.observe(deployment,context,selection)),
        'deployment context selection principal generation signal now expires authenticated original exclusive storage entitled priorClear includedOnly paidOverflowDisabled fallback')
      check(v.deployment===deployment && v.context===context && v.selection===selection &&
        v.principal===principal && v.generation===generation && v.signal===signal &&
        v.authenticated===true && v.original===true && v.exclusive===true && v.storage===true &&
        v.entitled===true && v.priorClear===true && v.includedOnly===true && v.paidOverflowDisabled===true && v.fallback===false &&
        integer(v.now) && v.now>=Math.max(last,ticket.issued))
      last=v.now
      narrow(v.expires)
      active()
      return last
    }catch{stop();throw Error('held')}
    finally{inspecting=false}
  }

  function prepare(capture){
    try{
      check(arguments.length===1 && state==='fresh' && typeof capture==='function' && !isProxy(capture))
      state='preparing'
      live()
      const port=exact(sync(access.prepare(capture)),'selector ticket observe simulate')
      check(port.ticket===ticket && port.simulate===capture && field(port.selector,'signal')===signal)
      methods(port,'observe')
      live()
      state='prepared'
      return freeze({...port,observe(){
        live()
        const view=sync(port.observe())
        live()
        return view
      }})
    }catch{return stop()}
  }

  function observe(original){
    try{
      check(arguments.length===1 && ['prepared','opening','open'].includes(state))
      const candidate=exact(original,'profile ticket policy signal image')
      check(candidate.profile===profileName && candidate.ticket===ticket && candidate.signal===signal &&
        field(candidate.policy,'profile')===profileName && field(candidate.policy,'backend')==='compose' &&
        field(candidate.policy,'signal')===signal && field(candidate.image,'signal')===signal &&
        field(candidate.image,'entry')==='compose-entry.mjs' && field(candidate.image,'identity')===ticket.identity)
      check(context===null || context===candidate)
      context=candidate
      narrow(field(candidate.policy,'expires'))
      const now=live()
      // Command R3 retains the original deployment envelope by equality.
      // Keep that envelope stable while live() enforces any narrower edge.
      reportedExpiry??=deadline
      return freeze({context,profile:profileName,signal,host,generation,provenance:ticket.provenance,
        now,expires:reportedExpiry,authenticated:true,exclusive:true,continuous:true,immutable:true})
    }catch{return stop()}
  }

  async function next(prior){
    try{
      check(arguments.length===1 && this===source?.provider && state==='open' &&
        running && !selecting && !selectedThisRun)
      if(previous){
        check(field(prior,'stage')==='complete' && field(prior,'operation')===previous.operation &&
          field(prior,'receipt')===previous.terminal && field(prior,'owner')===previous.owner)
      }else check(prior===null)
      selecting=true
      selectedThisRun=true
      live()
      const found=exact((await read(access.select(context,prior))).value,'ticket go expires')
      live()
      const grant=field(found.ticket,'grant'),claim=field(grant,'entry')
      const identity=field(source.policy,'identity')
      check(field(grant,'generation')===generation && field(claim,'profile')===profileName &&
        field(claim,'owner')===field(identity,'owner') && field(claim,'stage')==='claimed' &&
        pin(field(claim,'operation')) && !offered.has(claim.operation))
      narrow(found.expires)
      narrow(field(grant,'expires'))
      narrow(field(found.ticket,'expires'))
      const go=exact(found.go,'preflight included')
      methods(go,'preflight')
      const included=exact(go.included,'profile includedOnly fallback currentReservation infer outcome')
      methods(included,'currentReservation infer outcome')
      check(included.profile===profileName && included.includedOnly===true && included.fallback===false)
      selection=found
      live()
      // The exact selected provider must preflight inside protected next,
      // before Host sees the ticket or can commit its canonical claim.
      check(sync(go.preflight())===true)
      live()
      offered.add(claim.operation)
      return found.ticket
    }catch{return stop()}
    finally{selecting=false}
  }

  async function runEntry(){
    if(state!=='open' || running){
      stop()
      return held
    }
    running=true
    selectedThisRun=false
    try{
      live()
      const verdict=exact((await read(entry.run())).value,'state executable')
      check(verdict.state==='complete' && verdict.executable===false && selection!==null)
      live()
      const proof=exact((await read(access.receipts(context,selection))).value,
        'selection head owner session generation operation terminal writeAck pickup workerResult finalInspection verified independent durable settled uncertain')
      const identity=source.policy.identity
      const operation=selection.ticket.grant.entry.operation
      check(proof.selection===selection && proof.owner===identity.owner && proof.session===identity.session &&
        proof.generation===generation && proof.operation===operation && pin(proof.head,40) &&
        proof.verified===true && proof.independent===true && proof.durable===true &&
        proof.settled===true && proof.uncertain===false)
      const stages=[proof.writeAck,proof.pickup,proof.workerResult,proof.terminal,proof.finalInspection]
      check(stages.every(x=>pin(x)) && new Set(stages).size===stages.length)
      live()
      previous=freeze({operation,owner:proof.owner,terminal:proof.terminal})
      selection=null
      return complete
    }catch{
      stop()
      return held
    }finally{running=false}
  }

  async function open(original,gate,guard){
    try{
      check(arguments.length===3 && state==='prepared' && context!==null && original===context &&
        typeof gate==='function' && !isProxy(gate) && typeof guard==='function' && !isProxy(guard))
      state='opening'
      live()
      check(sync(gate())===true)
      const binding=exact((await read(access.bind(context,next))).value,'context source openEntry')
      check(binding.context===context)
      methods(binding,'openEntry')
      source=exact(binding.source,'provider policy registration signal inspect')
      methods(source,'inspect')
      const {provider,policy,registration}=source
      const identity=field(policy,'identity')
      check(source.signal===signal && field(policy,'signal')===signal &&
        field(identity,'profile')===profileName && field(identity,'principal')===principal &&
        field(identity,'generation')===generation && field(provider,'next')===next &&
        field(registration,'provider')===provider && field(registration,'policy')===policy &&
        field(registration,'variant')===variant)
      narrow(field(policy,'expires'))
      live()
      entry=exact(sync(binding.openEntry(freeze({...source,inspect(){
        live()
        const v=exact(sync(source.inspect()),
          'variant profile platform arch target network profileDigest acp inference delivery authenticated signed approved exclusive immutable continuous included legacyFenced fallback service directNetwork identity provider policy registration generation now issued expires files runtime binary signal')
        check(field(v,'signal')===signal && field(v,'provider')===provider && field(v,'policy')===policy &&
          field(v,'registration')===registration && field(v,'identity')===identity &&
          field(v,'profile')===profileName && field(v,'generation')===generation)
        narrow(field(v,'expires'))
        const observed=field(v,'now')
        check(integer(observed))
        const now=live(observed)
        const guarded=sync(guard(now))
        check(integer(guarded) && guarded>=last && guarded<deadline)
        last=guarded
        active()
        // Entry authenticates the signal on its outer source. Its exact
        // inspection observation carries no separate signal field.
        const {signal:originalSignal,...observation}=v
        check(originalSignal===signal)
        return freeze({...observation,now:guarded})
      }}))),'run cancel')
      methods(entry,'run cancel')
      live()
      state='open'
      return freeze({context,guard,entry:freeze({run:runEntry,cancel(){
        stop()
        return held
      }})})
    }catch{return stop()}
  }

  return freeze({prepare,observe,open})
}
