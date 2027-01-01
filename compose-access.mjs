// Offline composition of the existing protected access ports. The boundary
// owns independent deployment, authority, stable Entry loading and canonical
// observations. It alone may supply the original ACP and Go operator ports.
// Neither this bridge nor the worker discovers credentials or endpoints.
import {isPromise,isProxy} from 'node:util/types'
import {createComposeGoProvider} from './compose-go-provider.mjs'
import {createComposeMediation} from './compose-mediation.mjs'

const freeze=Object.freeze
const absent=()=>null
const unavailable=async()=>null
const disabled=freeze({deployment:null,prepare:absent,observe:absent,bind:unavailable,
  select:unavailable,receipts:unavailable})
const integer=n=>Number.isSafeInteger(n) && n>0
const pin=s=>typeof s==='string' && /^[a-f0-9]{64}$/.test(s) && !/^0+$/.test(s)
const aborted=Object.getOwnPropertyDescriptor(AbortSignal.prototype,'aborted').get
const promiseThen=Promise.prototype.then
const profileName='opencode-go'
const variant='compose-windows-host/v2'

function check(ok){
  if(ok!==true)throw Error('held')
}
function promise(x){
  return isPromise(x) && Object.getPrototypeOf(x)===Promise.prototype &&
    !Object.hasOwn(x,'constructor') && !Object.hasOwn(x,'then')
}
function sync(x){
  if(isPromise(x)){
    if(promise(x))Reflect.apply(promiseThen,x,[absent,absent])
    throw Error('held')
  }
  check(!isProxy(x))
  return x
}
function field(x,k){
  check(x!==null && typeof x==='object' && !isProxy(x) && Object.isFrozen(x))
  const d=Object.getOwnPropertyDescriptor(x,k)
  check(d?.enumerable===true && Object.hasOwn(d,'value') && !isProxy(d.value))
  return d.value
}
function exact(x,names){
  sync(x)
  const keys=names.split(' ')
  check(x!==null && typeof x==='object' && Object.isFrozen(x) &&
    Object.getPrototypeOf(x)===Object.prototype && Reflect.ownKeys(x).length===keys.length)
  for(const key of keys)field(x,key)
  return x
}
function callable(f){return typeof f==='function' && !isProxy(f)}
function read(x){
  if(!isPromise(x))return Promise.resolve({value:sync(x)})
  check(promise(x))
  return new Promise((resolve,reject)=>{
    Reflect.apply(promiseThen,x,[value=>resolve({value}),()=>reject(Error('held'))])
  })
}

// The protected boundary is supplied only by the existing authenticated
// supervisor. It has deployment, prepare(capture), observe(deployment,
// context, selection), bind(context, {next,infer}), select(context, previous),
// ticket(context, offer, io), and receipts(context, selection).
//
// select is read-only and returns frozen {source,acp,goPort,expires}. source
// uses the Go R2 projection including wire. ticket constructs the original
// frozen Host ticket with the indicated I/O and registers that SAME object
// with its original verifier. No reservation or effect occurs in either
// method. bind returns the original loaded Entry and binds the supplied next
// and infer on its provider before authenticating the registration.
//
// observe independently confirms the exact selection, prior settlement and
// protected deadline. Receipts read back existing durable phase evidence.
// Nothing here treats local objects, provider output or a write ACK as proof
// of authority, pickup or completion.
export function createComposeAccess(boundary){
  let deployment
  try{
    check(arguments.length===1)
    exact(boundary,'deployment prepare observe bind select ticket receipts')
    for(const n of ['prepare','observe','bind','select','ticket','receipts'])
      check(callable(boundary[n]))
    deployment=exact(boundary.deployment,'profile host principal generation signal ticket')
    check(deployment.profile===profileName && pin(deployment.host) && pin(deployment.principal) &&
      integer(deployment.generation) && field(deployment.ticket,'host')===deployment.host &&
      field(deployment.ticket,'generation')===deployment.generation &&
      integer(field(deployment.ticket,'expires')) &&
      Reflect.apply(aborted,deployment.signal,[])===false)
  }catch{return disabled}

  const {principal,generation,signal,ticket:deploymentTicket}=deployment
  let state='fresh',last=0,expires=deploymentTicket.expires,checking=false,selecting=false
  let context=null,source,current
  const offered=new Set()

  function stop(){
    if(state!=='held'){
      state='held'
      try{if(current)sync(current.mediation.io.cancel())}catch{}
    }
    return null
  }
  function retained(){
    check(state!=='held' && Reflect.apply(aborted,signal,[])===false)
  }
  function narrow(until){
    check(integer(until))
    expires=Math.min(expires,until)
    check(last<expires)
  }

  function sample(c,selection){
    if(checking){stop();throw Error('held')}
    checking=true
    try{
      retained()
      const v=exact(sync(boundary.observe(deployment,c,selection)),
        'deployment context selection principal generation signal now expires authenticated original exclusive storage entitled priorClear includedOnly paidOverflowDisabled fallback')
      check(v.deployment===deployment && v.context===c && v.selection===selection &&
        v.principal===principal && v.generation===generation && v.signal===signal &&
        v.authenticated===true && v.original===true && v.exclusive===true && v.storage===true &&
        v.entitled===true && v.priorClear===true && v.includedOnly===true && v.paidOverflowDisabled===true &&
        v.fallback===false && integer(v.now) && v.now>=last)
      last=v.now
      narrow(v.expires)
      retained()
      return v
    }catch{stop();throw Error('held')}
    finally{checking=false}
  }

  function prepare(capture){
    try{
      check(arguments.length===1 && state==='fresh' && callable(capture))
      state='preparing'
      sample(null,null)
      const port=exact(sync(boundary.prepare(capture)),'selector ticket observe simulate')
      check(port.ticket===deploymentTicket && port.simulate===capture && field(port.selector,'signal')===signal &&
        callable(port.observe))
      sample(null,null)
      state='prepared'
      return port
    }catch{return stop()}
  }
  function observe(original,c,selection){
    try{
      check(arguments.length===3 && original===deployment)
      if(c===null)check(context===null)
      else{
        const approved=exact(c,'profile ticket policy signal image')
        check(approved.profile===profileName && approved.ticket===deploymentTicket && approved.signal===signal &&
          field(approved.image,'entry')==='compose-entry.mjs' && field(approved.image,'signal')===signal &&
          field(approved.image,'identity')===field(deploymentTicket,'identity') &&
          (context===null || context===c))
        context=c
      }
      check(selection===null || selection===current?.selection)
      return sample(c,selection)
    }catch{return stop()}
  }

  async function infer(input,gate){
    try{
      check(arguments.length===2 && this===source?.provider && state==='bound' &&
        current && !current.taking && !current.finished && callable(gate))
      const selected=current
      check(field(input,'operation')===selected.operation)
      selected.taking=true
      sample(context,selected.selection)
      const result=(await read(selected.mediation.infer(input,gate))).value
      sample(context,selected.selection)
      check(current===selected && result!==null && field(result,'operation')===selected.operation)
      selected.result=true
      return result
    }catch{return stop()}
  }

  async function bind(c,next){
    try{
      check(arguments.length===2 && state==='prepared' && context!==null && c===context && callable(next))
      state='binding'
      sample(context,null)
      const request=freeze({next,infer})
      const loaded=exact((await read(boundary.bind(c,request))).value,'context source openEntry')
      check(loaded.context===context && callable(loaded.openEntry))
      source=exact(loaded.source,'provider policy registration signal inspect')
      const identity=field(source.policy,'identity')
      check(source.signal===signal && field(source.policy,'signal')===signal &&
        field(identity,'principal')===principal && field(identity,'generation')===generation &&
        field(identity,'profile')===profileName && field(source.provider,'next')===next &&
        field(source.provider,'infer')===infer && field(source.registration,'provider')===source.provider &&
        field(source.registration,'policy')===source.policy && field(source.registration,'variant')===variant)
      sample(context,null)
      state='bound'
      return loaded
    }catch{return stop()}
  }

  async function select(c,previous){
    try{
      check(arguments.length===2 && state==='bound' && c===context && !selecting)
      if(current){
        check(current.finished && field(previous,'stage')==='complete' &&
          field(previous,'operation')===current.operation && field(previous,'receipt')===current.finished)
      }else check(previous===null)
      selecting=true
      sample(context,null)
      const offer=exact((await read(boundary.select(c,previous))).value,'source acp goPort expires')
      sample(context,null)
      const candidate=exact(offer.source,'policy grant challenge peer incarnation task cost expires wire')
      const {policy,grant,challenge,peer,incarnation,task,cost}=candidate
      const operation=field(field(grant,'entry'),'operation')
      check(policy===source.policy && field(grant,'generation')===generation && pin(operation) && !offered.has(operation))
      narrow(offer.expires)
      narrow(candidate.expires)
      narrow(field(grant,'expires'))
      const go=createComposeGoProvider(candidate,offer.goPort)
      const mediation=createComposeMediation(freeze({
        policy,grant,challenge,peer,incarnation,task,cost,expires:candidate.expires
      }),offer.acp,go.included)
      // No policy or wire material is forwarded with the ticket. The original
      // protected provider binds these exact I/O capabilities before select
      // returns. Operator's next runs the same go.preflight before release.
      const ticket=exact(sync(boundary.ticket(c,offer,mediation.io)),
        'grant storage journal io challenge peer incarnation task cost expires')
      check(ticket.io===mediation.io && ticket.grant===grant &&
        ['challenge','peer','incarnation','task','cost','expires'].every(k=>ticket[k]===candidate[k]))
      const selection=freeze({ticket,go,expires})
      current={selection,operation,mediation,taking:false,result:false,finished:null,reading:false}
      sample(context,selection)
      offered.add(operation)
      return selection
    }catch{return stop()}
    finally{selecting=false}
  }

  async function receipts(c,selection){
    try{
      check(arguments.length===2 && state==='bound' && c===context && current &&
        selection===current.selection && current.result && !current.reading && !current.finished)
      const original=current
      original.reading=true
      sample(context,selection)
      const proof=exact((await read(boundary.receipts(c,selection))).value,
        'selection head owner session generation operation terminal writeAck pickup workerResult finalInspection verified independent durable settled uncertain')
      sample(context,selection)
      check(current===original && proof.selection===selection && proof.operation===original.operation &&
        proof.verified===true && proof.independent===true && proof.durable===true && proof.settled===true &&
        proof.uncertain===false && pin(proof.terminal))
      original.finished=proof.terminal
      return proof
    }catch{return stop()}
  }
  return freeze({deployment,prepare,observe,bind,select,receipts})
}
