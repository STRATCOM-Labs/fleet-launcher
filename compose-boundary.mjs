// Trusted operator composition only. An ordinary caller cannot supply this
// port. The protected supervisor owns custody, source handles, loading, Entry
// enrollment and independent receipt observations. Nothing here opens a client,
// discovers a host, or changes the ledger.
import {createHash} from 'node:crypto'
import {isPromise,isProxy} from 'node:util/types'
import {createLedger} from './claim-ledger.mjs'

const freeze=Object.freeze
const absent=()=>null
const unavailable=async()=>null
const disabled=freeze({deployment:null,prepare:absent,observe:absent,bind:unavailable,
  select:unavailable,ticket:absent,receipts:unavailable})
const variant='compose-windows-host/v2'
const profile='opencode-go'
const route='https://opencode.ai/inference/go/openai/v1/chat/completions'
const entryName='compose-entry.mjs'
const modules=freeze({
  "claim-ledger.mjs": "7C923CC21536EC8E875ABF65665AB5D85506A035D53D16A320474A210DA38FDE",
  "compose-attached-guard.mjs": "BA3EB3483E8C9A2927F0CCFBC33AC744358C02F7D265C0AB1D693C3005A10717",
  "compose-backend.mjs": "EC6B5BA20AE1F07DC4396840C32A1A1302B8C45775A3995B2DF9DE844CEE2626",
  "compose-composition.mjs": "86C9B09891CA3B695503C5D7FD43A7D7B85975B7A27A529A2214F3BA6C53DFD0",
  "compose-custody.mjs": "93B1FBC27FD8049849DFF8E37D06596A31DAD748FC95966AE491E1B95C1E706C",
  "compose-entry.mjs": "E90584413FD8FCDCD0E97196C00369097C9311EC19E969C2100038FF004D5B7A",
  "compose-handoff.mjs": "73263CA3A0918D7F3B999C79E6C74A40A94449053039D631D3E9B4F6F75BC100",
  "compose-host.mjs": "1AE7C0AA6820CA74025F8DF691295F9098A4975AECD7395E5412289A098765CE",
  "compose-identity.mjs": "561F9D907D86BEFF17942C768813B95BB3F031661BFFFB5BAFF385C627F168C3",
  "compose-isolation.mjs": "90B314A4A5A5F937DB76617C95CA667F8EAE6B7DB9F545069A441450C1CF26B3",
  "compose-lifecycle.mjs": "7DCCE2B85B5537A5373F322F649D612088C98B1C306A52839B5F16A1858FC380",
  "storage.mjs": "118F92A68775289A32D3ED55AA96DED1953D858EADE6F62E2FD9A9A9AEA2F50E",
  "compose-inventory.mjs": "2F58D1495487EC52833D7D76C676A81742A5BA44D56020F0F99C8F2EFC50F43C"
})
const inventoryPin=modules['compose-inventory.mjs'].toLowerCase()
const bootstrapPin='a7187fc0f47043e50ca617ab3e8e80fe1f230d215d61221d2295757a738d714a'
const profilePin='7af56a48f4b0348d7c19ffb1e6c14b962700b779fd36899d345fa4b961229ea2'
const closure='85512b4cafae472c604b386b41e6547fc7da3d07c955114a53e1942e95549809'
const runtimes=freeze({
  '22.20.0':'FDDDBF4581E046B8102815D56208D6A248950BB554570B81519A8A5DACFEE95D',
  '22.22.2':'AE1A50511BE58E987483FDBC12125407443926D2D394669ADE2352776E920DD3'
})
const platform=freeze({platform:'win32',arch:'x64',target:'linux/amd64',network:'none',
  delivery:'compose-stdio/v1',inference:'host-mediated',acp:'stdio'})
const stages=freeze(['write','pickup','worker-result','terminal','final-inspection'])
const assignmentKeys='id revision task scope queue profile role level lane operation'.split(' ')
const getAborted=Object.getOwnPropertyDescriptor(AbortSignal.prototype,'aborted').get
const then=Promise.prototype.then
const integer=n=>Number.isSafeInteger(n)&&n>0
const pin=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s)&&!/^[0]+$/.test(s)
const digest=x=>createHash('sha256').update(x).digest('hex')
const callable=x=>typeof x==='function'&&!isProxy(x)
const nativePromise=x=>isPromise(x)&&Object.getPrototypeOf(x)===Promise.prototype&&
  !Object.hasOwn(x,'constructor')&&!Object.hasOwn(x,'then')

function check(ok){
  if(ok!==true)throw Error('held')
}
function signalLive(signal){
  return !isProxy(signal)&&Object.getPrototypeOf(signal)===AbortSignal.prototype&&
    Reflect.apply(getAborted,signal,[])===false
}
function sync(value){
  if(isPromise(value)){
    if(nativePromise(value))Reflect.apply(then,value,[absent,absent])
    throw Error('held')
  }
  check(!isProxy(value))
  return value
}
function read(value){
  if(!isPromise(value))return Promise.resolve({value:sync(value)})
  check(nativePromise(value))
  return new Promise((resolve,reject)=>{
    Reflect.apply(then,value,[result=>resolve({value:result}),reject])
  })
}
function field(value,key){
  check(value!==null&&typeof value==='object'&&!isProxy(value)&&Object.isFrozen(value))
  const d=Object.getOwnPropertyDescriptor(value,key)
  check(d?.enumerable===true&&Object.hasOwn(d,'value')&&!isProxy(d.value))
  return d.value
}
function exact(value,shape,prototype=Object.prototype){
  sync(value)
  const keys=typeof shape==='string'?shape.split(' '):shape
  check(value!==null&&typeof value==='object'&&Object.getPrototypeOf(value)===prototype&&
    Object.isFrozen(value)&&Reflect.ownKeys(value).length===keys.length)
  for(const key of keys)field(value,key)
  return value
}
function methods(value,names){
  for(const name of names.split(' '))check(callable(field(value,name)))
}
function sameAssignment(a,b){
  return assignmentKeys.every(k=>a[k]===b[k])
}

export function createComposeBoundary(config,custody){
  let deployment,selector,assignment,source,ledger,query
  try{
    check(arguments.length===2)
    exact(config,'deployment selector assignment')
    exact(custody,'inspect load enroll readStages')
    methods(custody,'inspect load enroll readStages')
    deployment=config.deployment
    selector=config.selector
    assignment=config.assignment
    exact(deployment,'profile host principal generation signal ticket')
    const {host,principal,generation,signal,ticket}=deployment
    exact(ticket,'version commit identity profilePin checks publication inventoryPin bootstrapPin closure host generation runtime binary ids issued expires provenance')
    check(deployment.profile===profile&&pin(host)&&pin(principal)&&integer(generation)&&signalLive(signal)&&
      ticket.host===host&&ticket.generation===generation&&pin(ticket.identity)&&pin(ticket.provenance)&&
      ticket.profilePin===profilePin&&ticket.inventoryPin===inventoryPin&&ticket.bootstrapPin===bootstrapPin&&
      ticket.closure===closure&&typeof ticket.runtime==='string'&&Object.hasOwn(runtimes,ticket.runtime)&&
      runtimes[ticket.runtime]===ticket.binary&&
      integer(ticket.issued)&&integer(ticket.expires)&&ticket.issued<ticket.expires)
    const names=[...Object.keys(modules),'compose/home.json','BOOTSTRAP.md'].sort()
    exact(ticket.ids,names)
    const bindings=names.map(name=>[name,ticket.ids[name]])
    check(bindings.every(([,id])=>pin(id))&&new Set(bindings.map(([,id])=>id)).size===names.length&&
      pin(ticket.checks)&&pin(ticket.publication)&&typeof ticket.version==='string'&&
      typeof ticket.commit==='string'&&/^[a-f0-9]{40}$/.test(ticket.commit))
    const statement=['deployment/v2',ticket.version,ticket.commit,ticket.identity,ticket.checks,ticket.publication,
      ticket.profilePin,ticket.inventoryPin,ticket.bootstrapPin,ticket.closure,host,generation,ticket.runtime,
      ticket.binary,ticket.issued,ticket.expires,bindings]
    check(digest(JSON.stringify(statement)+'\n')===ticket.provenance)
    exact(selector,'signal inspect review approved compose current now')
    methods(selector,'inspect review approved compose current now')
    check(selector.signal===signal)
    exact(assignment,'source storage journal acp goPort expires')
    source=exact(assignment.source,'policy grant challenge peer incarnation task cost expires wire')
    const {policy,grant,wire}=source
    exact(policy,'identity ledger plan signal issued expires budget maxBytes')
    exact(wire,'url model userAgent session region billingSource maxCompletionTokens maxAllowance')
    const {identity,plan}=policy
    const grantEntry=exact(field(grant,'entry'),[...assignmentKeys,'stage','owner','receipt'])
    check(grantEntry.stage==='claimed'&&grantEntry.owner===field(identity,'owner')&&
      field(identity,'principal')===principal&&field(identity,'generation')===generation&&
      field(identity,'profile')===profile&&pin(field(identity,'session'))&&
      field(grant,'generation')===generation&&field(assignment.storage,'original')===grant&&
      policy.signal===signal&&field(plan,'profile')===profile&&field(plan,'backend')==='compose'&&
      field(plan,'trust')==='synthetic'&&field(plan,'executable')===false&&
      source.peer!==principal&&pin(source.peer)&&pin(source.challenge)&&pin(source.incarnation)&&
      integer(source.cost)&&integer(policy.budget)&&source.cost<=policy.budget&&
      typeof source.task==='string'&&source.task.length<=128&&digest(source.task)===grantEntry.task&&
      wire.url===route&&['go','go-plus'].includes(wire.billingSource)&&
      [policy.issued,policy.expires,grant.issued,grant.expires,plan.expires,source.expires,assignment.expires].every(integer)&&
      source.expires<=plan.expires)
    const port=policy.ledger
    methods(port,'snapshot verify')
    check(field(port,'owner')===identity.owner)
    ledger=createLedger(freeze({owner:port.owner,refId:field(port,'refId'),
      snapshot:()=>port.snapshot(),
      verify(request){
        query=request
        return port.verify(request)
      },
      compareAndSet:unavailable
    }))
    exact(assignment.goPort,'inspect dispatch readOutcome')
    methods(assignment.goPort,'inspect dispatch readOutcome')
  }catch{return disabled}

  const {host,principal,generation,signal,ticket:approval}=deployment
  const {policy,grant,wire}=source
  const {owner,session}=policy.identity
  const operation=grant.entry.operation
  let until=Math.min(approval.expires,assignment.expires,source.expires,policy.expires,grant.expires,policy.plan.expires)
  let last=Math.max(approval.issued,policy.issued,grant.issued),phase='fresh'
  let objects,context=null,checking=false,selected=null,offer,ticket
  let originalScope,attempt,reservation,authorization,effectReservation,binding
  let outcome=false,readingOutcome=false,dispatching=false

  function hold(){
    phase='held'
    return null
  }
  function live(){
    check(phase!=='held'&&signalLive(signal)&&last<until)
  }
  function narrow(expires){
    check(integer(expires))
    until=Math.min(until,expires)
    live()
  }
  function sample(c,selection){
    if(checking){hold();throw Error('held')}
    checking=true
    try{
      live()
      const v=exact(sync(custody.inspect(deployment,c,selection)),
        'deployment context selection principal host generation signal now expires objects reservation authenticated signed approved exclusive continuous immutable storage entitled priorClear includedOnly paidOverflowDisabled fallback legacyFenced service directNetwork platform arch target network delivery inference acp runtime binary provenance')
      check(v.deployment===deployment&&v.context===c&&v.selection===selection&&v.principal===principal&&
        v.host===host&&v.generation===generation&&v.signal===signal&&integer(v.now)&&v.now>=last&&
        ['authenticated','signed','approved','exclusive','continuous','immutable','storage','entitled','priorClear',
          'includedOnly','paidOverflowDisabled','legacyFenced'].every(key=>v[key]===true)&&
        v.fallback===false&&v.service===false&&v.directNetwork===false&&
        Object.entries(platform).every(([key,value])=>v[key]===value)&&
        v.runtime===approval.runtime&&v.binary===approval.binary&&v.provenance===approval.provenance)
      check(v.objects!==null&&typeof v.objects==='object'&&Object.isFrozen(v.objects)&&
        (objects===undefined||objects===v.objects))
      exact(v.objects,Object.keys(approval.ids))
      for(const [name,id] of Object.entries(approval.ids)){
        check(exact(v.objects[name],'id bytes').id===id)
      }
      objects=v.objects
      last=v.now
      narrow(v.expires)
      return v
    }catch{hold();throw Error('held')}
    finally{checking=false}
  }
  function verifyImage(c){
    exact(c,'profile ticket policy signal image')
    check(c.profile===profile&&c.ticket===approval&&c.signal===signal&&
      field(c.policy,'profile')===profile&&field(c.policy,'backend')==='compose'&&
      field(c.policy,'signal')===signal)
    const image=exact(c.image,'entry identity signal modules')
    check(image.entry===entryName&&image.identity===approval.identity&&image.signal===signal)
    // Loader R5 builds this map with no prototype. Preserve its exact object
    // and apply the same own-data, shape and digest checks to either form.
    const mapPrototype=Object.getPrototypeOf(image.modules)===null?null:Object.prototype
    const texts=exact(image.modules,Object.keys(modules),mapPrototype)
    for(const [name,sha] of Object.entries(modules)){
      check(typeof texts[name]==='string'&&texts[name].length<=262144&&digest(texts[name]).toUpperCase()===sha)
    }
    narrow(field(c.policy,'expires'))
  }
  function prepare(capture){
    try{
      check(arguments.length===1&&phase==='fresh'&&callable(capture))
      phase='prepared'
      sample(null,null)
      return freeze({selector,ticket:approval,simulate:capture,observe(){
        try{
          check(phase==='prepared'&&context===null)
          const view=sample(null,null)
          return freeze({variant,profile,...platform,authenticated:view.authenticated,
            signed:view.signed,approved:view.approved,exclusive:view.exclusive,immutable:view.immutable,
            continuous:view.continuous,included:view.includedOnly,legacyFenced:view.legacyFenced,
            fallback:view.fallback,service:view.service,directNetwork:view.directNetwork,ticket:approval,signal,
            host,generation,runtime:approval.runtime,binary:approval.binary,provenance:approval.provenance,
            inventoryPin,bootstrapPin,objects:view.objects,simulate:capture})
        }catch{return hold()}
      }})
    }catch{return hold()}
  }
  function observe(original,c,selection){
    try{
      check(arguments.length===3&&original===deployment&&(context===null||context===c))
      if(c!==null&&context===null){
        check(phase==='prepared')
        verifyImage(c)
        context=c
      }
      if(selection!==null){
        check(phase==='ticketed'||phase==='settling'||phase==='settled')
        exact(selection,'ticket go expires')
        check(selection.ticket===ticket&&integer(selection.expires)&&
          (selected===null||selected===selection))
        narrow(selection.expires)
        selected=selection
      }
      const v=sample(c,selection)
      return freeze({deployment,context:c,selection,principal,generation,signal,now:v.now,expires:until,
        authenticated:true,original:true,exclusive:true,storage:true,entitled:true,priorClear:true,
        includedOnly:true,paidOverflowDisabled:true,fallback:false})
    }catch{return hold()}
  }
  async function bind(c,hooks){
    try{
      check(arguments.length===2&&phase==='prepared'&&context!==null&&c===context)
      exact(hooks,'next infer')
      methods(hooks,'next infer')
      phase='binding'
      sample(c,null)
      const loaded=exact((await read(custody.load(c.image))).value,'image openComposeEntry')
      check(loaded.image===c.image&&callable(loaded.openComposeEntry))
      sample(c,null)
      const enrolled=exact((await read(custody.enroll(c,hooks))).value,'context provider registration inspect')
      const {provider,registration,inspect}=enrolled
      check(enrolled.context===context&&field(provider,'next')===hooks.next&&field(provider,'infer')===hooks.infer&&
        field(registration,'provider')===provider&&field(registration,'policy')===policy&&
        field(registration,'variant')===variant&&callable(inspect))
      sample(c,null)
      phase='bound'
      return freeze({context,source:freeze({provider,registration,policy,signal,inspect}),
        openEntry:loaded.openComposeEntry})
    }catch{return hold()}
  }

  function scoped(scope){
    exact(scope,'operation owner session generation allocationHead challenge peer incarnation hostModel wire')
    check(scope.operation===operation&&scope.owner===owner&&scope.session===session&&
      scope.generation===generation&&scope.allocationHead===grant.head&&scope.challenge===source.challenge&&
      scope.peer===source.peer&&scope.incarnation===source.incarnation&&scope.hostModel===policy.identity.model&&
      scope.wire===wire&&(originalScope===undefined||scope===originalScope)&&selected!==null&&phase==='ticketed')
    originalScope=scope
  }
  const goPort=freeze({
    inspect(scope,step){
      try{
        check(arguments.length===2&&['preflight','effect','outcome'].includes(step))
        scoped(scope)
        const before=sample(context,selected)
        const v=exact(sync(assignment.goPort.inspect(scope,step)),
          'scope phase reservation authorization now expires allowanceRemaining authenticated authorized authMode modelEligible regionAllowed routeBound paidOverflowDisabled includedOnly atomicIncludedOnly retainedOutcomes')
        check(v.scope===scope&&v.phase===step&&pin(v.authorization)&&
          (authorization===undefined||v.authorization===authorization)&&v.authMode==='console-api-key'&&
          integer(v.now)&&v.now>=last&&typeof v.allowanceRemaining==='number'&&
          Number.isFinite(v.allowanceRemaining)&&v.allowanceRemaining>=0&&
          (step==='outcome'||v.allowanceRemaining>=wire.maxAllowance)&&
          ['authenticated','authorized','modelEligible','regionAllowed','routeBound','paidOverflowDisabled',
            'includedOnly','atomicIncludedOnly','retainedOutcomes'].every(key=>v[key]===true))
        last=v.now
        narrow(v.expires)
        const after=sample(context,selected)
        check(before.reservation===after.reservation&&v.reservation===after.reservation)
        if(step==='preflight'){
          check(authorization===undefined&&v.reservation===null)
          authorization=v.authorization
        }else if(step==='effect'){
          check(authorization!==undefined&&dispatching&&reservation===undefined&&v.reservation!==null)
          effectReservation=v.reservation
        }else{
          check(attempt!==undefined&&v.reservation===reservation)
        }
        return v
      }catch{return hold()}
    },
    async dispatch(scope,commit,effectSignal){
      let open=false,called=false
      try{
        scoped(scope)
        check(arguments.length===3&&!dispatching&&attempt===undefined&&authorization!==undefined&&callable(commit)&&signalLive(effectSignal))
        dispatching=true
        sample(context,selected)
        open=true
        const returned=assignment.goPort.dispatch(scope,original=>{
          try{
            check(open&&!called&&signalLive(effectSignal))
            called=true
            const v=sample(context,selected)
            check(original!==null&&original===v.reservation&&field(original,'entry')===grant.entry&&
              field(original,'allocationHead')===grant.head&&field(original,'mode')==='attached'&&
              field(original,'owner')===owner&&field(original,'session')===session&&
              field(original,'incarnation')===source.incarnation)
            const request=exact(sync(commit(original)),'url method headers body')
            check(request.url===wire.url&&request.method==='POST'&&signalLive(effectSignal)&&
              effectReservation===original)
            check(sample(context,selected).reservation===original)
            reservation=original
            return request
          }catch{return hold()}
        },effectSignal)
        // The port may wait for its protected effect window. The gate can
        // run once, synchronously within that window, and closes on reply.
        const result=(await read(returned)).value
        open=false
        check(called&&reservation!==undefined&&pin(result)&&signalLive(effectSignal))
        check(sample(context,selected).reservation===reservation)
        attempt=result
        return result
      }catch{return hold()}
      finally{open=false}
    },
    async readOutcome(scope,original,effectSignal){
      try{
        scoped(scope)
        check(arguments.length===3&&original===attempt&&pin(attempt)&&!readingOutcome&&signalLive(effectSignal))
        readingOutcome=true
        check(sample(context,selected).reservation===reservation)
        const result=(await read(assignment.goPort.readOutcome(scope,original,effectSignal))).value
        exact(result,'scope attempt reservation operation binding authorization requestDigest region authenticated original durable independent strictJson status body')
        check(result.scope===scope&&result.attempt===attempt&&result.reservation===reservation&&
          result.operation===operation&&result.authorization===authorization&&pin(result.binding)&&
          pin(result.requestDigest)&&result.region===wire.region&&result.status===200&&
          result.original===true&&result.strictJson===true&&result.authenticated===true&&result.independent===true&&result.durable===true&&
          signalLive(effectSignal)&&sample(context,selected).reservation===reservation)
        binding=result.binding
        outcome=true
        return result
      }catch{return hold()}
    }
  })
  async function select(c,previous){
    try{
      check(arguments.length===2&&phase==='bound'&&c===context&&previous===null)
      phase='selecting'
      sample(c,null)
      const v=await ledger.read()
      sample(c,null)
      check(v.state==='ok'&&v.head===grant.head&&query?.head===v.head)
      const ready=v.entries.find(e=>e.operation===operation)
      check(ready?.stage==='ready'&&sameAssignment(ready,grant.entry)&&
        !v.entries.some(e=>e.stage!=='ready'&&e.stage!=='complete'&&(e.lane===ready.lane||e.owner===owner)))
      offer=freeze({source,acp:assignment.acp,goPort,expires:until})
      phase='offered'
      return offer
    }catch{return hold()}
  }
  function issue(c,original,io){
    try{
      check(arguments.length===3&&phase==='offered'&&c===context&&original===offer)
      exact(io,'ready send event request reply cancel')
      methods(io,'ready send event request reply cancel')
      sample(c,null)
      const {challenge,peer,incarnation,task,cost,expires}=source
      ticket=freeze({grant,storage:assignment.storage,journal:assignment.journal,io,
        challenge,peer,incarnation,task,cost,expires})
      phase='ticketed'
      return ticket
    }catch{return hold()}
  }
  async function receipts(c,selection){
    try{
      check(arguments.length===2&&phase==='ticketed'&&c===context&&selection===selected&&
        selection!==null&&outcome&&pin(attempt))
      phase='settling'
      check(sample(c,selection).reservation===reservation)
      const proof=exact((await read(custody.readStages(c,selection))).value,
        'context selection reservation attempt operation binding owner session generation head stages verified settled uncertain')
      check(sample(c,selection).reservation===reservation)
      const v=await ledger.read()
      check(sample(c,selection).reservation===reservation)
      check(v.state==='ok'&&v.head===proof.head&&query?.head===v.head&&proof.context===context&&
        proof.selection===selected&&proof.reservation===reservation&&proof.attempt===attempt&&
        proof.operation===operation&&proof.binding===binding&&proof.owner===owner&&proof.session===session&&proof.generation===generation&&
        proof.verified===true&&proof.settled===true&&proof.uncertain===false)
      const row=v.entries.find(e=>e.operation===operation)
      const pickup=query.history.find(e=>e.operation===operation&&e.stage==='pickup')
      check(row?.stage==='complete'&&row.owner===owner&&sameAssignment(row,grant.entry)&&pickup?.owner===owner)
      const chain=proof.stages
      check(Array.isArray(chain)&&Object.getPrototypeOf(chain)===Array.prototype&&chain.length===stages.length&&
        Reflect.ownKeys(chain).length===stages.length+1&&Object.isFrozen(chain))
      const distinct=new Set()
      let previous=null
      for(const [index,name] of stages.entries()){
        const event=exact(field(chain,index),'stage digest previous verified independent durable')
        check(event.stage===name&&pin(event.digest)&&!distinct.has(event.digest)&&event.previous===previous&&
          event.verified===true&&event.independent===true&&event.durable===true)
        distinct.add(event.digest)
        previous=event.digest
      }
      const [writeAck,pickupDigest,workerResult,terminal,finalInspection]=distinct
      check(pickupDigest===pickup.receipt&&terminal===row.receipt)
      live()
      phase='settled'
      return freeze({selection,head:v.head,owner,session,generation,operation,terminal,writeAck,
        pickup:pickupDigest,workerResult,finalInspection,verified:true,independent:true,durable:true,settled:true,uncertain:false})
    }catch{return hold()}
  }

  return freeze({deployment,prepare,observe,bind,select,ticket:issue,receipts})
}
