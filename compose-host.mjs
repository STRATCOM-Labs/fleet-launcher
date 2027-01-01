// Offline synthetic composition. All references come from the protected
// operator, never from a worker, checkout, issue body or approval text.
// verify must validate a fresh proof of possession and return independent
// current references for the signed policy and compatible original host.
// Provider and queue own deadlines, cross-process exclusion, prior receipts,
// one-use inference and synchronous withdrawal before any observable loss.
// All gated effects must call their gate exactly once at the protected commit.
// No timers, client discovery, native transport, credentials or retry here.
import {registerIdentity,legacyIdentity} from './compose-identity.mjs'
import {createHash} from 'node:crypto'
import {isPromise,isProxy} from 'node:util/types'
import {createComposeComposition} from './compose-composition.mjs'
import {createComposeAttachedGuard} from './compose-attached-guard.mjs'
import {createLedger} from './claim-ledger.mjs'

const freeze=Object.freeze
const status=state=>freeze({state,executable:false})
const held=status('held')
const disabled=freeze({run:async()=>held,cancel:()=>held})
const aborted=Object.getOwnPropertyDescriptor(AbortSignal.prototype,'aborted').get
const hex=s=>typeof s==='string' && s.length===64 && /^[0-9a-f]+$/.test(s) && !/^0+$/.test(s)
const hash=s=>createHash('sha256').update(s).digest('hex')
const pos=x=>Number.isSafeInteger(x) && x>0
function check(value){if(value!==true)throw Error('held')}
function sync(x){
  if(isPromise(x)){
    Promise.prototype.then.call(x,undefined,()=>undefined)
    throw Error('held')
  }
  return x
}
function field(x,k){
  check(!!x && typeof x==='object' && !isProxy(x))
  const d=Object.getOwnPropertyDescriptor(x,k)
  check(d?.enumerable===true && Object.hasOwn(d,'value') && !isProxy(d.value))
  return d.value
}
function exact(x,names){
  const keys=names.split(' ')
  check(!!x && typeof x==='object' && !isProxy(x) && Object.isFrozen(x) &&
    Object.getPrototypeOf(x)===Object.prototype && Reflect.ownKeys(x).length===keys.length)
  for(const name of keys)field(x,name)
  return x
}
function methods(x,names){
  for(const name of names.split(' '))check(typeof field(x,name)==='function')
}
function line(s){
  check(typeof s==='string' && s.length<=256 && /^[ -~]+\n$/.test(s))
  return s
}
const keys='id revision task scope queue profile role level lane operation stage owner receipt'
function matches(observed,original,stage){
  return keys.split(' ').every(k=>observed[k]===(k==='stage'?stage:
    stage==='ready' && (k==='owner'||k==='receipt')?null:original[k]))
}
// verify().acks is the existing protected provider's retained evidence
// that the ORIGINAL terminal response was acknowledged. It must attest that
// exact history at the current head. Never derive it from a completed CAS,
// a worker report, or the existence of a result. Missing evidence holds.
// The original Compose acknowledgment must already bind its immutable
// journal digest, generation and session. Never fill them from a new
// checkpoint, even if an older acknowledgment otherwise looks valid.
function acknowledgments(rows,required,pending){
  check(Array.isArray(rows) && !isProxy(rows) && Object.isFrozen(rows) &&
    rows.length<=4096 && Reflect.ownKeys(rows).length===rows.length+1)
  const found=new Map()
  for(let i=0;i<rows.length;i++){
    const raw=field(rows,String(i))
    if(Object.hasOwn(raw,'backend')){
      const n=exact(raw,'version backend owner operation receipt acknowledgment generation session journal')
      check(n.version===1 && n.backend==='native' && !found.has(n.operation) &&
        [n.owner,n.operation,n.receipt,n.acknowledgment].every(hex))
      found.set(n.operation,n)
      continue
    }
    const a=exact(raw,
      'owner operation receipt binding head previous evidence result journal generation session original durable acknowledged')
    check(a.original===true && a.durable===true && a.acknowledged===true &&
      typeof a.head==='string' && /^[a-f0-9]{40}$/.test(a.head) && !/^0+$/.test(a.head) &&
      [a.owner,a.operation,a.receipt,a.binding,a.previous,a.evidence,a.result,a.journal,a.session].every(hex) && pos(a.generation) &&
      !found.has(a.operation))
    const q={stage:'complete',binding:a.binding,head:a.head,previous:a.previous}
    check(hash(JSON.stringify(['compose-event/v1',q,a.evidence,a.result]))===a.receipt)
    found.set(a.operation,a)
  }
  check(!found.has(pending))
  for(const entry of required){
    const ack=found.get(entry.operation)
    check(ack && ack.owner===entry.owner && ack.receipt===entry.receipt && hash(JSON.stringify(ack))===entry.ack)
  }
  return found
}
// Read-only backend verdicts come from the original authenticated verifier.
// It must attest the prior generation, exact journal and acknowledgment,
// and exclude an unsettled replacement. Native bytes are never re-encoded
// as Compose events. A completion on the shared ledger alone cannot qualify.
function settlement(provider,t,query,entry,ack,id,original){
  const chain=query.history.filter(x=>x.operation===entry.operation)
  const p=exact(sync(provider.checkpoint(t,'terminal-v1',entry.operation)),
    'version backend refId owner generation session operation chain pickup receipt ack journal verified settled exclusive fenced pending disputed head')
  check(ack && ack.receipt===entry.receipt && ack.owner===entry.owner &&
    p.version===1 && p.refId===query.refId && p.head===query.head &&
    p.operation===entry.operation && p.owner===entry.owner && p.receipt===entry.receipt &&
    p.ack===hash(JSON.stringify(ack)) && p.chain===hash(JSON.stringify(chain)) &&
    chain.length===5 && p.pickup===chain[3].receipt && hex(p.journal) && hex(p.session) &&
    p.verified===true && p.settled===true && p.exclusive===true && p.pending===false &&
    p.disputed===false && pos(p.generation))
  if(p.backend==='native'){
    check(!original && ack.backend==='native' && p.generation===ack.generation &&
      p.session===ack.session && p.journal===ack.journal && p.generation<id.generation &&
      p.owner!==id.owner && p.fenced===true)
  }else{
    check(p.backend==='compose' && !Object.hasOwn(ack,'backend') && p.pickup===ack.previous &&
      p.journal===ack.journal && p.generation===ack.generation && p.session===ack.session &&
      (p.owner===id.owner ? p.generation===id.generation && p.session===id.session && p.fenced===false :
        p.generation<id.generation && p.fenced===true))
    if(original)check(original.journal===p.journal && original.binding===ack.binding &&
      original.head===ack.head && original.previous===p.pickup)
  }
  return freeze({operation:p.operation,owner:p.owner,receipt:p.receipt,ack:p.ack})
}
// Proposed protected-provider continuation evidence. The existing terminal
// acknowledgment precedes the final guard decision and cannot stand in for
// it. Readback must independently authenticate an original durable positive
// result against this exact terminal entry and canonical head.
function guardSettlement(provider,t,head,refId,entry,ack){
  const original=exact(sync(provider.checkpoint(t,'attached-terminal-v1',entry.operation)),
    'version head refId owner operation generation session receipt ack entry journal verified positive durable pending disputed')
  check(original.version===1 && original.head===head && original.refId===refId &&
    original.owner===entry.owner && original.operation===entry.operation &&
    original.generation===ack.generation && original.session===ack.session &&
    original.receipt===entry.receipt && original.ack===hash(JSON.stringify(ack)) &&
    original.entry===hash(JSON.stringify(entry)) && original.journal===ack.journal &&
    original.verified===true && original.positive===true && original.durable===true &&
    original.pending===false && original.disputed===false)
}
// Proposed read-only proof for the same-owner legacy exception. The original
// provider must authenticate the execution mode and account from retained
// enrollment evidence. Neither the caller's current identity nor the earlier
// terminal acknowledgment carries that evidence.
function originalComposeMode(provider,t,head,refId,entry,ack){
  const original=exact(sync(provider.checkpoint(t,'original-compose-mode-v1',entry.operation)),
    'version head refId owner operation generation session receipt ack entry journal account mode verified original durable')
  check(original.version===1 && original.head===head && original.refId===refId &&
    original.owner===entry.owner && original.operation===entry.operation &&
    original.generation===ack.generation && original.session===ack.session &&
    original.receipt===entry.receipt && original.ack===hash(JSON.stringify(ack)) &&
    original.entry===hash(JSON.stringify(entry)) && original.journal===ack.journal &&
    original.verified===true && original.original===true && original.durable===true)
  if(original.mode==='legacy'){
    check(legacyIdentity(original))
  }else{
    check(original.mode==='guarded' && hex(original.account))
  }
  return original.mode
}
export function createComposeHost(provider,policy,registration,entryGuard){
  const guardedEntry=arguments.length===4
  if(guardedEntry && (typeof entryGuard!=='function' || isProxy(entryGuard)))return disabled
  const v2=arguments.length===3 || guardedEntry
  if(!v2 && arguments.length!==2)return disabled
  let bindingProof
  let stopped=false,running=false,withdraw,io,previous=null,spent=0,last=0
  const nonces=new Set()
  let retainedReceipts=freeze([])
  function stop(){
    if(!stopped){
      stopped=true
      bindingProof?.close()
      try{withdraw?.()}catch{}
      try{if(io)sync(io.cancel())}catch{}
    }
    return held
  }
  try{
    const apis='next nonce prove verify bind confirm checkpoint infer'
    methods(exact(provider,apis),apis)
    const {identity:id,ledger,signal,plan}=exact(policy,'identity ledger plan signal issued expires budget maxBytes')
    exact(id,'principal signer repository installation owner profile account session generation capability model')
    methods(exact(ledger,'owner refId snapshot verify compareAndSet'),'snapshot verify compareAndSet')
    check([id.principal,id.signer,id.repository,id.installation,id.owner,id.session].every(hex) &&
      pos(id.generation) && id.owner===ledger.owner && id.profile==='opencode-go' &&
      (v2?!legacyIdentity(id):legacyIdentity(id)) &&
      [id.model,id.capability].every(x=>typeof x==='string' && /^[a-zA-Z0-9._/-]{1,128}$/.test(x)) &&
      field(plan,'profile')===id.profile && plan.trust==='synthetic' && plan.backend==='compose' &&
      ledger.refId===plan.refId && pos(policy.issued) && pos(policy.expires) &&
      pos(policy.budget) && pos(policy.maxBytes) && policy.maxBytes<=4096)
    function active(){check(!stopped && running && Reflect.apply(aborted,signal,[])===false)}
    let query
    const canonical=createLedger({...ledger,verify:q=>{
      query=q
      return ledger.verify(q)
    }})
    async function run(){
      if(arguments.length || stopped || running)return stop()
      running=true
      try{
        active()
        const t=exact(await provider.next(previous),
          'grant storage journal io challenge peer incarnation task cost expires')
        active()
        const {grant:g,storage,journal,challenge,peer,incarnation,task,cost}=t
        const e=exact(field(g,'entry'),keys),lane=e.lane
        const slot=plan.slots.find(x=>x.lane===lane)
        check(slot && slot.capability===id.capability && slot.model===id.model &&
          plan.compose.services[lane].network_mode==='none' && e.owner===id.owner &&
          e.profile===id.profile && e.stage==='claimed' && [challenge,peer,incarnation].every(hex) &&
          typeof task==='string' && task.length<=128 && /^[ -~]+$/.test(task) && hash(task)===e.task &&
          pos(cost) && spent+cost<=policy.budget && pos(t.expires) &&
          peer!==id.principal && t.expires<=plan.expires && t.expires<=policy.expires)
        const body=JSON.parse(task)
        check(body.version===1 && body.kind==='synthetic' && body.capability===id.capability &&
          Number.isSafeInteger(body.sample) && body.sample>=0 && body.sample<=65535 &&
          task===JSON.stringify({version:1,kind:'synthetic',capability:id.capability,sample:body.sample}))
        methods(exact(t.io,'ready send event request reply cancel'),'ready send event request reply cancel')
        methods(exact(journal,'read commit observe'),'read commit observe')
        methods(exact(storage,'original acquire inspect'),'acquire inspect')
        check(storage.original===g && Object.isFrozen(g) && g.generation===id.generation)
        const deadline=Math.min(t.expires,g.expires,policy.expires,plan.expires,field(g.table,'expires'))
        let enrollment=null,authority,operator,checking=false,claimed=false,binding
        let revoked=false,allocation,required=retainedReceipts
        if(v2)bindingProof=registerIdentity(registration,provider,policy,t,stop)
        let confirmed,recording,acks,completed=false
        let attachment,attachmentHead,attachmentBinding,attachmentExpiry,attachmentClock
        let attachmentCost=0
        function checkAttachmentClock(now){
          check(attachmentExpiry===undefined || now<attachmentExpiry)
        }
        function attachmentCheckpoint(view){
          const original=exact(view,'head entry journal allocation')
          check(typeof original.head==='string' && /^[a-f0-9]{40}$/.test(original.head) &&
            !/^0+$/.test(original.head) && hex(original.entry) && hex(original.journal) &&
            original.allocation===allocation)
          return original
        }
        function attachedAt(checkpoint,decision,minRemaining=0){
          check(attachmentHead===undefined)
          attachmentHead=checkpoint.head
          attachmentCost=minRemaining
          try{
            check(decision()===true)
            // The guard's last clock has already sampled live authority and
            // storage. These final checks do not call an external port.
            active()
            check(!revoked && field(allocation.term,'current')===g.table)
          }finally{
            attachmentHead=undefined
            attachmentCost=0
          }
        }
        function retainGuardSettlement(checkpoint,decision){
          // Called only after the actual guard has returned true, including
          // its final clock. The protected provider may retain the exact
          // result using its current authority and existing durable custody
          // only. Never use the earlier acknowledgment as this result.
          let open=true,used=false,accepted=false
          const gate=()=>{
            if(!open || used){stop();return false}
            used=true
            try{
              attachedAt(checkpoint,()=>{attachmentClock();return true})
              accepted=true
              return true
            }catch{stop();return false}
          }
          try{
            const request=freeze({checkpoint,settlement:decision})
            const result=sync(provider.checkpoint(t,'retain-attached-v1',request,gate))
            check(result===true && accepted)
            active()
          }finally{open=false}
        }
        function retained(now){
          if(guardedEntry){
            // The protected loader checks its own earlier release deadline.
            // Fold its latest observation back into all narrower lifetimes.
            const time=sync(entryGuard(now))
            check(pos(time) && time>=now && time>=last && time<deadline)
            bindingProof.sample(time)
            last=time
          }
          active()
          check(!revoked)
          checkAttachmentClock(Math.max(last,now))
        }
        function live(){
          active()
          check(!revoked && !checking && nonces.size<16384)
          checking=true
          try{
            const nonce=sync(provider.nonce())
            check(hex(nonce) && !nonces.has(nonce))
            nonces.add(nonce)
            const proof=sync(provider.prove(nonce))
            check(!!proof)
            const v=exact(sync(provider.verify(nonce,proof)),
              'nonce policy identity ticket ledger now signed possessed compatible exclusive legacyFenced clear included mediated isolated fallback remaining head enrollment acks')
            check(v.nonce===nonce && v.policy===policy && v.identity===id && v.ledger===ledger &&
              v.ticket===t && v.enrollment===enrollment && v.fallback===false &&
              Number.isSafeInteger(v.remaining) && v.remaining>=0 && pos(v.now) &&
              v.now>=Math.max(last,policy.issued,g.issued,plan.planned) && v.now<deadline)
            for(const k of ['signed','possessed','compatible','exclusive','legacyFenced','clear','included','mediated','isolated'])
              check(v[k]===true)
            checkAttachmentClock(v.now)
            check(attachmentHead===undefined ||
              (v.head===attachmentHead && v.remaining>=attachmentCost))
            acks=acknowledgments(v.acks,required,completed?null:e.operation)
            check(!revoked)
            bindingProof?.observe(nonce,proof,v)
            last=v.now
            retained(v.now)
            return v
          }catch{stop();throw Error('held')}
          finally{checking=false}
        }
        function eligible(original){
          const v=live()
          return original===g && !claimed && v.head===g.head && v.remaining>=cost
        }
        check(eligible(g))
        const queue=await canonical.read()
        check(queue.state==='ok' && queue.head===g.head)
        check(query.head===queue.head)
        const settled=queue.entries.filter(row=>row.stage==='complete' && (row.owner===id.owner || row.lane===lane))
        check(live().head===queue.head)
        required=settled.map(row=>{
          const ack=acks.get(row.operation)
          const decision=settlement(provider,t,query,row,ack,id)
          if(!Object.hasOwn(ack,'backend')){
            const legacyContinuation=!v2 && row.owner===id.owner &&
              originalComposeMode(provider,t,queue.head,ledger.refId,row,ack)==='legacy'
            if(!legacyContinuation)guardSettlement(provider,t,queue.head,ledger.refId,row,ack)
          }
          return decision
        })
        check([...acks.keys()].every(op=>queue.entries.some(row=>row.operation===op && row.stage==='complete')))
        check(eligible(g) &&
          queue.entries.some(row=>matches(row,e,'ready')) &&
          !queue.entries.some(row=>!['ready','complete'].includes(row.stage) &&
            (row.owner===id.owner || row.lane===lane)))
        if(previous)check(queue.entries.some(row=>matches(row,previous,'complete')) &&
          previous.operation!==e.operation && previous.task!==e.task && previous.id!==e.id)
        io=t.io
        async function guarded(fn,accept,expectedReservation){
          let open=true,called=false
          const gate=(...args)=>{
            if(!open || called){stop();return false}
            called=true
            try{
              // The guarded inference port presents the reservation at the
              // actual effect. Similar fields do not establish its identity.
              if(expectedReservation!==undefined)
                check(args.length===1 && args[0]===expectedReservation)
              check(accept())
              active()
              return true
            }catch{stop();return false}
          }
          try{
            const result=await fn(gate)
            check(called)
            active()
            return result
          }finally{open=false}
        }
        const port=freeze({owner:id.owner,refId:ledger.refId,
          snapshot:()=>ledger.snapshot(),verify:q=>ledger.verify(q),
          compareAndSet:(request,gate)=>guarded(commit=>ledger.compareAndSet(request,commit),
            ()=>gate()===true && live().head===request.expectedHeadOid)})
        async function claim(original,gate,hooks){
          check(eligible(original))
          const first=createLedger({...port,compareAndSet:q=>port.compareAndSet(q,gate)})
          const win=await first.advance(g.head,e)
          check(win.state==='committed' && matches(win.entry,e,'claimed') && live().head===win.head)
          claimed=true
          allocation=hooks.allocation
          const actual=await canonical.read()
          check(actual.state==='ok' && actual.head===win.head &&
            actual.entries.some(row=>matches(row,e,'claimed')) && live().head===win.head)
          enrollment=exact(sync(provider.bind(t,hooks.allocation)),'reservation authorization approved effective')
          const {reservation:r,authorization:a,approved,effective}=enrollment
          check(live().head===win.head && field(r,'head')===win.head && r.allocationHead===g.head &&
            r.entry===e && r.refId===ledger.refId && field(a,'principal')===id.principal &&
            a.account===id.account && a.session===id.session && a.peer===peer &&
            a.incarnation===incarnation && a.challenge===challenge && a.expires===t.expires &&
            a.approval===g.approval && r.approval===g.approval && hex(approved))
          function confirm(q,space){
            return space===g.space && live().head===q.head && sync(provider.confirm(q,space))===true
          }
          const h=freeze({port,space:g.space,expected:a.reservation,observe:()=>r,now:hooks.now,
            confirm,allocation:hooks.allocation})
          const custody=freeze({approved,signal,space:g.space})
          const host=freeze({authorization:a,reservation:h,approved,effective,custody,confirmIsolation:confirm})
          bindingProof?.bind(host)
          if(v2){
            // The synthetic provider must independently bind these ports
            // to the original enrollment and exclusively held allocation.
            const view=exact(sync(provider.checkpoint(t,'attached-v1',e.operation)),
              'checkpoint startEvidence observe confirm')
            const committed=attachmentCheckpoint(view.checkpoint)
            check(committed.head===win.head && committed.entry===hash(JSON.stringify(e)))
            const startEvidence=exact(view.startEvidence,'inspect')
            methods(startEvidence,'inspect')
            methods(view,'observe confirm')
            attachmentClock=hooks.now
            attachment=createComposeAttachedGuard(plan,enrollment,freeze({
              generation:id.generation,signal,allocation,now:attachmentClock,
              startEvidence:freeze({inspect(){
                const evidence=sync(startEvidence.inspect())
                const expiry=field(evidence,'expires')
                check(pos(expiry) && (attachmentExpiry===undefined || expiry===attachmentExpiry))
                attachmentExpiry=expiry
                checkAttachmentClock(last)
                return evidence
              }}),
              observe:window=>view.observe(window),
              confirm:decision=>view.confirm(decision)
            }))
            attachedAt(committed,()=>attachment.attach(committed))
          }
          authority=freeze({plan,lane,host,reservation:h,authorization:a,approved,custody,
            space:g.space,signal,validate:hooks.validate})
          operator=freeze({authority,claim:r,conditional:port.compareAndSet,channel:'compose-stdio/v1',
            task,validate:hooks.checkpoint,read:key=>journal.read(key),
            commit:(row,gate)=>guarded(commit=>journal.commit(row,commit),
              ()=>gate()===true && live().head===row.head),
            observe:q=>journal.observe(q)})
          return freeze({authority,operator})
        }
        const owner=freeze({plan,lane,mode:'attached',challenge,signal,expires:t.expires,eligible,claim,
          storage:freeze({original:g,acquire(cancel){
            // The handoff's term is also the host's permanent fence.
            // Restoration of the previous view cannot reset this closure.
            withdraw=()=>{revoked=true;return cancel()}
            check(eligible(g))
            return storage.acquire(withdraw)
          },inspect(){
            live()
            const view=sync(storage.inspect())
            bindingProof?.sample(field(view,'now'))
            retained(field(view,'now'))
            return view
          }}),
          now:()=>live().now,
          validateRoot(root){live();return root===authority},
          validateOperator(caller,phase,ctx){
            const v=live()
            check(caller===operator && ctx.operation===e.operation && ctx.task===e.task &&
              ctx.session===id.session && ctx.principal===id.principal && ctx.peer===peer &&
              ctx.incarnation===incarnation && ctx.challenge===challenge && ctx.allocationHead===g.head &&
              ctx.approved===enrollment.approved && ctx.lane===lane)
            if(!ctx.checkpoint)return true
            const view=sync(provider.checkpoint(t,phase))
            check(field(view,'head')===v.head)
            if(phase==='dispatched-disclose' && v2){
              check(attachment!==undefined && attachmentBinding===undefined && hex(ctx.binding))
              const dispatched=attachmentCheckpoint(view)
              attachedAt(dispatched,()=>attachment.disclose(dispatched,ctx.binding))
              attachmentBinding=ctx.binding
              return dispatched
            }
            if(phase==='checked-confirmed'){
              check(recording && !confirmed)
              confirmed=v2?attachmentCheckpoint(view):
                freeze({head:v.head,entry:field(view,'entry'),journal:field(view,'journal')})
              completed=recording==='complete'
            }
            return view
          }})
        const adapter=createComposeComposition(owner,g)
        const ready=line(sync(io.ready()))
        check(eligible(g))
        const pending=await adapter.start(ready)
        check(pending.state==='pending')
        let open=true,taken=false
        try{
          const ok=sync(io.send(()=>{
            if(!open || taken){stop();return null}
            taken=true
            live()
            const frame=pending.disclose(owner)
            check(frame.state==='frame')
            const text=line(frame.line),msg=JSON.parse(text)
            check(hex(msg.binding) && JSON.stringify(msg.task)===task &&
              (!v2 || attachmentBinding===msg.binding))
            binding=msg.binding
            return text
          }))
          check(ok===true && taken && hex(binding))
        }finally{open=false}
        async function event(stage){
          live()
          const input=line(await io.event(stage))
          live()
          check(input===JSON.stringify({version:1,kind:stage,binding})+'\n')
          recording=stage
          confirmed=null
          check((await adapter.receive(input)).state===stage && confirmed!==null)
          recording=null
          const view=await canonical.read()
          check(view.state==='ok' && view.head===confirmed.head && view.head===live().head)
          const found=view.entries.find(row=>row.operation===e.operation)
          check(found && found.stage===stage && found.owner===id.owner && hex(found.receipt))
          check(confirmed.entry===hash(JSON.stringify(found)) && hex(confirmed.journal))
          return found
        }
        const pickup=await event('pickup')
        const {head:pickupHead,journal:pickupJournal}=confirmed
        const pickupCheckpoint=confirmed
        function beforeEffect(){
          check(!revoked && field(allocation.term,'current')===g.table)
          check(g.space.check({head:g.head,entry:e})===true)
          const view=exact(sync(storage.inspect()),
            'grant generation expires now original continuous authenticated exclusive durable legacyFenced clear')
          check(view.grant===g && view.generation===g.generation && view.expires===g.expires &&
            pos(view.now) && view.now>=last && view.now<deadline)
          for(const k of ['original','continuous','authenticated','exclusive','durable','legacyFenced','clear'])
            check(view[k]===true)
          bindingProof?.sample(view.now)
          last=view.now
          const observation=sync(provider.checkpoint(t,'inference'))
          const evidence=v2?attachmentCheckpoint(observation):observation
          check(field(evidence,'head')===pickupHead && field(evidence,'allocation')===allocation &&
            field(evidence,'entry')===hash(JSON.stringify(pickup)) &&
            field(evidence,'journal')===pickupJournal)
          const viewNow=live()
          check(viewNow.head===pickupHead && !revoked && field(allocation.term,'current')===g.table)
          return viewNow
        }
        const request=exact(sync(io.request()),'operation binding')
        check(request.operation===e.operation && request.binding===binding)
        // The worker chooses neither destination nor prompt. The approved
        // client must enforce this single durable budget charge at its gate.
        const input=freeze({operation:e.operation,binding,content:task,model:id.model,
          capability:id.capability,cost,maxBytes:policy.maxBytes})
        const inferenceReservation=v2?field(enrollment,'reservation'):undefined
        if(v2)check(inferenceReservation!==null && typeof inferenceReservation==='object' &&
          Object.isFrozen(inferenceReservation))
        const result=exact(await guarded(gate=>provider.infer(input,gate),()=>{
          check(beforeEffect().remaining>=cost)
          if(v2)attachedAt(pickupCheckpoint,()=>attachment.infer(pickupCheckpoint,binding),cost)
          spent+=cost
          return spent<=policy.budget
        },inferenceReservation),'operation binding model text')
        check(result.operation===e.operation && result.binding===binding && result.model===id.model &&
          typeof result.text==='string' && result.text.length>0 && result.text.length<=policy.maxBytes &&
          Buffer.byteLength(result.text)<=policy.maxBytes)
        // The mediated port takes the response synchronously, once, at
        // actual disclosure. It never receives a response after revocation.
        beforeEffect()
        let responding=true,replied=false
        try{
          const ok=sync(io.reply(()=>{
            if(!responding || replied){stop();return null}
            replied=true
            try{
              beforeEffect()
              if(v2)attachedAt(pickupCheckpoint,()=>attachment.reply(pickupCheckpoint,binding))
              return result.text
            }catch{stop();return null}
          }))
          check(ok===true && replied)
          active()
        }finally{responding=false}
        const terminal=await event('complete')
        const ack=acks.get(e.operation)
        const exactSettlement=settlement(provider,t,query,terminal,ack,id,
          {journal:confirmed.journal,binding,head:pickupHead,previous:pickup.receipt})
        required=required.concat(exactSettlement)
        check(live().head===confirmed.head)
        if(v2){
          const terminalCheckpoint=confirmed
          attachedAt(terminalCheckpoint,()=>attachment.complete(terminalCheckpoint,binding,exactSettlement))
          retainGuardSettlement(terminalCheckpoint,exactSettlement)
          guardSettlement(provider,t,terminalCheckpoint.head,ledger.refId,terminal,ack)
          check(live().head===terminalCheckpoint.head)
        }
        retainedReceipts=freeze(required)
        previous=terminal
        bindingProof?.close()
        io=null
        withdraw=null
        return status('complete')
      }catch{return stop()}
      finally{running=false}
    }
    return freeze({run,cancel:stop})
  }catch{return disabled}
}
