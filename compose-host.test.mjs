// Offline deterministic host, storage and ledger doubles only.
import {createComposeHost} from './compose-host.mjs'
import {createStartEvidence} from './compose-start-evidence.mjs'
import test from 'node:test'
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import {createLedger} from './claim-ledger.mjs'
import {createSpaceGuard} from './storage.mjs'
import {planBackend} from './compose-backend.mjs'
import {workerSpec} from './compose-isolation.mjs'
import home from './compose/home.json' with {type:'json'}


const pin = x => createHash('sha256').update(JSON.stringify(x)).digest('hex')
const task={version:1,kind:'synthetic',capability:'propose',sample:17}
const oid = x => pin(x).slice(0,40)
const limits = (p=home) => ({
  refId:"REF_fleet_01",profileDigest:pin(p), epoch:pin('allocation'), authenticated:true, verified:true,
  protected:true, exclusive:true, legacyFenced:true, approvalCurrent:true, clear:true,
  included:true, fallback:false, paused:false, capacity:5, occupied:2, goActive:0,
  helperLimit:2, helpersActive:1, budget:20, committed:9, issued:10, expires:100
})
const plan = (p=home, c=limits(p), overrides={}) => planBackend(p,c,overrides,50)
const held = x => assert.deepEqual(x,{state:'held',executable:false})

const freeze=Object.freeze
function deep(x){
  if(x && typeof x==='object' && !Object.isFrozen(x)){
    for(const child of Object.values(x))deep(child)
    freeze(x)
  }
  return x
}
function rig(version=2,legacy=false,generation=7){
  const p=plan(),slot=p.slots[0],owner=pin(['owner',generation]),signal=new AbortController()
  const ctl={now:50,selected:0,active:true,spent:new Set(),sent:0,attempts:0,invocations:0,
    received:[],ledgerWrites:0,trace:[],responses:[],nonce:0,uses:0,issued:[]}
  ctl.acks=[]
  ctl.proofs=new Map()
  ctl.guardSettlements=new Map()
  ctl.originalModes=new Map()
  // Independently retained read-only verifier fixture, separate from CAS.
  function retain(ack,backend,generation,session,journal){
    const chain=db.history.filter(row=>row.operation===ack.operation)
    ctl.proofs.set(ack.operation,freeze({version:1,backend,refId:p.refId,owner:ack.owner,
      generation,session,operation:ack.operation,chain:pin(chain),pickup:chain[3].receipt,
      receipt:ack.receipt,ack:pin(ack),journal,verified:true,settled:true,exclusive:true,
      fenced:backend==='native',pending:false,disputed:false}))
    ctl.acks.push(ack)
  }
  ctl.retain=retain
  function acknowledge(){
    const row=live.rows.at(-1),entry=db.history.at(-1)
    if(entry.stage!=='complete' || ctl.proofs.has(entry.operation))return
    point('acknowledge')
    if(ctl.noAck)return
    const ack=freeze({owner:entry.owner,operation:entry.operation,receipt:entry.receipt,
      binding:row.binding,head:row.head,previous:row.previous,evidence:row.evidence,
      result:row.result,journal:pin(live.rows),generation:identity.generation,session:identity.session,
      original:true,durable:true,acknowledged:true})
    retain(ack,'compose',identity.generation,identity.session,pin(live.rows))
  }
  const operations=[1,2].map(n=>({...task,sample:n}))
  const history=operations.map((body,i)=>({id:pin(['id',i]),revision:1,task:pin(body),scope:pin('scope'),
    queue:pin('queue'),profile:p.profile,role:slot.role,level:slot.level,lane:slot.lane,
    operation:pin(['operation',i]),stage:'ready',owner:null,receipt:null}))
  const db={head:oid(1),revision:1,history}
  function point(name){
    ctl.trace.push(name)
    ctl.at?.(name)
    if(ctl.fail===name)throw Error('uncertain')
  }
  const ledger=freeze({owner,refId:p.refId,
    snapshot:async()=>({head:db.head,revision:db.revision,history:db.history}),
    verify:async q=>({refId:q.refId,owner:q.owner,head:q.head,digest:q.digest,
      decision:pin({refId:q.refId,owner:q.owner,head:q.head,digest:q.digest,transition:q.transition}),
      authenticated:true,historyVerified:true,legacyFenced:true,exclusive:true,
      approved:true,clear:true,products:history.map(e=>pin(['product',e.id]))}),
    async compareAndSet(input,gate){
      const body=JSON.parse(Buffer.from(input.fileChanges.additions[0].contents,'base64').toString('utf8'))
      const stage=body.history.at(-1).stage
      point('before-'+stage)
      if(!gate() || input.expectedHeadOid!==db.head)return {state:'conflict'}
      db.history=body.history
      db.revision=body.revision
      db.head=oid(db.revision)
      ctl.ledgerWrites++
      point('after-'+stage)
      return {state:'committed',head:db.head}
    }})
  const values={principal:pin('host'),signer:pin('provider'),repository:pin('repository'),
    installation:pin('installation'),owner,profile:p.profile,
    session:pin(['session',generation]),generation,capability:slot.capability,model:home.roles[0].model}
  const account=legacy?'windows-virtual-service':pin(['compose-windows-host/v2',values,30,90])
  const identity=freeze({...values,account:typeof version==='string'?version:account})
  const policy=freeze({identity,ledger,plan:p,signal:signal.signal,issued:30,expires:90,
    budget:4,maxBytes:128})
  function assign(i){
    const ready=history[i],body=operations[i],approval=pin(['approval',i])
    const entry=freeze({...ready,stage:'claimed',owner,receipt:pin(['claim',i])})
    const volume=pin('volume')
    const job={approval,...Object.fromEntries(Object.entries(ready).filter(([k])=>!['owner','stage','receipt'].includes(k))),
      targets:[{directory:'Z:\\Fixture',volume,object:'2',peak:1024}]}
    const table=deep({version:1,epoch:pin(['space',i]),authenticated:true,disjoint:true,durable:true,
      complete:true,legacyFenced:true,issued:10,expires:100,volumes:[{volume,device:'1',
        headroom:1024,other:0,grants:[{operation:ready.operation,offset:0,bytes:1024}]}],jobs:[job]})
    const disk={lstatSync:p=>({isDirectory:()=>true,isSymbolicLink:()=>false,dev:1n,ino:p.length===3?1n:2n}),
      realpathSync:{native:p=>p},statfsSync:()=>({bavail:4096n,bsize:1n})}
    const space=createSpaceGuard({read:()=>table,fs:disk,now:()=>ctl.now,proof:()=>({
      epoch:table.epoch,table:pin(table),issuer:pin('issuer'),authenticated:true,enforced:true,
      exclusive:true,restartSafe:true})},approval)
    const grant=freeze({space,table,issuer:pin('issuer'),generation,epoch:table.epoch,
      approval,head:db.head,entry,issued:50,expires:75})
    const storage=freeze({original:grant,
      acquire(invalidate){
        if(ctl.spent.has(entry.operation))return null
        ctl.spent.add(entry.operation)
        point('acquire')
        ctl.withdraw=invalidate
        return grant
      },
      inspect:()=>freeze({grant,generation,expires:75,now:ctl.storageClock?.()??ctl.now,original:true,
        continuous:true,authenticated:true,exclusive:true,durable:true,legacyFenced:true,clear:true})})
    const challenge=pin(['nonce',i]),peer=ctl.alias?identity.principal:pin(['peer',i]),incarnation=pin(['instance',i])
    const rows=[]
    let enrollment,allocation,binding
    const current=()=>db.history.filter(e=>e.operation===ready.operation).at(-1)
    const journal=freeze({
      async read(){return structuredClone(rows)},
      async commit(row,gate){
        point('append-'+row.stage)
        if(!gate() || row.head!==db.head || row.stage!==['reserve','consume','pickup','complete'][rows.length])return false
        rows.push(structuredClone(row))
        point('durable-'+row.stage)
        return true
      },
      async observe(q){
        point('proof-'+q.stage)
        const e=pin(['evidence',i,q.stage]),result=q.stage==='pickup'?null:pin(['result',i])
        return {...q,authenticated:true,independent:!ctl.untrusted,durable:true,evidence:e,result,
          receipt:pin(['compose-event/v1',q,e,result])}
      }})
    const io=freeze({
      ready:()=>JSON.stringify({version:1,kind:'ready',challenge})+'\n',
      send(take){
        ctl.attempts++
        point('before-send')
        const line=take()
        if(typeof line!=='string')return false
        const msg=JSON.parse(line)
        binding=msg.binding
        assert.deepEqual(msg.task,body)
        assert.equal(rows.at(-1).stage,'consume')
        assert.equal(current().stage,'intent')
        ctl.sent++
        point('sent')
        if(ctl.repeat)take()
        return true
      },
      async event(kind){
        point('event-'+kind)
        if(ctl.pause===kind)await ctl.wait
        return ctl.malformed??(JSON.stringify({version:1,kind,binding})+'\n')
      },
      request:()=>freeze({operation:entry.operation,binding:ctl.wrongBinding?pin('alien'):binding}),
      reply(take){
        point('before-reply')
        const text=take()
        if(typeof text!=='string')return false
        ctl.responses.push(text)
        if(ctl.replyTwice)take()
        return true
      },
      cancel(){point('cancel')}
    })
    const ticket=freeze({grant,storage,journal,io,challenge,peer,incarnation,task:JSON.stringify(body),cost:1,expires:ctl.deadline??85})
    function bind(original){
      allocation=original
      const r=deep({version:1,plan:p.digest,epoch:p.epoch,backend:'compose',lane:slot.lane,
        workspace:slot.workspace,session:identity.session,incarnation,approval,
        owner,refId:p.refId,allocationHead:grant.head,head:db.head,entry,mode:'attached',verified:true,exclusive:true,
        authenticated:true,original:true,settled:true,clear:true,expires:90})
      const effective=workerSpec(home.image)
      const a=freeze({version,account:identity.account,principal:identity.principal,channel:'stdio-v1',
        peer,challenge,plan:p.digest,policy:p.policy,epoch:p.epoch,reservation:pin(r),workspace:r.workspace,
        session:identity.session,incarnation,owner,approval,operation:entry.operation,claim:pin(entry),
        mode:'attached',slot:pin(slot),spec:pin(effective),issued:50,expires:85,
        authenticated:true,isolated:true,included:true,legacyFenced:true,fallback:false,unspent:true,clear:true,
        exclusive:true,imageVerified:true})
      enrollment=freeze({reservation:r,authorization:a,approved:pin(a),effective})
      const originalMode=freeze({owner,operation:a.operation,generation,session:a.session,
        account:a.account,mode:a.version===1?'legacy':'guarded'})
      ctl.originalModes.set(a.operation,originalMode)
      return ctl.wrongReservation?freeze({...enrollment,reservation:freeze({...r,head:oid(82)})}):enrollment
    }
    const checkpoint=()=>({head:db.head,entry:pin(current()),journal:pin(rows),allocation})
    function attachment(operation){
      if(ctl.guardMissing)return null
      if(ctl.guardResponse)return ctl.guardResponse
      const {reservation:r,authorization:a,approved,effective}=enrollment
      assert.equal(operation,entry.operation)
      const coordinates=freeze({owner,generation,reservation:a.reservation,operation:a.operation,
        lane:slot.lane,session:a.session,image:effective.image.slice(-64),spec:a.spec})
      const anchor=freeze({version:1,binding:coordinates,revision:1,issued:a.issued,
        expires:a.expires,signal:signal.signal})
      const startAttempt=freeze({binding:coordinates,receipt:pin(['start attempt',i]),durable:true})
      const start=freeze({binding:coordinates,receipt:pin(['start',i]),previous:startAttempt.receipt,
        incarnation:r.incarnation,durable:true})
      const receiptObservation=freeze({binding:coordinates,receipt:start.receipt,incarnation:r.incarnation,
        independent:true})
      const startEvidence=createStartEvidence(freeze({
        now:()=>ctl.now,
        inspect(original){
          assert.equal(original,anchor)
          return freeze({...anchor,expires:ctl.startExpiry??a.expires,authenticated:true,
            exclusive:true,complete:true,state:'started',absence:null,attempt:startAttempt,start,
            observation:receiptObservation,resolution:null,...ctl.guardEvidence})
        }
      }),anchor)
      const container=pin(['original container',i])
      let observation
      return freeze({
        checkpoint:ctl.mutableCheckpoint==='attach'
          ?{...checkpoint(),...ctl.guardClaim}:freeze({...checkpoint(),...ctl.guardClaim}),
        startEvidence,
        observe(window){
          point('guard-observe-'+window.phase)
          const canonical=checkpoint()
          const expectedBinding=rows.find(row=>row.stage==='consume')?.binding
          const c=freeze({version:1,head:canonical.head,operation:a.operation,claim:a.claim,
            claimState:'current',owner,session:a.session,incarnation:r.incarnation,peer:a.peer,
            state:window.phase==='complete'?'stopped':'running',container,effective,
            ...ctl.guardSubstitute?.(window.phase)})
          observation=freeze({generation,entry:canonical.entry,journal:canonical.journal,
            binding:window.phase==='attach'?null:expectedBinding,containerView:c})
          return observation
        },
        confirm(q){
          point('guard-confirm-'+q.phase)
          const canonical=checkpoint()
          const ack=ctl.acks.find(a=>a.operation===entry.operation)
          const terminal=q.phase==='complete'?q.settlement?.receipt===ack?.receipt &&
            !!ack && q.settlement.ack===pin(ack):q.settlement===null
          return q.observation===observation && q.checkpoint.head===canonical.head &&
            q.checkpoint.entry===canonical.entry && q.checkpoint.journal===canonical.journal &&
            q.checkpoint.allocation===allocation && q.scope.approved===approved &&
            q.evidence.start===start && q.observation.containerView.container===container &&
            terminal && ctl.guardReject!==q.phase
        }
      })
    }
    return {ticket,bind,checkpoint,attachment,rows,get enrollment(){return enrollment}}
  }
  let live
  const provider=freeze({
    next(previous){
      point('select')
      if(previous && (previous.stage!=='complete'||previous.receipt!==db.history.at(-1).receipt))return null
      const i=ctl.pick??ctl.selected++
      if(i>=2)return null
      live=assign(i)
      ctl.issued.push(live)
      return live.ticket
    },
    nonce:()=>pin(['challenge',ctl.replay?1:++ctl.nonce]),
    prove:n=>freeze({n}),
    verify(n,proof){
      if(n!==proof.n || !ctl.active)return null
      const v={nonce:n,policy,identity,ticket:live.ticket,ledger,now:ctl.now,signed:true,possessed:true,
        compatible:true,exclusive:true,legacyFenced:true,clear:true,included:true,mediated:true,
        isolated:true,fallback:false,remaining:4-ctl.uses,acks:freeze([...ctl.acks]),head:db.head,enrollment:live.enrollment??null}
      return freeze({...v,...ctl.override})
    },
    bind:(t,a)=>t===live.ticket?live.bind(a):null,
    confirm:(q,space)=>{if(q.mode==='attached')ctl.onIso?.();return space===live.ticket.grant.space && q.head===db.head && q.now===ctl.now},
    checkpoint:(ticket,phase,op,commit)=>{
      if(phase==='original-compose-mode-v1'){
        point('original-mode-readback')
        const observed=ctl.originalModes.get(op)
        const terminal=ctl.proofs.get(op)
        const entry=db.history.filter(row=>row.operation===op).at(-1)
        if(ticket!==live.ticket || !observed || !terminal || entry?.stage!=='complete')return null
        return freeze({version:1,head:db.head,refId:p.refId,...observed,
          receipt:terminal.receipt,ack:terminal.ack,entry:pin(entry),journal:terminal.journal,
          verified:true,original:true,durable:true,...ctl.originalModeChange})
      }
      if(phase==='retain-attached-v1'){
        point('before-retain-guard')
        const {checkpoint,settlement}=op
        const original=ctl.proofs.get(settlement.operation)
        if(ticket!==live.ticket || !original || ctl.guardSettlements.has(settlement.operation) ||
          checkpoint.head!==db.head || checkpoint.entry!==pin(db.history.at(-1)) ||
          checkpoint.journal!==original.journal || settlement.ack!==original.ack ||
          settlement.receipt!==original.receipt || !commit())return false
        if(ctl.guardRetentionLost)return true
        ctl.guardSettlements.set(settlement.operation,freeze({
          version:1,refId:p.refId,owner:original.owner,operation:original.operation,
          generation:original.generation,session:original.session,receipt:original.receipt,ack:original.ack,
          entry:checkpoint.entry,journal:checkpoint.journal,verified:true,positive:true,durable:true,
          pending:false,disputed:false
        }))
        point('after-retain-guard')
        return true
      }
      if(phase==='attached-terminal-v1'){
        point('retained-guard-readback')
        const retained=ctl.guardSettlements.get(op)
        return ticket===live.ticket && retained?freeze({...retained,head:db.head,...ctl.guardSettlementChange}):null
      }
      if(phase==='attached-v1'){
        point('guard-ports')
        return ticket===live.ticket?live.attachment(op):null
      }
      if(phase==='terminal-v1'){
        const original=ctl.proofs.get(op)
        if(!original || ticket!==live.ticket)return null
        const proof={...original,head:db.head,...ctl.contradict}
        if(ctl.omitFence)delete proof.fenced
        return freeze(proof)
      }
      if(phase==='checked-confirmed')acknowledge()
      if(phase==='inference'){
        point('observe-pickup')
        const view=live.checkpoint()
        ctl.alter?.(view)
        return ctl.mutableCheckpoint===phase?view:freeze(view)
      }
      if(phase==='dispatched-disclose')ctl.onFinal?.()
      const current=live.checkpoint()
      return ctl.mutableCheckpoint===phase?current:freeze(current)
    },
    async infer(request,gate){
      point('before-infer')
      const original=live.enrollment.reservation
      let argumentsAtEffect=version===2?[original]:[]
      if(ctl.inferenceCandidate==='missing')argumentsAtEffect=[]
      if(ctl.inferenceCandidate==='undefined')argumentsAtEffect=[undefined]
      if(ctl.inferenceCandidate==='null')argumentsAtEffect=[null]
      if(ctl.inferenceCandidate==='equal-fields')argumentsAtEffect=[freeze({...original})]
      if(ctl.inferenceCandidate==='proxy')argumentsAtEffect=[new Proxy(original,{
        get(){
          ctl.candidateReads=(ctl.candidateReads??0)+1
          return undefined
        }
      })]
      if(ctl.inferenceCandidate==='extra')argumentsAtEffect=[original,null]
      ctl.inferenceGateArgs=argumentsAtEffect
      if(!gate(...argumentsAtEffect))return null
      ctl.invocations++
      ctl.uses++
      ctl.received.push(request)
      point('inferred')
      return freeze({operation:request.operation,binding:request.binding,model:request.model,
        text:ctl.response??'synthetic answer'})
    }
  })
  let current
  const registration=freeze({provider,policy,variant:'compose-windows-host/v2',
    register(invalidate){
      point('register')
      ctl.revoke=invalidate
      current=freeze({version,identity,ledger,policy,provider,ticket:live.ticket,
        owner,generation:identity.generation,issued:35,expires:70,variant:this.variant,
        approval:live.ticket.grant.approval})
      return current
    },
    inspect(nonce,proof){
      ctl.checkIdentity?.()
      const a=live.enrollment
      const value={registration:current,nonce,proof,head:db.head,enrollment:a??null,
        reservation:a?.authorization.reservation??null,approved:a?.approved??null,
        challenge:live.ticket.challenge,session:identity.session,incarnation:live.ticket.incarnation,
        assignment:live.ticket.grant.entry.operation,verified:true,possessed:true,exclusive:true,
        variantApproved:true,now:ctl.now}
      return freeze({...value,...ctl.change})
    }})
  const open=()=>typeof version==='string'?createComposeHost(provider,policy):createComposeHost(provider,policy,registration)
  return {ctl,db,provider,policy,signal,open,ledger,registration}
}


test('explicit v2 handoff, current generation and independent receipts',async()=>{
  const t=rig(),x=t.open()
  assert.equal((await x.run()).state,'complete')
  assert.equal((await x.run()).state,'complete')
  assert.equal(t.ctl.sent,2)
  assert.equal(t.ctl.ledgerWrites,8)
  assert.equal(t.ctl.trace.filter(x=>x==='register').length,2)
  assert.ok(t.ctl.trace.indexOf('register')<t.ctl.trace.indexOf('acquire'))
})
for(const [version,legacy,explicit] of [[1,true,false],[1,true,true],[2,true,false],[2,true,true],
  [1,false,true],[2,false,false],[3,false,true],[0,false,true]]){
  test('cross version '+[version,legacy,explicit].join('-'),async()=>{
    const t=rig(version,legacy)
    const x=explicit?t.open():createComposeHost(t.provider,t.policy)
    if(version===1 && legacy && !explicit)assert.equal((await x.run()).state,'complete')
    else{
      held(await x.run())
      assert.equal(t.ctl.sent,0)
      assert.equal(t.ctl.invocations,0)
      // A legacy provider reporting compatibility and only revealing a
      // contrary version after claim leaves that one claim unresolved.
      const legacyConflict=!explicit && legacy && version!==1
      assert.equal(t.ctl.ledgerWrites,legacyConflict?1:0)
      assert.equal(t.ctl.spent.size,legacyConflict?1:0)
    }
  })
}
for(const key of ['provider','policy','variant','inspect','register']){
  test('wrong registration '+key,async()=>{
    const t=rig()
    held(await createComposeHost(t.provider,t.policy,freeze({...t.registration,[key]:null})).run())
    assert.equal(t.ctl.ledgerWrites,0)
    assert.equal(t.ctl.spent.size,0)
  })
}
for(const k of ['registration','nonce','proof','head','enrollment','reservation','approved','challenge','session',
  'incarnation','assignment','verified','possessed','exclusive','variantApproved','now']){
  test('independent source rejects '+k,async()=>{
    const t=rig()
    t.ctl.change={[k]:k==='now'?70:false}
    held(await t.open().run())
    assert.equal(t.ctl.ledgerWrites,0)
    assert.equal(t.ctl.spent.size,0)
  })
}
for(const phase of ['before-claimed','before-intent','append-consume','before-send','proof-pickup',
  'before-infer','proof-complete','before-complete']){
  for(const loss of ['invalidated','expired','substituted']){
    test(phase+' '+loss,async()=>{
      const t=rig(),x=t.open()
      let snap
      t.ctl.at=name=>{
        if(name!==phase)return
        snap=pin([t.db,t.ctl.sent,t.ctl.invocations])
        if(loss==='expired')t.ctl.now=70
        if(loss==='substituted')t.ctl.change={registration:{}}
        if(loss==='invalidated')t.ctl.revoke()
      }
      held(await x.run())
      assert.ok(snap)
      t.ctl.now=50
      t.ctl.change=null
      held(await x.run())
      assert.equal(pin([t.db,t.ctl.sent,t.ctl.invocations]),snap)
    })
  }
}

for(const invalid of ['alias','deadline']){
  test('matched r2 before acquisition '+invalid,async()=>{
    const t=rig()
    t.ctl[invalid]=invalid==='alias'?true:101
    held(await t.open().run())
    assert.equal(t.ctl.spent.size,0)
    assert.equal(t.ctl.ledgerWrites,0)
    assert.equal(t.ctl.invocations,0)
    assert.equal(t.ctl.sent,0)
  })
}
for(const edge of ['onIso','onFinal']){
  for(const time of [69,70,71]){
    test('matched r2 storage clock '+edge+' '+time,async()=>{
      const t=rig()
      let hits=0
      t.ctl[edge]=()=>{
        t.ctl.storageClock=()=>{
          hits++
          t.ctl.now=time
          return time
        }
      }
      const result=await t.open().run()
      assert.ok(hits>0)
      assert.equal(t.ctl.issued[0].ticket.grant.expires,75)
      assert.equal(t.ctl.issued[0].ticket.expires,85)
      assert.equal(t.ctl.sent,time===69?1:0)
      assert.equal(t.ctl.invocations,time===69?1:0)
      assert.equal(result.state,time===69?'complete':'held')
      if(time!==69)assert.equal(t.ctl.ledgerWrites,edge==='onIso'?1:2)
    })
  }
  test('matched r2 irrevocable '+edge,async()=>{
    const t=rig(),x=t.open()
    let hit=false
    t.ctl[edge]=()=>{
      t.ctl.storageClock=()=>{
        hit=true
        t.ctl.revoke()
        t.ctl.active=true
        return 50
      }
    }
    held(await x.run())
    assert.equal(hit,true)
    held(await x.run())
    assert.equal(t.ctl.sent,0)
    assert.equal(t.ctl.invocations,0)
  })
}
test('matched r2 retains lost terminal across different selection',async()=>{
  const t=rig()
  t.ctl.fail='after-complete'
  held(await t.open().run())
  t.ctl.fail=''
  held(await t.open().run())
  assert.equal(t.ctl.sent,1)
  assert.equal(t.ctl.spent.size,1)
})
for(const at of ['before-infer','inferred','before-reply']){
  test('matched r2 storage revoke '+at,async()=>{
    const t=rig()
    t.ctl.at=n=>{if(n===at)t.ctl.withdraw()}
    held(await t.open().run())
    assert.equal(t.ctl.responses.length,0)
    assert.equal(t.ctl.invocations,at==='before-infer'?0:1)
  })
}
test('offline only',()=>{
  assert.equal(process.permission.has('child'),false)
  assert.equal(process.permission.has('worker'),false)
})
test('original, terminal, one independently eligible successor',async()=>{
  const {ctl,db,open}=rig(),x=open()
  for(const n of [1,2]){
    assert.deepEqual(await x.run(),{state:'complete',executable:false})
    assert.equal(ctl.ledgerWrites,4*n)
    assert.equal(ctl.sent,n)
    assert.equal(ctl.invocations,n)
    assert.equal(ctl.responses.length,n)
    const {rows,ticket}=ctl.issued[n-1]
    assert.deepEqual(rows.map(x=>x.stage),['reserve','consume','pickup','complete'])
    assert.equal(rows.at(-1).receipt,db.history.at(-1).receipt)
    assert.equal(ctl.received[n-1].content,ticket.task)
    assert.equal(ctl.received[n-1].operation,ticket.grant.entry.operation)
    assert.equal(ctl.received[n-1].model,home.roles[0].model)
  }
  assert.equal(new Set(ctl.received.map(x=>x.operation)).size,2)
  assert.equal(ctl.trace.filter(x=>x==='select').length,2)
})
for(const key of ['policy','identity','ticket','ledger','signed','possessed','compatible','exclusive','legacyFenced',
  'clear','included','mediated','isolated','fallback','remaining','head','nonce','now']){
  test('refuse substituted or missing '+key,async()=>{
    const t=rig()
    t.ctl.override={[key]:key==='remaining'?0:key==='now'?75:key==='fallback'?true:false}
    held(await t.open().run())
    assert.equal(t.ctl.sent+t.ctl.ledgerWrites+t.ctl.invocations,0)
    assert.equal(t.ctl.spent.size,0)
  })
}
for(const k of ['principal','signer','repository','installation','generation','session','profile','capability','model','account']){
  test('signed approval cannot replace live identity '+k,async()=>{
    const t=rig()
    t.ctl.override={identity:freeze({...t.policy.identity,[k]:pin('replacement')})}
    held(await t.open().run())
    assert.equal(t.ctl.ledgerWrites,0)
  })
}
for(const key of ['next','verify','prove','infer','nonce','confirm','checkpoint','bind']){
  test('missing protected port '+key,async()=>{
    const t=rig()
    held(await createComposeHost(freeze({...t.provider,[key]:null}),t.policy).run())
    assert.equal(t.ctl.ledgerWrites,0)
  })
}
for(const stage of ['acquire','before-claimed','after-claimed','durable-reserve','after-intent','durable-consume',
  'before-send','sent','event-pickup','proof-pickup','durable-pickup','after-pickup','before-infer','inferred',
  'event-complete','proof-complete','durable-complete','after-complete']){
  test('uncertainty holds original across restart '+stage,async()=>{
    const t=rig(),x=t.open()
    t.ctl.fail=stage
    held(await x.run())
    assert.equal(t.ctl.trace.filter(n=>n===stage).length,1)
    const before=pin([t.db,t.ctl.sent,t.ctl.invocations])
    t.ctl.fail=''
    t.ctl.pick=0
    held(await x.run())
    held(await t.open().run())
    assert.equal(pin([t.db,t.ctl.sent,t.ctl.invocations]),before)
    assert.ok(t.ctl.sent<=1)
  })
}
for(const k of ['untrusted','replay','wrongBinding','wrongReservation','repeat','response','malformed']){
  test('receipt and channel hold '+k,async()=>{
    const t=rig()
    t.ctl[k]=k==='response'?'s'.repeat(129):k==='malformed'?'x'.repeat(257):true
    held(await t.open().run())
    assert.ok(t.ctl.sent<=1)
    assert.equal(t.ctl.responses.length,0)
    assert.notEqual(t.db.history.at(-1).stage,'complete')
  })
}
for(const point of ['before-claimed','before-intent','append-consume','before-send','before-infer','proof-complete']){
  test('withdraw original possession '+point,async()=>{
    const t=rig()
    let snap
    t.ctl.at=name=>{
      if(point!==name)return
      snap=pin([t.db,t.ctl.sent,t.ctl.invocations])
      t.ctl.override={possessed:false}
    }
    held(await t.open().run())
    assert.equal(pin([t.db,t.ctl.sent,t.ctl.invocations]),snap)
  })
}
for(const kind of ['pickup','complete'])for(const action of ['cancel','late','withdraw','second']){
  test(action+' during '+kind,async()=>{
    const t=rig(),x=t.open()
    let release,notify
    t.ctl.pause=kind
    t.ctl.wait=new Promise(resolve=>{release=resolve})
    const arrived=new Promise(resolve=>{notify=resolve})
    t.ctl.at=n=>{if(n==='event-'+kind)notify()}
    const run=x.run()
    assert.equal(await Promise.race([arrived.then(()=>true),run.then(()=>false)]),true)
    const before=t.ctl.ledgerWrites
    if(action==='cancel')x.cancel()
    if(action==='late')t.ctl.now=75
    if(action==='second')held(await x.run())
    if(action==='withdraw'){t.ctl.withdraw();t.ctl.active=true}
    release()
    held(await run)
    assert.equal(t.ctl.ledgerWrites,before)
    assert.equal(t.ctl.sent,1)
  })
}
test('native reservation occupies same lane across clients',async()=>{
  const t=rig(),e=t.db.history[0]
  const native=freeze({...t.ledger,owner:pin('native'),
    compareAndSet:q=>t.ledger.compareAndSet(q,()=>true)})
  const result=await createLedger(native).advance(t.db.head,
    {...e,stage:'claimed',owner:pin('native'),receipt:pin('native-claim')})
  assert.equal(result.state,'committed')
  t.ctl.pick=1
  held(await t.open().run())
  assert.equal(t.ctl.sent,0)
  assert.equal(t.ctl.ledgerWrites,1)
})
test('lost terminal response never selects successor',async()=>{
  const t=rig(),x=t.open()
  t.ctl.fail='after-complete'
  held(await x.run())
  assert.equal(t.db.history.at(-1).stage,'complete')
  held(await x.run())
  assert.equal(t.ctl.selected,1)
})

for(const account of ['other','windows-virtual-service ','WINDOWS-VIRTUAL-SERVICE',pin('unregistered')]){
  test('host r2 rejects before selection '+account.slice(0,12),async()=>{
    const t=rig(account)
    held(await t.open().run())
    assert.equal(t.ctl.spent.size,0)
    assert.equal(t.ctl.ledgerWrites,0)
    assert.equal(t.ctl.selected,0)
  })
}
for(const edge of ['before-infer','inferred']){
  test('host r2 irreversible storage loss at '+edge,async()=>{
    const t=rig(),x=t.open()
    let fired=false
    t.ctl.at=name=>{
      if(name===edge){
        fired=true
        t.ctl.withdraw()
        t.ctl.active=true
      }
    }
    held(await x.run())
    assert.equal(fired,true)
    assert.equal(t.ctl.invocations,edge==='before-infer'?0:1)
    assert.equal(t.ctl.responses.length,0)
    assert.equal(t.db.history.at(-1).stage,'pickup')
    held(await x.run())
  })
}
test('host r2 retained lost acknowledgment blocks a different task after restart',async()=>{
  const t=rig()
  t.ctl.fail='after-complete'
  held(await t.open().run())
  assert.equal(t.db.history.at(-1).stage,'complete')
  assert.equal(t.db.history[1].stage,'ready')
  const head=t.db.head
  t.ctl.fail=''
  t.ctl.pick=1
  held(await t.open().run())
  assert.equal(t.db.head,head)
  assert.equal(t.ctl.spent.size,1)
  assert.equal(t.ctl.sent,1)
  assert.equal(t.ctl.invocations,1)
})

test('host r2 one eligible successor with retained acknowledgment across replacement',async()=>{
  const t=rig()
  assert.equal((await t.open().run()).state,'complete')
  assert.equal(t.ctl.acks.length,1)
  assert.equal((await t.open().run()).state,'complete')
  assert.equal(t.ctl.sent,2)
  assert.equal(t.ctl.acks.length,2)
})
for(const key of ['absent','duplicate','owner','operation','binding','head','previous','receipt',
  'evidence','result','original','durable','acknowledged']){
  test('host r2 mismatched retained acknowledgment '+key,async()=>{
    const t=rig()
    assert.equal((await t.open().run()).state,'complete')
    const ack=t.ctl.acks[0]
    if(key==='absent')t.ctl.acks=[]
    else if(key==='duplicate')t.ctl.acks.push(ack)
    else t.ctl.acks=[freeze({...ack,[key]:typeof ack[key]==='boolean'?false:pin('elsewhere')})]
    held(await t.open().run())
    assert.equal(t.ctl.sent,1)
    assert.equal(t.ctl.ledgerWrites,4)
    assert.equal(t.ctl.spent.size,1)
  })
}
for(const edge of ['before-infer','inferred','before-reply']){
  test('host r2 lost and restored provider grant '+edge,async()=>{
    const t=rig()
    t.ctl.at=n=>{
      if(n===edge){t.ctl.withdraw();t.ctl.active=true}
    }
    held(await t.open().run())
    assert.equal(t.ctl.responses.length,0)
    assert.equal(t.ctl.invocations,edge==='before-infer'?0:1)
  })
}
test('host r2 second response request cannot disclose again',async()=>{
  const t=rig()
  t.ctl.replyTwice=true
  held(await t.open().run())
  assert.equal(t.ctl.responses.length,1)
  assert.equal(t.ctl.invocations,1)
  assert.equal(t.db.history.at(-1).stage,'pickup')
})

test('joined stale acknowledgment for ready operation precedes all acquisition',async()=>{
  const t=rig(),entry=t.db.history[0]
  const q={stage:'complete',binding:pin('b'),head:oid(71),previous:pin('prior')}
  const evidence=pin('proof'),result=pin('output'),receipt=pin(['compose-event/v1',q,evidence,result])
  const {binding,head,previous}=q
  t.ctl.acks.push(freeze({owner:t.policy.identity.owner,operation:entry.operation,
    receipt,binding,head,previous,evidence,result,journal:pin('late'),generation:7,session:t.policy.identity.session,
    original:true,durable:true,acknowledged:true}))
  held(await t.open().run())
  assert.equal(t.ctl.spent.size+t.ctl.ledgerWrites+t.ctl.sent+t.ctl.invocations,0)
})
for(const edge of [1,2,3])for(const field of ['head','journal','missing']){
  test('joined pickup substitution '+edge+' '+field,async()=>{
    const t=rig()
    let count=0
    t.ctl.alter=view=>{
      if(++count!==edge)return
      if(field==='missing')delete view.journal
      else view[field]=field==='head'?oid(82):pin(92)
    }
    held(await t.open().run())
    assert.equal(t.ctl.invocations,edge===1?0:1)
    assert.equal(t.ctl.responses.length,0)
    assert.equal(t.db.history.at(-1).stage,'pickup')
  })
}
test('joined separate terminal acknowledgment loss',async()=>{
  const t=rig()
  t.ctl.noAck=true
  held(await t.open().run())
  assert.equal(t.db.history.at(-1).stage,'complete')
  assert.equal(t.ctl.acks.length,0)
  t.ctl.noAck=false
  held(await t.open().run())
  assert.equal(t.ctl.spent.size,1)
  assert.equal(t.ctl.sent,1)
})
for(const key of ['backend','chain','operation','journal','ack']){
  test('joined existing Compose evidence mismatch '+key,async()=>{
    const t=rig()
    assert.equal((await t.open().run()).state,'complete')
    t.ctl.contradict={[key]:key==='backend'?'native':key==='journal'?null:pin(34)}
    held(await t.open().run())
    assert.equal(t.ctl.spent.size,1)
    assert.equal(t.ctl.ledgerWrites,4)
  })
}
function mixed(){
  const t=rig(),{db,ctl}=t,initial=db.history[0],owner=pin('prior-native')
  for(const stage of ['claimed','intent','pickup','complete']){
    db.history=db.history.concat({...initial,stage,owner,receipt:pin(['native',stage])})
    db.head=oid(++db.revision)
  }
  const last=db.history.at(-1)
  const ack=freeze({version:1,backend:'native',owner,operation:last.operation,
    receipt:last.receipt,acknowledgment:pin('native-ack'),generation:6,session:pin('prior-session'),journal:pin('native-history')})
  ctl.retain(ack,'native',6,pin('prior-session'),pin('native-history'))
  ctl.pick=1
  return t
}
test('joined settled native predecessor retains its original receipt',async()=>{
  const t=mixed(),before=pin(t.db.history)
  assert.equal((await t.open().run()).state,'complete')
  assert.equal(pin(t.db.history.slice(0,6)),before)
  assert.equal(t.ctl.sent,1)
})
for(const [k,v] of Object.entries({absent:true,generation:5,session:pin('other'),journal:pin('other'),chain:pin('stale'),fenced:false,
  exclusive:false,settled:false,disputed:true,pending:true,backend:'compose',version:2,
  head:oid('other'),pickup:pin('other'),owner:pin('other'),verified:false,receipt:pin('other')})){
  test('joined native contradiction '+k,async()=>{
    const t=mixed()
    if(k==='absent')t.ctl.acks=[]
    else t.ctl.contradict={[k]:v}
    held(await t.open().run())
    assert.equal(t.ctl.spent.size+t.ctl.ledgerWrites+t.ctl.sent+t.ctl.invocations,0)
  })
}

for(const k of ['alias','deadline'])test('additional v1 '+k,async()=>{
 const t=rig(1,true)
 t.ctl[k]=k==='alias'?true:101
 held(await createComposeHost(t.provider,t.policy).run())
 assert.equal(t.ctl.spent.size+t.ctl.ledgerWrites+t.ctl.sent+t.ctl.invocations,0)
})
for(const edge of ['before-claimed','append-reserve'])test('additional last proof '+edge,async()=>{
 const arm=(t,n)=>{
  let i=0
  t.ctl.at=k=>{if(k===edge)t.ctl.checkIdentity=()=>{
   if(++i===n){t.ctl.withdraw();t.ctl.active=true}
  }}
  return ()=>i
 }
 const a=rig(),count=arm(a,0)
 a.ctl.at=(fn=>k=>{fn(k);if(k===(edge==='before-claimed'?'after-claimed':'durable-reserve'))throw Error('count')})(a.ctl.at)
 held(await a.open().run())
 assert.ok(count()>0)
 const t=rig(),observed=arm(t,count())
 held(await t.open().run())
 assert.equal(observed(),count())
 assert.equal(t.ctl.ledgerWrites,edge==='before-claimed'?0:1)
 assert.equal(t.ctl.issued[0].rows.length,0)
 assert.equal(t.ctl.sent,0)
})

function beforeSuccessor(t){
  return pin([t.db,t.ctl.trace.filter(x=>x==='acquire'),t.ctl.spent.size,
    t.ctl.ledgerWrites,t.ctl.sent,t.ctl.invocations,t.ctl.responses])
}
for(const restart of [false,true]){
  for(const [name,change] of Object.entries({
    journal:{journal:pin('different valid digest')},fenced:{fenced:true},
    nullFence:{fenced:null},noFence:{},generation:{generation:6},session:{session:pin('stale')},
    earlierHead:{head:oid(2)},missingAck:{},ackOnly:{},unfenced:{fenced:false}
  })){
    test('r4 '+(restart?'replacement ':'continuation ')+name,async()=>{
      const t=rig(),x=t.open()
      assert.equal((await x.run()).state,'complete')
      const a=t.ctl.acks[0],p=t.ctl.proofs.get(a.operation)
      assert.equal(p.journal,pin(t.ctl.issued[0].rows))
      assert.notEqual(change.journal,p.journal)
      if(name==='noFence')t.ctl.omitFence=true
      if(name==='missingAck')t.ctl.acks=[]
      if(name==='ackOnly')t.ctl.acks=[freeze({...a,journal:pin('other journal')})]
      t.ctl.contradict=change
      const next=restart?t.open():x,prior=beforeSuccessor(t)
      const result=await next.run()
      if(name==='unfenced'){
        assert.equal(result.state,'complete')
        assert.equal(t.ctl.sent,2)
      }else{
        held(result)
        assert.equal(beforeSuccessor(t),prior)
        assert.equal(t.db.history[1].stage,'ready')
      }
    })
  }
}
for(const state of ['verified','not-fenced','substituted','stale-generation','wrong-session']){
  test('r4 distinct prior Compose generation '+state,async()=>{
    const first=rig()
    assert.equal((await first.open().run()).state,'complete')
    const t=rig(2,false,8)
    Object.assign(t.db,structuredClone(first.db))
    t.ctl.pick=1
    const a=first.ctl.acks[0],p=first.ctl.proofs.get(a.operation)
    t.ctl.acks=[a]
    t.ctl.guardSettlements=new Map(first.ctl.guardSettlements)
    t.ctl.proofs.set(a.operation,freeze({...p,fenced:state!=='not-fenced',
      journal:state==='substituted'?pin('alternate'):p.journal,
      generation:state==='stale-generation'?6:p.generation,
      session:state==='wrong-session'?pin('alien'):p.session}))
    const prior=beforeSuccessor(t)
    const result=await t.open().run()
    if(state==='verified'){
      assert.equal(result.state,'complete')
      assert.equal(t.ctl.sent,1)
    }else{
      held(result)
      assert.equal(beforeSuccessor(t),prior)
    }
  })
}

for(const k of ['journal','session','generation']){
  test('r4 never reconstruct missing legacy acknowledgment '+k,async()=>{
    const t=rig()
    assert.equal((await t.open().run()).state,'complete')
    const copy={...t.ctl.acks[0]}
    delete copy[k]
    t.ctl.acks=[freeze(copy)]
    t.ctl.contradict={ack:pin(copy)}
    const prior=beforeSuccessor(t)
    held(await t.open().run())
    assert.equal(beforeSuccessor(t),prior)
  })
}
test('r4 original in-process pin survives coordinated replacement',async()=>{
  const t=rig(),x=t.open()
  assert.equal((await x.run()).state,'complete')
  const altered=freeze({...t.ctl.acks[0],journal:pin('different')})
  t.ctl.acks=[altered]
  t.ctl.contradict={ack:pin(altered),journal:altered.journal}
  const prior=beforeSuccessor(t)
  held(await x.run())
  assert.equal(beforeSuccessor(t),prior)
})

test('host r5 protects every ordered effect using the approved attached guard',async()=>{
  const t=rig()
  const run=createComposeHost(t.provider,t.policy,t.registration,now=>now)
  assert.equal((await run.run()).state,'complete')
  assert.equal((await run.run()).state,'complete')
  const phases=['attach','disclose','infer','reply','complete']
  const trace=t.ctl.trace
  assert.deepEqual(trace.filter(n=>n.startsWith('guard-confirm-')),
    [...phases,...phases].map(n=>'guard-confirm-'+n))
  assert.equal(t.ctl.sent,2)
  assert.equal(t.ctl.invocations,2)
  assert.equal(t.ctl.responses.length,2)
  assert.equal(t.ctl.ledgerWrites,8)
  for(const [a,b] of [['after-claimed','guard-confirm-attach'],['guard-confirm-attach','append-reserve'],
    ['durable-consume','guard-confirm-disclose'],['guard-confirm-disclose','sent'],
    ['guard-confirm-infer','inferred'],['before-reply','guard-confirm-reply'],
    ['acknowledge','guard-confirm-complete']]){
    assert.ok(trace.indexOf(a)>=0 && trace.indexOf(a)<trace.indexOf(b))
  }
})
test('host r5 missing attachment capability holds at the committed claim',async()=>{
  const t=rig()
  t.ctl.guardMissing=true
  held(await t.open().run())
  assert.equal(t.db.history.at(-1).stage,'claimed')
  assert.equal(t.ctl.ledgerWrites,1)
  assert.equal(t.ctl.issued[0].rows.length,0)
  assert.equal(t.ctl.sent+t.ctl.invocations+t.ctl.responses.length,0)
})
for(const [phase,stage,sent,used,replied] of [
  ['attach','claimed',0,0,0],['disclose','intent',0,0,0],['infer','pickup',1,0,0],
  ['reply','pickup',1,1,0],['complete','complete',1,1,1]
]){
  for(const loss of ['veto','substitution','withdrawal','exact-expiry']){
    test('host r5 '+loss+' at '+phase,async()=>{
      const t=rig(),x=t.open()
      t.ctl.startExpiry=65
      if(loss==='veto')t.ctl.guardReject=phase
      if(loss==='substitution')t.ctl.guardSubstitute=n=>n===phase?{container:pin('replacement container')}:null
      t.ctl.at=n=>{
        if(n!=='guard-confirm-'+phase)return
        if(loss==='withdrawal'){t.ctl.withdraw();t.ctl.active=true}
        if(loss==='exact-expiry')t.ctl.now=65
      }
      held(await x.run())
      assert.equal(t.db.history.at(-1).stage,stage)
      assert.deepEqual([t.ctl.sent,t.ctl.invocations,t.ctl.responses.length],[sent,used,replied])
      assert.equal(t.ctl.spent.size,1)
      t.ctl.at=null
      t.ctl.now=50
      t.ctl.guardReject=null
      t.ctl.guardSubstitute=null
      held(await x.run())
      assert.deepEqual([t.ctl.sent,t.ctl.invocations,t.ctl.responses.length],[sent,used,replied])
    })
  }
}
test('host r5 later handoff clock holds at the retained start evidence expiry',async()=>{
  const t=rig()
  t.ctl.startExpiry=65
  let sampled=0
  t.ctl.at=n=>{
    if(n==='guard-confirm-disclose'){
      t.ctl.storageClock=()=>{
        // The guard's final clock consumes one storage observation. The
        // handoff's subsequent final clock consumes the next one.
        if(++sampled===2)t.ctl.now=65
        return t.ctl.now
      }
    }
  }
  held(await t.open().run())
  assert.ok(sampled>=2)
  assert.equal(t.ctl.sent,0)
  assert.equal(t.ctl.invocations,0)
  assert.equal(t.db.history.at(-1).stage,'intent')
})

for(const contradiction of [{head:oid('wrong head')},{entry:pin('wrong entry')},
  {journal:null},{allocation:freeze({})}]){
  test('host r5 contradictory initial checkpoint '+Object.keys(contradiction)[0],async()=>{
    const t=rig()
    t.ctl.guardClaim=contradiction
    held(await t.open().run())
    assert.equal(t.db.history.at(-1).stage,'claimed')
    assert.equal(t.ctl.ledgerWrites,1)
    assert.equal(t.ctl.issued[0].rows.length,0)
    assert.equal(t.ctl.sent+t.ctl.invocations+t.ctl.responses.length,0)
  })
}

test('host r5 malformed protected response cannot authorize intent',async()=>{
  for(const port of [freeze({checkpoint:null}),{checkpoint:null},freeze({
    checkpoint:null,startEvidence:null,observe:()=>true,confirm:()=>true,unexpected:true
  })]){
    const t=rig()
    t.ctl.guardResponse=port
    held(await t.open().run())
    assert.equal(t.db.history.at(-1).stage,'claimed')
    assert.equal(t.ctl.issued[0].rows.length,0)
    assert.equal(t.ctl.sent+t.ctl.invocations+t.ctl.responses.length,0)
  }
})

test('host r6 rejects budget loss during final inference confirmation',async()=>{
  const t=rig()
  t.ctl.at=n=>{
    if(n==='guard-confirm-infer')t.ctl.override={remaining:0}
  }
  held(await t.open().run())
  assert.equal(t.db.history.at(-1).stage,'pickup')
  assert.equal(t.ctl.sent,1)
  assert.equal(t.ctl.invocations,0)
  assert.equal(t.ctl.uses,0)
  assert.equal(t.ctl.responses.length,0)
})
for(const loss of ['veto','expiry','withdrawal']){
  test('host r6 replacement refuses earlier ack after terminal '+loss,async()=>{
    const t=rig(),x=t.open()
    t.ctl.startExpiry=65
    t.ctl.at=n=>{
      if(n!=='guard-confirm-complete')return
      if(loss==='veto')t.ctl.guardReject='complete'
      if(loss==='expiry')t.ctl.now=65
      if(loss==='withdrawal'){t.ctl.withdraw();t.ctl.active=true}
    }
    held(await x.run())
    assert.equal(t.db.history.at(-1).stage,'complete')
    assert.equal(t.ctl.acks.length,1)
    assert.equal(t.ctl.guardSettlements.size,0)
    const prior=pin([t.db,t.ctl.acks,t.ctl.ledgerWrites,t.ctl.sent,t.ctl.invocations,t.ctl.responses])
    t.ctl.at=null
    t.ctl.now=50
    t.ctl.guardReject=null
    t.ctl.pick=1
    held(await t.open().run())
    assert.equal(t.ctl.spent.size,1)
    assert.equal(pin([t.db,t.ctl.acks,t.ctl.ledgerWrites,t.ctl.sent,t.ctl.invocations,t.ctl.responses]),prior)
  })
}
for(const [field,value] of Object.entries({
  positive:false,durable:false,verified:false,pending:true,disputed:true,
  receipt:pin('uncertain receipt'),journal:pin('other journal'),owner:pin('other owner'),head:oid('old head'),
  generation:1,session:pin('other session'),operation:pin('other operation')
})){
  test('host r6 replacement holds contradictory guard settlement '+field,async()=>{
    const t=rig()
    assert.equal((await t.open().run()).state,'complete')
    assert.equal(t.ctl.guardSettlements.size,1)
    t.ctl.guardSettlementChange={[field]:value}
    t.ctl.pick=1
    held(await t.open().run())
    assert.equal(t.ctl.ledgerWrites,4)
    assert.equal(t.ctl.spent.size,1)
    assert.equal(t.ctl.sent,1)
  })
}
for(const [phase,stage,sent] of [
  ['attach','claimed',0],['dispatched-disclose','intent',0],['checked-confirmed','pickup',1],['inference','pickup',1]
]){
  test('host r6 original mutable '+phase+' checkpoint is refused',async()=>{
    const t=rig()
    t.ctl.mutableCheckpoint=phase
    held(await t.open().run())
    assert.equal(t.db.history.at(-1).stage,stage)
    assert.equal(t.ctl.sent,sent)
    assert.equal(t.ctl.invocations,0)
    assert.equal(t.ctl.responses.length,0)
  })
}
test('host r6 post-guard retention gate holds when custody is withdrawn',async()=>{
  const t=rig()
  t.ctl.at=n=>{if(n==='before-retain-guard')t.ctl.withdraw()}
  held(await t.open().run())
  assert.equal(t.db.history.at(-1).stage,'complete')
  assert.equal(t.ctl.acks.length,1)
  assert.equal(t.ctl.guardSettlements.size,0)
  t.ctl.at=null
  t.ctl.pick=1
  held(await t.open().run())
  assert.equal(t.ctl.sent,1)
  assert.equal(t.ctl.spent.size,1)
})

test('host r6 successful return without durable guard readback does not clear a successor',async()=>{
  const t=rig()
  t.ctl.guardRetentionLost=true
  held(await t.open().run())
  assert.equal(t.db.history.at(-1).stage,'complete')
  assert.equal(t.ctl.acks.length,1)
  assert.equal(t.ctl.guardSettlements.size,0)
  t.ctl.guardRetentionLost=false
  t.ctl.pick=1
  held(await t.open().run())
  assert.equal(t.ctl.spent.size,1)
  assert.equal(t.ctl.ledgerWrites,4)
  assert.equal(t.ctl.sent,1)
})

function legacyReplacement(original,retainMode=true){
  const next=rig(1,true)
  Object.assign(next.db,structuredClone(original.db))
  next.ctl.pick=1
  next.ctl.acks=[...original.ctl.acks]
  next.ctl.proofs=new Map(original.ctl.proofs)
  next.ctl.guardSettlements=new Map(original.ctl.guardSettlements)
  if(retainMode)next.ctl.originalModes=new Map(original.ctl.originalModes)
  assert.equal(next.policy.identity.owner,original.policy.identity.owner)
  assert.equal(next.policy.identity.generation,original.policy.identity.generation)
  assert.equal(next.policy.identity.session,original.policy.identity.session)
  return next
}
const runLegacy=t=>createComposeHost(t.provider,t.policy).run()

for(const loss of ['veto','expiry','withdrawal']){
  for(const retainMode of [false,true]){
    test('host r7 legacy replacement after guarded '+loss+' with retained mode '+retainMode,async()=>{
      const first=rig()
      first.ctl.startExpiry=65
      first.ctl.at=n=>{
        if(n!=='guard-confirm-complete')return
        if(loss==='veto')first.ctl.guardReject='complete'
        if(loss==='expiry')first.ctl.now=65
        if(loss==='withdrawal')first.ctl.withdraw()
      }
      held(await first.open().run())
      assert.equal(first.db.history.at(-1).stage,'complete')
      assert.equal(first.ctl.acks.length,1)
      assert.equal(first.ctl.guardSettlements.size,0)
      const next=legacyReplacement(first,retainMode)
      assert.equal(next.ctl.acks[0],first.ctl.acks[0])
      assert.equal(next.ctl.acks[0].receipt,first.db.history.at(-1).receipt)
      assert.equal(next.ctl.acks[0].owner,next.policy.identity.owner)
      assert.equal(next.ctl.acks[0].generation,next.policy.identity.generation)
      assert.equal(next.ctl.acks[0].session,next.policy.identity.session)
      held(await runLegacy(next))
      assert.equal(next.db.head,first.db.head)
      assert.equal(next.ctl.spent.size+next.ctl.ledgerWrites+next.ctl.sent+next.ctl.invocations,0)
    })
  }
}
test('host r7 authenticated original legacy mode allows same-owner continuation',async()=>{
  const first=rig(1,true)
  assert.equal((await runLegacy(first)).state,'complete')
  assert.equal(first.ctl.guardSettlements.size,0)
  const next=legacyReplacement(first)
  assert.equal((await runLegacy(next)).state,'complete')
  assert.equal(next.ctl.spent.size,1)
  assert.equal(next.ctl.sent,1)
})
test('host r7 verified guarded history needs its positive settlement across legacy replacement',async()=>{
  const first=rig()
  assert.equal((await first.open().run()).state,'complete')
  const next=legacyReplacement(first)
  assert.equal((await runLegacy(next)).state,'complete')
  assert.equal(next.ctl.sent,1)
})
for(const [field,value] of Object.entries({
  absent:true,mode:'unknown',account:'unregistered',verified:false,original:false,durable:false,
  receipt:pin('alternate receipt'),ack:pin('alternate acknowledgment'),entry:pin('alternate entry'),
  journal:pin('other journal'),head:oid('stale head'),owner:pin('another owner'),operation:pin('other task'),
  refId:'REF_alternate',generation:6,session:pin('alternate session')
})){
  test('host r7 legacy exception rejects uncertain original mode '+field,async()=>{
    const first=rig(1,true)
    assert.equal((await runLegacy(first)).state,'complete')
    const next=legacyReplacement(first,field!=='absent')
    next.ctl.originalModeChange={[field]:value}
    held(await runLegacy(next))
    assert.equal(next.db.head,first.db.head)
    assert.equal(next.ctl.spent.size+next.ctl.ledgerWrites+next.ctl.sent+next.ctl.invocations,0)
  })
}
test('host r7 guarded identity cannot be relabeled original legacy',async()=>{
  const first=rig()
  first.ctl.guardReject='complete'
  held(await first.open().run())
  const next=legacyReplacement(first)
  next.ctl.originalModeChange={mode:'legacy'}
  held(await runLegacy(next))
  assert.equal(next.ctl.spent.size+next.ctl.ledgerWrites+next.ctl.sent,0)
})

for(const invalid of ['missing','undefined','null','equal-fields','proxy','extra']){
  test('host r8 refuses '+invalid+' reservation at the inference gate before charge',async()=>{
    const t=rig(),host=t.open()
    t.ctl.inferenceCandidate=invalid
    held(await host.run())
    assert.equal(t.db.history.at(-1).stage,'pickup')
    assert.equal(t.ctl.sent,1)
    assert.equal(t.ctl.ledgerWrites,3)
    assert.equal(t.ctl.invocations+t.ctl.uses+t.ctl.received.length+t.ctl.responses.length,0)
    assert.equal(t.ctl.acks.length+t.ctl.guardSettlements.size,0)
    assert.equal(t.ctl.trace.includes('observe-pickup'),false)
    assert.equal(t.ctl.trace.includes('guard-confirm-infer'),false)
    assert.equal(t.ctl.candidateReads??0,0)
    if(invalid==='equal-fields'){
      const original=t.ctl.issued[0].enrollment.reservation
      assert.notStrictEqual(t.ctl.inferenceGateArgs[0],original)
      assert.deepEqual(t.ctl.inferenceGateArgs[0],original)
    }
    t.ctl.inferenceCandidate=null
    held(await host.run())
    assert.equal(t.ctl.invocations+t.ctl.uses+t.ctl.responses.length,0)
  })
}
test('host r8 exact guarded reservation is accepted at the effect gate',async()=>{
  const t=rig()
  assert.equal((await t.open().run()).state,'complete')
  assert.equal(t.ctl.inferenceGateArgs.length,1)
  assert.strictEqual(t.ctl.inferenceGateArgs[0],t.ctl.issued[0].enrollment.reservation)
  assert.equal(t.ctl.uses,1)
  assert.equal(t.ctl.guardSettlements.size,1)
})
test('host r8 legacy inference gate keeps its zero-argument contract',async()=>{
  const t=rig(1,true)
  assert.equal((await runLegacy(t)).state,'complete')
  assert.deepEqual(t.ctl.inferenceGateArgs,[])
  assert.equal(t.ctl.uses,1)
  assert.equal(t.ctl.responses.length,1)
})
