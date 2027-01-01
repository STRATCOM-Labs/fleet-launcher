// Deterministic fixtures for the Compose package tests. All ports are in memory.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'

export const variant = 'compose-windows-host/v2'
export const inventoryDigest = 'C5ACA00B2E63ADB8E1EA672758B8622B0F40B3E11F3D525D70EBBB23153C316D'
export const profileDigest = '7AF56A48F4B0348D7C19FFB1E6C14B962700B779FD36899D345FA4B961229EA2'
export const runtimePins = Object.freeze({
  '22.20.0': 'FDDDBF4581E046B8102815D56208D6A248950BB554570B81519A8A5DACFEE95D',
  '22.22.2': 'AE1A50511BE58E987483FDBC12125407443926D2D394669ADE2352776E920DD3'
})

// Independent digest expectations from the accepted source packet manifests.
export const sourcePins = Object.freeze({
  'claim-ledger.mjs': '7C923CC21536EC8E875ABF65665AB5D85506A035D53D16A320474A210DA38FDE',
  'compose-backend.mjs': 'EC6B5BA20AE1F07DC4396840C32A1A1302B8C45775A3995B2DF9DE844CEE2626',
  'compose-composition.mjs': '86C9B09891CA3B695503C5D7FD43A7D7B85975B7A27A529A2214F3BA6C53DFD0',
  'compose-custody.mjs': '93B1FBC27FD8049849DFF8E37D06596A31DAD748FC95966AE491E1B95C1E706C',
  'compose-entry.mjs': 'E90584413FD8FCDCD0E97196C00369097C9311EC19E969C2100038FF004D5B7A',
  'compose-handoff.mjs': '73263CA3A0918D7F3B999C79E6C74A40A94449053039D631D3E9B4F6F75BC100',
  'compose-host.mjs': '8FF65F3E7A60A67FF7894A2F590976F5586B9172665B01346A251F2962DD9FDF',
  'compose-identity.mjs': '561F9D907D86BEFF17942C768813B95BB3F031661BFFFB5BAFF385C627F168C3',
  'compose-isolation.mjs': '90B314A4A5A5F937DB76617C95CA667F8EAE6B7DB9F545069A441450C1CF26B3',
  'storage.mjs': '118F92A68775289A32D3ED55AA96DED1953D858EADE6F62E2FD9A9A9AEA2F50E'
})

export const digestBytes = bytes => createHash('sha256').update(bytes).digest('hex')
export const digestValue = value => digestBytes(JSON.stringify(value))
export const jsonLine = value => Buffer.from(JSON.stringify(value) + '\n')

const taskBody = sample => ({version: 1, kind: 'synthetic', capability: 'propose', sample})
export const canonicalTask = sample => JSON.stringify(taskBody(sample))

const pin = digestValue
const oid = value => pin(value).slice(0, 40)
const freeze = Object.freeze

function deepFreeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) deepFreeze(child)
    freeze(value)
  }
  return value
}

// The protected port shapes mirror the Entry R3 reference fixture.
function createHostFixture({planBackend, createSpaceGuard, workerSpec, profile}, ledgerState) {
  const limits = {
    refId: 'REF_fleet_01', profileDigest: pin(profile), epoch: pin('allocation'),
    authenticated: true, verified: true, protected: true, exclusive: true, legacyFenced: true,
    approvalCurrent: true, clear: true, included: true, fallback: false, paused: false,
    capacity: 5, occupied: 2, goActive: 0, helperLimit: 2, helpersActive: 1,
    budget: 20, committed: 9, issued: 10, expires: 100
  }
  const p = planBackend(profile, limits, {}, 50)
  const slot = p.slots[0]
  const owner = pin('owner')
  const signal = new AbortController()
  const version = 2
  const ctl = {
    now: 50, selected: 0, spent: new Set(), sent: 0, invocations: 0,
    received: [], ledgerWrites: 0, trace: [], responses: [],
    nonce: 0, uses: 0, issued: [], acks: [], proofs: new Map()
  }
  // Independently retained read-only verifier fixture, separate from CAS.
  function retain(ack) {
    const chain=db.history.filter(row=>row.operation===ack.operation)
    ctl.proofs.set(ack.operation,freeze({
      version: 1, backend: 'compose', refId: p.refId, owner: ack.owner,
      generation: ack.generation, session: ack.session, operation: ack.operation,
      chain: pin(chain), pickup: chain[3].receipt, receipt: ack.receipt, ack: pin(ack),
      journal: ack.journal, verified: true, settled: true, exclusive: true,
      fenced: false, pending: false, disputed: false
    }))
    ctl.acks.push(ack)
  }
  function acknowledge(){
    const row=live.rows.at(-1),entry=db.history.at(-1)
    if(entry.stage!=='complete' || ctl.proofs.has(entry.operation))return
    point('acknowledge')
    const ack=freeze({owner:entry.owner,operation:entry.operation,receipt:entry.receipt,
      binding:row.binding,head:row.head,previous:row.previous,evidence:row.evidence,
      result:row.result,journal:pin(live.rows),generation:identity.generation,session:identity.session,
      original:true,durable:true,acknowledged:true})
    retain(ack)
  }
  const operations = [1, 2].map(taskBody)
  const history=operations.map((body,i)=>({id:pin(['id',i]),revision:1,task:pin(body),scope:pin('scope'),
    queue:pin('queue'),profile:p.profile,role:slot.role,level:slot.level,lane:slot.lane,
    operation:pin(['operation',i]),stage:'ready',owner:null,receipt:null}))
  const db = ledgerState ?? {head: oid(1), revision: 1, history}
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
      if (ctl.pauseBeforeCompare) await ctl.pauseBeforeCompare(stage)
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
    session:pin('session'),generation:7,capability:slot.capability,model:slot.model}
  const account = pin([variant, values, 30, 90])
  const identity = freeze({...values, account})
  const policy=freeze({identity,ledger,plan:p,signal:signal.signal,issued:30,expires:90,
    budget:4,maxBytes:128})
  function assign(i){
    const ready=history[i],body=operations[i],approval=pin(['approval',i])
    const entry=freeze({...ready,stage:'claimed',owner,receipt:pin(['claim',i])})
    const volume=pin(['volume',i])
    const device=BigInt(i+1)
    const directory = ['Z:', 'Fixture'].join('\\')
    const job={approval,...Object.fromEntries(Object.entries(ready).filter(([k])=>!['owner','stage','receipt'].includes(k))),
      targets:[{directory,volume,object:'2',peak:1024}]}
    const table=deepFreeze({version:1,epoch:pin(['space',i]),authenticated:true,disjoint:true,durable:true,
      complete:true,legacyFenced:true,issued:10,expires:100,volumes:[{volume,device:String(device),
        headroom:1024,other:0,grants:[{operation:ready.operation,offset:0,bytes:1024}]}],jobs:[job]})
    const disk={lstatSync:p=>({isDirectory:()=>true,isSymbolicLink:()=>false,dev:device,ino:p.length===3?1n:2n}),
      realpathSync:{native:p=>p},statfsSync:()=>({bavail:4096n,bsize:1n})}
    const space=createSpaceGuard({read:()=>table,fs:disk,now:()=>ctl.now,proof:()=>({
      epoch:table.epoch,table:pin(table),issuer:pin('issuer'),authenticated:true,enforced:true,
      exclusive:true,restartSafe:true})},approval)
    const grant=freeze({space,table,issuer:pin('issuer'),generation:7,epoch:table.epoch,
      approval,head:db.head,entry,issued:50,expires:75})
    const storage=freeze({original:grant,
      acquire(invalidate){
        if(ctl.spent.has(entry.operation))return null
        ctl.spent.add(entry.operation)
        point('acquire')
        ctl.withdraw=invalidate
        return grant
      },
      inspect:()=>freeze({grant,generation:7,expires:75,now:ctl.now,original:true,
        continuous:true,authenticated:true,exclusive:true,durable:true,legacyFenced:true,clear:true})})
    const challenge=pin(['nonce',i]),peer=pin(['peer',i]),incarnation=pin(['instance',i])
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
        return {...q,authenticated:true,independent:true,durable:true,evidence:e,result,
          receipt:pin(['compose-event/v1',q,e,result])}
      }})
    const io=freeze({
      ready:()=>JSON.stringify({version:1,kind:'ready',challenge})+'\n',
      send(take){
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
        return true
      },
      async event(kind){
        point('event-'+kind)
        return JSON.stringify({version:1,kind,binding})+'\n'
      },
      request:()=>freeze({operation:entry.operation,binding:ctl.wrongBinding?pin('alien'):binding}),
      reply(take){
        point('before-reply')
        const text=take()
        if(typeof text!=='string')return false
        ctl.responses.push(text)
        return true
      },
      cancel(){point('cancel')}
    })
    const ticket=freeze({grant,storage,journal,io,challenge,peer,incarnation,task:JSON.stringify(body),cost:1,expires:85})
    function bind(original){
      allocation=original
      const r=deepFreeze({version:1,plan:p.digest,epoch:p.epoch,backend:'compose',lane:slot.lane,
        workspace:slot.workspace,session:identity.session,incarnation,approval,
        owner,refId:p.refId,allocationHead:grant.head,head:db.head,entry,mode:'attached',verified:true,exclusive:true,
        authenticated:true,original:true,settled:true,clear:true,expires:90})
      const effective=workerSpec(profile.image)
      const a=freeze({version,account:identity.account,principal:identity.principal,channel:'stdio-v1',
        peer,challenge,plan:p.digest,policy:p.policy,epoch:p.epoch,reservation:pin(r),workspace:r.workspace,
        session:identity.session,incarnation,owner,approval,operation:entry.operation,claim:pin(entry),
        mode:'attached',slot:pin(slot),spec:pin(effective),issued:50,expires:85,
        authenticated:true,isolated:true,included:true,legacyFenced:true,fallback:false,unspent:true,clear:true,
        exclusive:true,imageVerified:true})
      enrollment=freeze({reservation:r,authorization:a,approved:pin(a),effective})
      return enrollment
    }
    const checkpoint=()=>({head:db.head,entry:pin(current()),journal:pin(rows),allocation})
    return {ticket,bind,checkpoint,rows,get enrollment(){return enrollment}}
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
    nonce:()=>pin(['challenge',++ctl.nonce]),
    prove:n=>freeze({n}),
    verify(n,proof){
      if(n!==proof.n)return null
      const v={nonce:n,policy,identity,ticket:live.ticket,ledger,now:ctl.now,signed:true,possessed:true,
        compatible:true,exclusive:true,legacyFenced:true,clear:true,included:true,mediated:true,
        isolated:true,fallback:false,remaining:4-ctl.uses,acks:freeze([...ctl.acks]),head:db.head,enrollment:live.enrollment??null}
      return freeze(v)
    },
    bind:(t,a)=>t===live.ticket?live.bind(a):null,
    confirm:(q,space)=>space===live.ticket.grant.space && q.head===db.head && q.now===ctl.now,
    checkpoint:(ticket,phase,op)=>{
      if(phase==='terminal-v1'){
        const original=ctl.proofs.get(op)
        if(!original || ticket!==live.ticket)return null
        return freeze({...original,head:db.head,...ctl.contradict})
      }
      if(phase==='checked-confirmed')acknowledge()
      return live.checkpoint()
    },
    async infer(request,gate){
      point('before-infer')
      if(!gate())return null
      ctl.invocations++
      ctl.uses++
      ctl.received.push(request)
      point('inferred')
      return freeze({operation:request.operation,binding:request.binding,model:request.model,
        text:'synthetic answer'})
    }
  })
  let current
  const registration=freeze({provider,policy,variant,
    register(invalidate){
      point('register')
      ctl.revoke=invalidate
      current=freeze({version,identity,ledger,policy,provider,ticket:live.ticket,
        owner,generation:identity.generation,issued:35,expires:70,variant:this.variant,
        approval:live.ticket.grant.approval})
      return current
    },
    inspect(nonce,proof){
      const a=live.enrollment
      const value={registration:current,nonce,proof,head:db.head,enrollment:a??null,
        reservation:a?.authorization.reservation??null,approved:a?.approved??null,
        challenge:live.ticket.challenge,session:identity.session,incarnation:live.ticket.incarnation,
        assignment:live.ticket.grant.entry.operation,verified:true,possessed:true,exclusive:true,
        variantApproved:true,now:ctl.now}
      return freeze(value)
    }})
  return {ctl,db,provider,policy,signal,ledger,registration}
}

export function createPackageFixture(api, {runtime = '22.20.0', ledgerState, retainedEvidence} = {}) {
  const fixture = createHostFixture(api, ledgerState)
  const {provider, policy, registration, ctl, signal} = fixture
  if (retainedEvidence) {
    ctl.acks.push(...retainedEvidence.acks)
    ctl.proofs = new Map(retainedEvidence.proofs)
  }
  const view = {
    variant, profile: 'opencode-go', platform: 'win32', arch: 'x64',
    target: 'linux/amd64', network: 'none', runtime, binary: runtimePins[runtime],
    profileDigest, files: freeze({...sourcePins}), identity: policy.identity, provider,
    policy, registration, acp: 'stdio', inference: 'host-mediated',
    delivery: 'compose-stdio/v1', authenticated: true, signed: true, approved: true,
    exclusive: true, immutable: true, continuous: true, included: true,
    legacyFenced: true, fallback: false, service: false, directNetwork: false,
    now: 50, issued: 30, expires: 70, generation: 7
  }
  const source = freeze({
    provider, policy, registration, signal: signal.signal,
    inspect: () => freeze({...view})
  })
  return {...fixture, view, source, open: () => api.openComposeEntry(source)}
}

export function effectCounts({ctl}) {
  return {
    claims: ctl.spent.size, ledgerWrites: ctl.ledgerWrites, disclosed: ctl.sent,
    inferences: ctl.invocations, replies: ctl.responses.length
  }
}
