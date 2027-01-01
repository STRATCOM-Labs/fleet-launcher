import test from 'node:test'
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import {createLedger} from './claim-ledger.mjs'
import {createSpaceGuard} from './storage.mjs'
import home from './compose/home.json' with {type:'json'}
import work from './compose/work.json' with {type:'json'}
import {planBackend, createComposeSimulation} from './compose-backend.mjs'

const pin = x => createHash('sha256').update(JSON.stringify(x)).digest('hex')
const oid = x => pin(x).slice(0,40)
const limits = (p=home) => ({
  refId:"REF_fleet_01",profileDigest:pin(p), epoch:pin('allocation'), authenticated:true, verified:true,
  protected:true, exclusive:true, legacyFenced:true, approvalCurrent:true, clear:true,
  included:true, fallback:false, paused:false, capacity:5, occupied:2, goActive:0,
  helperLimit:2, helpersActive:1, budget:20, committed:9, issued:10, expires:100
})
const plan = (p=home, c=limits(p), overrides={}) => planBackend(p,c,overrides,50)
const held = x => assert.deepEqual(x,{state:'held',executable:false})
test('restricted test environment',()=>{
  assert.equal(process.permission.has('child'),false)
  assert.equal(process.permission.has('worker'),false)
})
test('three independent services, stable bytes, locked image and no host bridge',()=>{
  const a=plan()
  assert.equal(a.state,'planned')
  assert.equal(a.executable,false)
  assert.equal(a.budget,9)
  assert.deepEqual(a.slots.map(x=>x.role),['writer','helper','advisor'])
  assert.deepEqual(a,plan())
  const services=a.compose.services
  assert.deepEqual(Object.keys(services),['writer-1','helper-1','advisor-1'])
  assert.equal(new Set(a.slots.map(x=>x.workspace)).size,3)
  for(const s of Object.values(services)){
    assert.equal(s.image,home.image)
    assert.equal(s.pull_policy,'never')
    assert.equal(s.network_mode,'none')
    assert.equal(s.read_only,true)
    assert.equal(s.privileged,false)
    assert.equal(s.restart,'no')
    assert.equal(s.user,'65532:65532')
    assert.equal(s.working_dir,'/work')
    assert.deepEqual(s.cap_drop,['ALL'])
    assert.deepEqual(s.security_opt,['no-new-privileges:true'])
    assert.equal(s.logging.driver,'none')
    assert.ok(s.pids_limit>0 && s.cpus>0 && s.mem_limit)
    assert.ok(s.tmpfs.some(m=>m.startsWith('/work:') && m.includes('noexec')))
    for(const k of ['volumes','env_file','environment','devices','secrets','configs','ports','build','extends','pid','cap_add','links','extra_hosts'])
      assert.equal(Object.hasOwn(s,k),false)
    assert.ok(Object.isFrozen(s.tmpfs))
    assert.throws(()=>s.tmpfs.push('/host'))
  }
  assert.equal(JSON.stringify(a.compose).includes('docker.sock'),false)
})
test('work stays native and cannot silently fall back',()=>{
  const v=plan(work)
  assert.equal(v.backend,'native')
  assert.equal(v.compose,null)
  assert.equal(v.slots.length,3)
  assert.equal(v.budget,11)
  held(plan({...work,backend:'compose'}))
  held(plan({...home,backend:'native'}))
})
test('role counts reduce only, including zero, and consume aggregate capacity',()=>{
  const a=plan(home,{...limits(),goActive:2},{helper:0,advisor:0})
  assert.equal(a.slots.length,1)
  assert.equal(a.budget,4)
  assert.notEqual(a.digest,plan().digest)
  const p=structuredClone(home)
  p.roles[0].count=2
  p.roles[1].count=0
  assert.deepEqual(plan(p).slots.map(x=>x.lane),['writer-1','writer-2','advisor-1'])
})
for(const x of [{writer:2},{writer:-1},{writer:0.1},{writer:'1'},{extra:1},
  {helper:0,advisor:0,writer:0},{writer:NaN},{writer:-0},{budget:100},{image:'evil'}]){
  test('override refused '+JSON.stringify(x),()=>held(plan(home,limits(),x)))
}
for(const [k,v] of Object.entries({
  site:'work',profile:'claude-enterprise',provider:'anthropic',trust:'private',
  image:'registry.invalid/worker:latest',includedOnly:false,fallback:true,
  volumes:['/:/host'],mounts:['/var/run/docker.sock'],privileged:true,environment:{},
  devices:[],network_mode:'host',entrypoint:'sh',build:'.',extends:{},profiles:[],env_file:'file'
}))test('refuse profile '+k,()=>held(plan({...home,[k]:v})))
for(const [k,v] of Object.entries({model:'$(shell)',capability:'review',role:'approver',level:'L4',count:65,budget:0,auth:'x'}))
  test('invalid worker '+k,()=>{
    const p=structuredClone(home)
    p.roles[0][k]=v
    held(plan(p))
  })
for(const [k,v] of Object.entries({verified:false,authenticated:false,protected:false,exclusive:false,
  legacyFenced:false,approvalCurrent:false,clear:false,included:false,paused:true,fallback:true,
  goActive:1,occupied:3,committed:12,capacity:4,helperLimit:1,expires:50,issued:51,
  profileDigest:pin('other'),budget:Number.MAX_SAFE_INTEGER+1}))
  test('capacity or trust boundary '+k,()=>held(plan(home,{...limits(),[k]:v})))
test('model substitution despite structurally valid policy, duplicate role and invalid image',()=>{
  const p=structuredClone(home)
  p.roles[0].model='valid-other'
  held(plan(p,limits()))
  p.roles.push(p.roles[1])
  held(plan(p))
  held(plan({...home,image:home.image.replace(/1+$/,'0'.repeat(64))}))
})
test('no property execution, mutable plan aliases or proxy acceptance',()=>{
  let calls=0
  const p=structuredClone(home)
  const a=plan(p)
  p.roles[0].model='different'
  assert.equal(a.slots[0].model,home.roles[0].model)
  Object.defineProperty(p,'image',{get(){calls++}})
  held(planBackend(p,limits(),{},50))
  held(planBackend(new Proxy(home,{get(){calls++}}),limits(),{},50))
  assert.equal(calls,0)
})

// The original claim-ledger and storage implementations run over disposable
// data. The test host is the sole CAS writer, including the native contender.
function fixture(){
  const p=plan(), slot=p.slots[0], owner=pin('owner'), approval=pin('approval')
  const ready={id:pin('assignment'),revision:1,task:pin('task'),scope:pin('scope'),
    queue:pin('queue'),profile:home.profile,role:slot.role,level:slot.level,
    lane:slot.lane,operation:pin('operation'),stage:'ready',owner:null,receipt:null}
  const db={head:oid(1),revision:1,history:[ready],writes:0,lose:false,now:50,clear:true}
  function port(identity){
    return {owner:identity,refId:'REF_fleet_01',
      snapshot:async()=>({head:db.head,revision:db.revision,history:db.history}),
      verify:async q=>({
        refId:q.refId,owner:q.owner,head:q.head,digest:q.digest,
        decision:pin({refId:q.refId,owner:q.owner,head:q.head,digest:q.digest,transition:q.transition}),
        authenticated:true,historyVerified:true,legacyFenced:true,exclusive:true,
        approved:true,clear:db.clear,products:[pin('product')]}),
      compareAndSet:async input=>{
        if(input.expectedHeadOid!==db.head)return {state:'conflict'}
        const body=JSON.parse(Buffer.from(input.fileChanges.additions[0].contents,'base64').toString('utf8'))
        db.history=body.history
        db.revision=body.revision
        db.head=oid(db.revision)
        db.writes++
        if(db.lose)throw Error('lost')
        return {state:'committed',head:db.head}
      }}
  }
  const claim=(who=owner)=>createLedger(port(who)).advance(oid(1),{...ready,stage:'claimed',owner:who,receipt:pin(['claim',who])})
  const volume=pin('volume')
  const job={approval,...Object.fromEntries(Object.entries(ready).filter(([k])=>!['owner','stage','receipt'].includes(k))),
    targets:[{directory:'Z:\\Fixture',volume,object:'2',peak:1024}]}
  const table={version:1,epoch:pin('space'),authenticated:true,disjoint:true,durable:true,
    complete:true,legacyFenced:true,issued:10,expires:100,volumes:[{volume,device:'1',
      headroom:1024,other:0,grants:[{operation:ready.operation,offset:0,bytes:1024}]}],jobs:[job]}
  const disk={lstatSync:p=>({isDirectory:()=>true,isSymbolicLink:()=>false,dev:1n,ino:p.length===3?1n:2n}),
    realpathSync:{native:p=>p},statfsSync:()=>({bavail:db.full?1n:4096n,bsize:1n})}
  const guard=createSpaceGuard({read:()=>table,fs:disk,now:()=>db.now,proof:()=>({
    epoch:table.epoch,table:pin(table),issuer:pin('issuer'),authenticated:true,enforced:true,
    exclusive:true,restartSafe:true})},approval)
  function host(mode='reserved'){
    const reservation={version:1,plan:p.digest,epoch:p.epoch,backend:'compose',lane:slot.lane,
      workspace:slot.workspace,session:pin('session'),incarnation:pin('instance'),approval,
      owner,refId:p.refId,allocationHead:oid(1),head:db.head,entry:db.history.at(-1),mode,verified:true,exclusive:true,
      authenticated:true,original:true,settled:true,clear:true,expires:90}
    const h={port:port(owner),space:guard,expected:pin(reservation),
      observe:()=>reservation,now:()=>db.now,
      confirm:(q,space)=>space===guard && q.expected===pin(reservation) &&
        q.refId==='REF_fleet_01' && q.allocationHead===oid(1) && q.head===db.head &&
        q.entry===pin(db.history.at(-1)) && q.now===db.now && db.clear && !db.full && !db.lose}
    return {h,reservation}
  }
  async function admit(){
    assert.equal(guard.admit({head:db.head,entry:{...ready,stage:'claimed',owner,receipt:pin(['claim',owner])}}),true)
    const reply=await claim()
    assert.equal(reply.state,'committed')
    assert.notEqual(reply.head,oid(1))
  }
  return {p,db,admit,slot,host,claim,owner,port,guard,ready,table}
}
const inspect=(f,h)=>createComposeSimulation(f.p,h).inspect(f.slot.lane)
test('simulation checks existing claim and allocation without issuing a second claim',async()=>{
  const f=fixture()
  await f.admit()
  const {h}=f.host()
  const adapter=createComposeSimulation(f.p,h)
  assert.deepEqual(await adapter.inspect(f.slot.lane),{state:'simulated',action:'create',executable:false})
  held(await adapter.inspect(f.slot.lane))
  assert.equal(f.db.writes,1)
})
test('restart accepts only an independently retained original attachment',async()=>{
  const f=fixture()
  await f.admit()
  const {h,reservation}=f.host('attached')
  assert.equal((await inspect(f,h)).action,'reattach')
  reservation.session=pin('replacement')
  held(await inspect(f,h))
  assert.equal(f.db.writes,1)
})
test('host CAS arbitrates native and Compose consumers',async()=>{
  const f=fixture()
  const replies=await Promise.all([f.claim(pin('native')),f.claim()])
  assert.equal(replies.filter(x=>x.state==='committed').length,1)
  assert.equal(f.db.writes,1)
  held(await inspect(f,f.host().h))
})
test('lost reply survives restart and cannot become a fresh claim',async()=>{
  const f=fixture()
  f.db.lose=true
  assert.equal((await f.claim()).state,'unknown')
  f.db.lose=false
  const reconciled=await createLedger(f.port(f.owner)).reconcile(f.ready.operation)
  assert.equal(reconciled.entry.stage,'claimed')
  held(await inspect(f,f.host('unknown').h))
  assert.equal(f.db.writes,1)
})
for(const k of ['clear','settled','verified','exclusive','authenticated','original','backend','lane','head','workspace','mode','owner','epoch','plan']){
  test('wrong or ambiguous reservation '+k,async()=>{
    const f=fixture()
    await f.admit()
    const {h,reservation}=f.host()
    reservation[k]=typeof reservation[k]==='boolean'?false:pin('bad')
    h.expected=pin(reservation)
    held(await inspect(f,h))
    assert.equal(f.db.writes,1)
  })
}
for(const k of ['expired','unverified-space','low-space','withdrawn','pending','native-route','changed-read']){
  test('held before simulation '+k,async()=>{
    const f=fixture()
    await f.admit()
    const {h,reservation}=f.host()
    if(k==='expired')f.db.now=90
    if(k==='unverified-space')h.space={check:()=>true}
    if(k==='low-space')f.db.full=true
    if(k==='withdrawn')f.db.clear=false
    if(k==='pending')reservation.entry.stage='intent'
    if(k==='native-route')f.p=plan(work)
    if(k==='changed-read'){
      let reads=0
      h.observe=()=>++reads===1?reservation:{...reservation,clear:false}
    }
    held(await inspect(f,h))
    assert.equal(f.db.writes,1)
  })
}

for(const mode of ['reserved','attached']){
  for(const fault of ['ref','substitute-ref-and-record','earlier','replaced-guard','missing-proof','different-head',
      'claim-advanced','claim-withdrawn','withdrawn-space','last-withdrawal','head-drift','late-expiry']){
    test(mode+' refuses '+fault,async()=>{
      const f=fixture()
      await f.admit()
      const {h,reservation:r}=f.host(mode)
      if(fault==='ref')h.port.refId='REF_another'
      if(fault==='substitute-ref-and-record')h.port.refId=r.refId='REF_another'
      if(fault==='earlier')h.now=()=>49
      if(fault==='replaced-guard'){const alt=fixture();await alt.admit();h.space=alt.guard}
      if(fault==='missing-proof')delete h.confirm
      if(fault==='different-head')r.allocationHead=r.head
      if(fault==='last-withdrawal')h.confirm=()=>false
      h.expected=pin(r)
      let count=0
      h.observe=()=>{
        if(++count===2){
          if(fault==='claim-withdrawn')f.db.clear=false
          if(fault==='claim-advanced'){
            f.db.history.push({...r.entry,stage:'intent',receipt:pin('late')})
            f.db.head=oid(++f.db.revision)
          }
          if(fault==='withdrawn-space')f.table.authenticated=false
          if(fault==='head-drift')f.db.head=oid(4)
          if(fault==='late-expiry')f.db.now=90
        }
        return r
      }
      held(await inspect(f,h))
      assert.equal(f.db.writes,1)
    })
  }
}
test('Compose host and native contender share one conditional write and retained grant',async()=>{
  const f=fixture()
  const e={...f.ready,stage:'claimed',owner:f.owner,receipt:pin(['claim',f.owner])}
  assert.ok(f.guard.admit({head:oid(1),entry:e}))
  const [a,b]=await Promise.all([f.claim(),f.claim(pin('native'))])
  assert.equal(a.state,'committed')
  assert.equal(b.state,'conflict')
  assert.equal((await inspect(f,f.host('attached').h)).action,'reattach')
  assert.equal(f.db.writes,1)
})
