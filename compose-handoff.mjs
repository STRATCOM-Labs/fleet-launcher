// Offline synthetic frames only. Both inputs are separately protected operator
// capabilities, never decoded from a frame. No transport or durable store here.
import {registered,registeredTime} from './compose-identity.mjs'
import {createHash} from 'node:crypto'
import {isPromise,isProxy} from 'node:util/types'
import {createWorkerIsolation,workerSpec} from './compose-isolation.mjs'
import {createLedger} from './claim-ledger.mjs'
import {verifiedGuard} from './storage.mjs'

const freeze=Object.freeze
const digest=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex')
const pin=(s,n=64)=>typeof s==='string' && s.length===n && /^[a-f0-9]+$/.test(s) && !/^0+$/.test(s)
const status=state=>freeze({state,executable:false})
const held=status('held')
const channel='compose-stdio/v1'
const stages=['reserve','consume','pickup','complete']
const aborted=Object.getOwnPropertyDescriptor(AbortSignal.prototype,'aborted').get
function check(value){if(value!==true)throw Error('held')}
function sync(value){
  if(isPromise(value)){
    Promise.prototype.then.call(value,undefined,()=>undefined)
    throw Error('held')
  }
  check(value)
}
function field(obj,key){
  check(!!obj && typeof obj==='object' && !isProxy(obj))
  const d=Object.getOwnPropertyDescriptor(obj,key)
  check(d?.enumerable===true && Object.hasOwn(d,'value') && !isProxy(d.value))
  return d.value
}
function exact(obj,names){
  const keys=names.split(' ')
  check(!!obj && typeof obj==='object' && !isProxy(obj) && Object.getPrototypeOf(obj)===Object.prototype &&
    Reflect.ownKeys(obj).length===keys.length)
  return freeze(Object.fromEntries(keys.map(k=>[k,field(obj,k)])))
}
// Copy bounded data without getters, coercion, toJSON or borrowed references.
function snapshot(x,depth=0){
  check(depth<=6 && !isProxy(x))
  if(x===null || x===0.5 || typeof x==='boolean' || Number.isSafeInteger(x) && !Object.is(x,-0))return x
  if(typeof x==='string'){check(x.length<=256);return x}
  if(Array.isArray(x)){
    check(Object.getPrototypeOf(x)===Array.prototype && x.length<=4 && Reflect.ownKeys(x).length===x.length+1)
    return freeze(Array.from({length:x.length},(_,i)=>snapshot(field(x,String(i)),depth+1)))
  }
  check(!!x && typeof x==='object' && Object.getPrototypeOf(x)===Object.prototype)
  const keys=Reflect.ownKeys(x)
  check(keys.length<=40 && keys.every(k=>typeof k==='string' && /^[a-zA-Z][a-zA-Z0-9_]{0,40}$/.test(k)))
  return freeze(Object.fromEntries(keys.map(k=>[k,snapshot(field(x,k),depth+1)])))
}
// Bind the entire admitted storage record, including nested jobs, targets
// and volume grants. Match the storage reader's bounds. Keep original
// identities and data values without invoking getters or serialization.
// Frozen nodes need no further checks, but their children still might.
function pinTable(table){
  const mutable=[]
  let remaining=65536
  function visit(x,depth){
    check(--remaining>=0 && depth<=10)
    if(typeof x==='string'){check(x.length<=1024);return}
    if(typeof x==='boolean' || (Number.isSafeInteger(x) && x>=0))return
    check(x!==null && typeof x==='object' && !isProxy(x))
    const array=Array.isArray(x),proto=array?Array.prototype:Object.prototype
    check(Object.getPrototypeOf(x)===proto)
    const keys=Reflect.ownKeys(x)
    if(array)check(keys.pop()==='length' && keys.length===x.length)
    check(keys.length<=4096)
    const values=keys.map((key,i)=>{
      check(typeof key==='string' && key.length<=64 && key!=='__proto__' && (!array || key===String(i)))
      const value=field(x,key)
      visit(value,depth+1)
      return value
    })
    if(!Object.isFrozen(x))mutable.push({x,proto,array,keys,values})
  }
  visit(table,0)
  const {version,epoch,issued,expires}=exact(table,
    'version epoch authenticated disjoint durable complete legacyFenced issued expires volumes jobs')
  check(version===1 && pin(epoch) && Number.isSafeInteger(issued) && issued>0 &&
    Number.isSafeInteger(expires) && expires>issued)
  function unchanged(){
    for(const {x,proto,array,keys,values} of mutable){
      check(Object.getPrototypeOf(x)===proto)
      const current=Reflect.ownKeys(x)
      if(array)check(current.pop()==='length' && x.length===keys.length)
      check(current.length===keys.length)
      for(let i=0;i<keys.length;i++)
        check(current[i]===keys[i] && Object.is(field(x,keys[i]),values[i]))
    }
  }
  return freeze({issued,expires,unchanged})
}
function synthetic(text,capability){
  check(typeof text==='string' && text.length<=128 && /^[ -~]+$/.test(text))
  const t=exact(JSON.parse(text),'version kind capability sample')
  check(t.version===1 && t.kind==='synthetic' && t.capability===capability &&
    ['review','propose'].includes(capability) && Number.isSafeInteger(t.sample) &&
    t.sample>=0 && t.sample<=65535 && JSON.stringify(t)===text)
  return t
}
function wire(obj){
  const line=JSON.stringify(obj)+'\n'
  check(line.length<=256 && /^[ -~]+\n$/.test(line))
  return line
}
function proof(query,value){
  const row=exact(value,'stage binding head previous evidence result receipt authenticated durable independent')
  check(row.authenticated===true && row.durable===true && row.independent===true)
  for(const key of ['stage','binding','head','previous'])check(row[key]===query[key])
  check(pin(row.evidence) && (query.stage==='complete'?pin(row.result):row.result===null))
  check(row.receipt===digest(['compose-event/v1',query,row.evidence,row.result]))
  return row
}

// The original operator serializes journal and ledger changes across backends.
// commit(row, live) is an atomic append of the exact next durable record only.
// compareAndSet(input, live) uses the original ledger and expected branch head.
// Both MUST check live synchronously at mutation under the same exclusion,
// retain ambiguous outcomes and never reissue a lost decision. observe(query)
// is an independent authenticated execution observation, not a worker report.
// read(binding) supplies the entire original protected journal for that key.
// operator.conditional must pin that exact guarded CAS function. The R5
// authority validator must recognize only its own authenticated transitions
// while retaining the same uninterrupted signal. A legacy port cannot opt in.
// With context.checkpoint false validate returns true only for the current
// approved synthetic session. When true it must synchronously return the
// independently measured head, canonical entry digest, journal digest and
// original allocation identity from the existing authority. Any loss through
// use revokes the original signal, even if an old value is later restored.
//
// The storage issuer must bind host.reservation.allocation immutably from
// initial admission. Its term is a non-extensible object with one deletable,
// read-only data property current pointing at the guard's actual table.
// Before any allocation loss (including authentication or space), the issuer
// must delete term.current synchronously under the same exclusion. Regrant
// requires a different term. Never reconstruct one from a table or journal.
// The independently protected checkpoint must supply the original binding
// by identity. No polling sequence can detect an unreported transient loss.
//
// start accepts the R5 ready object plus one LF. Only the original operator
// can disclose the one resulting frame once. receive accepts pickup and
// complete notifications containing just version, kind and binding plus LF.
// They trigger evidence checks only. reconcile is a separate read-only use.
// Never map this protocol into the native authority's channels.
export function createComposeHandoff(authority,operator){
  let state='fresh',busy=false,context,head,entry,history
  const stop=()=>{state='held';return held}
  const refused=freeze({start:async()=>held,receive:async()=>held,reconcile:async()=>held})
  try{
    check(arguments.length===2)
    const root=exact(authority,'plan lane host reservation authorization approved custody space signal validate')
    const op=exact(operator,'authority conditional claim channel task validate commit read observe')
    check(Object.isFrozen(authority) && Object.isFrozen(operator) && op.authority===authority &&
      op.channel===channel && [root.validate,op.validate,op.commit,op.read,op.observe].every(f=>typeof f==='function'))
    const {plan,lane,host,authorization,approved,custody,space,signal}=root
    const a=snapshot(authorization),r=snapshot(op.claim),claim=r.entry,h=root.reservation
    const port=field(h,'port')
    const methods=['snapshot','verify','compareAndSet']
    const original=methods.map(k=>field(port,k))
    check(op.conditional===original[2])
    const checks=['now','observe','confirm']
    const bound=checks.map(k=>field(h,k))
    const confirm=field(host,'confirmIsolation')
    check(original.concat(bound,confirm).every(f=>typeof f==='function'))
    check(!isProxy(plan) && Object.isFrozen(plan) && plan.state==='planned' && plan.executable===false &&
      plan.backend==='compose' && plan.trust==='synthetic' && plan.profile==='opencode-go' &&
      plan.digest===a.plan && plan.epoch===a.epoch && plan.policy===a.policy && ((a.version===1 && a.account==='windows-virtual-service') ||
        (a.version===2 && registered(host,authorization,approved))))
    const slot=plan.slots.find(s=>s.lane===lane)
    check(slot && digest(slot)===a.slot && slot.workspace===a.workspace && r.workspace===slot.workspace)
    const task=synthetic(op.task,slot.capability)
    check((a.version===1 || a.version===2) && a.mode==='attached' && a.channel==='stdio-v1' && r.mode===a.mode &&
      r.backend==='compose' && r.plan===plan.digest && r.epoch===plan.epoch && r.refId===plan.refId &&
      r.lane===lane && claim.lane===lane && claim.role===slot.role && claim.level===slot.level &&
      claim.profile===plan.profile && claim.stage==='claimed' && claim.task===digest(task) &&
      claim.owner===a.owner && claim.operation===a.operation && a.claim===digest(claim) &&
      digest(r)===a.reservation && digest(a)===approved && pin(approved) && pin(r.head,40) &&
      pin(r.allocationHead,40) && r.head!==r.allocationHead && Object.isFrozen(custody))
    for(const k of ['owner','session','incarnation','approval'])check(a[k]===r[k])
    for(const k of ['authenticated','isolated','included','legacyFenced','unspent','clear','exclusive','imageVerified'])
      check(a[k]===true)
    check(a.fallback===false && a.issued>=plan.planned && a.issued<a.expires && a.expires<=r.expires &&
      r.expires<=plan.expires)
    const guard=verifiedGuard(space,r.approval)
    const allocation=field(h,'allocation')
    const bindingSlot=Object.getOwnPropertyDescriptor(h,'allocation')
    const lease=exact(allocation,'space approval head operation table term')
    const {term,table}=lease
    check(!bindingSlot.writable && !bindingSlot.configurable && Object.isFrozen(allocation) &&
      lease.space===guard && lease.approval===r.approval && lease.head===r.allocationHead &&
      lease.operation===claim.operation && term!==null && typeof term==='object' &&
      Object.getPrototypeOf(term)===Object.prototype && !Object.isExtensible(term) &&
      Reflect.ownKeys(term).length===1)
    const storage=pinTable(table)
    const deadline=Math.min(a.expires,storage.expires)
    // Only own data descriptors and identity checks. No extra storage probe,
    // re-admission, validator or clock callback after the final observation.
    function allocated(){
      check(field(term,'current')===table)
      storage.unchanged()
      const slot=Object.getOwnPropertyDescriptor(term,'current')
      check(!slot.writable && slot.configurable && field(table,'authenticated')===true &&
        field(table,'complete')===true && field(table,'durable')===true &&
        field(table,'disjoint')===true && field(table,'legacyFenced')===true)
    }
    allocated()
    const ready=wire({version:1,kind:'ready',challenge:a.challenge})
    const intent=freeze({...claim,stage:'intent',receipt:digest(['compose-ready/v1',approved,r.head,a.claim,ready.slice(0,-1)])})
    const spec=workerSpec(plan.compose.services[lane].image)
    check(digest(spec)===a.spec)
    const keys=[a.principal,a.peer,a.session,a.challenge,a.incarnation,a.approval,a.owner,a.operation,
      a.workspace,a.spec,a.slot,a.claim,a.reservation,approved,claim.task,claim.receipt,intent.receipt]
    check(keys.every(k=>pin(k)) && new Set(keys).size===keys.length)
    const source={channel,approved,reservation:a.reservation,claim:a.claim,claimHead:r.head,
      allocationHead:r.allocationHead,principal:a.principal,peer:a.peer,incarnation:a.incarnation,
      session:a.session,challenge:a.challenge,operation:a.operation,task:claim.task,lane,intent:intent.receipt}
    const binding=digest(['compose-delivery/v1',source])
    context=freeze({...source,binding})
    const output=wire({version:1,kind:'task',binding,task})
    const token=freeze({head:r.allocationHead,entry:claim})
    const journal=[]
    let previous=Math.max(a.issued,storage.issued)
    function retained(){
      if(a.version===2)check(registered(host,authorization,approved))
      allocated()
      check(state!=='held' && field(host,'custody')===custody && field(custody,'signal')===signal &&
        field(custody,'space')===space && field(custody,'approved')===approved &&
        field(host,'authorization')===authorization && field(host,'approved')===approved &&
        field(host,'reservation')===h && field(h,'expected')===a.reservation && field(h,'space')===space &&
        field(host,'confirmIsolation')===confirm && field(h,'port')===port &&
        field(port,'owner')===claim.owner && field(port,'refId')===r.refId &&
        methods.every((k,i)=>field(port,k)===original[i]) && checks.every((k,i)=>field(h,k)===bound[i]) &&
        digest(snapshot(authorization))===approved && digest(snapshot(op.claim))===a.reservation &&
        digest(snapshot(field(host,'effective')))===a.spec && Reflect.apply(aborted,signal,[])===false)
    }
    function clock(){
      retained()
      const now=Reflect.apply(bound[0],h,[])
      if(isPromise(now))sync(now)
      if(a.version===2)check(registeredTime(host,authorization,approved,now))
      check(Number.isSafeInteger(now) && now>=previous && now<deadline)
      previous=now
      retained()
    }
    function authorize(phase,label){
      clock()
      sync(Reflect.apply(root.validate,authority,['compose-'+label]))
      retained()
      const sealed=['conditional','append','decision-ready','pending','disclose','confirmed','reconcile'].includes(phase)
      const checkpoint=sealed?freeze({head,entry:digest(entry),journal:digest(journal)}):null
      const nowBound=freeze({...context,checkpoint:sealed})
      const verified=Reflect.apply(op.validate,operator,[label,nowBound])
      if(isPromise(verified))sync(verified)
      if(sealed){
        const liveView=exact(verified,'head entry journal allocation')
        check(liveView.allocation===allocation && liveView.head===checkpoint.head && liveView.entry===checkpoint.entry &&
          liveView.journal===checkpoint.journal)
      }else check(verified)
      retained()
    }
    // Either deadline may be earlier. Validate the same checkpoint
    // again under the original continuous lease, then sample the deadline last.
    // The host must latch any loss through return on the original signal.
    function afterStorage(phase,edge){
      authorize(phase,edge+'-'+phase)
      clock()
    }
    function live(phase){
      authorize(phase,phase)
      check(guard.check(token)===true)
      afterStorage(phase,'checked')
      return true
    }
    // Local failure is terminal even when a host callback catches the refusal.
    async function conditional(fn,self,input,phase,edge){
      let used=false,valid=false,open=true
      function gate(){
        if(!open || used){stop();return false}
        used=true
        try{valid=live(edge);return valid}catch{stop();return false}
      }
      try{
        const result=await call(fn,self,[input,gate],phase)
        check(used && valid)
        return result
      }finally{open=false}
    }
    async function call(fn,self,args,phase){
      live(phase)
      const value=await Reflect.apply(fn,self,args)
      live(phase)
      return value
    }
    const ledger=createLedger({owner:a.owner,refId:r.refId,
      snapshot:()=>call(original[0],port,[],'snapshot'),
      verify:async q=>{
        const reply=await call(original[1],port,[q],'verify')
        history=q.history
        return reply
      },
      compareAndSet:q=>conditional(original[2],port,q,'cas','conditional')})
    async function view(){
      live('read')
      const v=await ledger.read()
      live('read')
      check(v.state==='ok')
      const found=v.entries.find(e=>e.operation===a.operation)
      check(found && found.owner===a.owner)
      if(head)check(v.head===head && digest(found)===digest(entry))
      return {head:v.head,entry:found}
    }
    async function advance(next){
      live('advance')
      const won=await ledger.advance(head,next)
      live('advance')
      check(won.state==='committed' && digest(won.entry)===digest(next))
      head=won.head
      entry=won.entry
      await view()
      live('advanced')
    }
    const read=async()=>snapshot(await call(op.read,operator,[binding],'journal'))
    async function unchanged(){
      const rows=await read()
      live('journal')
      check(Array.isArray(rows) && digest(rows)===digest(journal))
    }
    function rowFor(stage,at,prior,evidence=null,result=null){
      const query=freeze({stage,binding,head:at,previous:prior})
      const receipt=evidence===null?digest(['compose-mark/v1',query]):
        digest(['compose-event/v1',query,evidence,result])
      return freeze({...query,evidence,result,receipt})
    }
    function distinct(row){
      const all=[...keys,binding,...journal.flatMap(x=>[x.evidence,x.result,x.receipt]),
        row.evidence,row.result,row.receipt].filter(x=>x!==null)
      check(new Set(all).size===all.length)
    }
    async function commit(row){
      check(row.stage===stages[journal.length] && row.head===head)
      distinct(row)
      await unchanged()
      await view()
      check(await conditional(op.commit,operator,row,'commit','append')===true)
      journal.push(row)
      await unchanged()
      live('recorded')
    }
    async function exclusive(expected,fn){
      if(state!==expected || busy)return stop()
      busy=true
      try{return await fn()}catch{return stop()}finally{busy=false}
    }
    function start(line){
      return exclusive('fresh',async()=>{
        check(arguments.length===1 && line===ready)
        live('start')
        const pending=await createWorkerIsolation(plan,lane,host,authority).inspect(line.slice(0,-1))
        live('inspected')
        check(pending.state==='pending')
        const proposed=pending.disclose(authority)
        live('decision')
        check(proposed.state==='proposed' && proposed.expectedHead===r.head &&
          digest(proposed.intent)===digest(intent))
        head=r.head
        entry=claim
        live('decision-ready')
        await commit(rowFor('reserve',head,claim.receipt))
        await advance(intent)
        await commit(rowFor('consume',head,intent.receipt))
        await view()
        live('pending')
        state='pending'
        let used=false
        function disclose(caller){
          if(used)return held
          used=true
          try{
            check(arguments.length===1 && caller===operator && state==='pending' && !busy)
            live('disclose')
            check(guard.dispatch(intent)===true)
            afterStorage('disclose','dispatched')
            // The final clock observation includes the passive allocation
            // and custody checks. No external calls until the frame returns.
            state='pickup'
            return freeze({state:'frame',line:output,executable:false})
          }catch{return stop()}
        }
        return freeze({state:'pending',disclose,executable:false})
      })
    }
    function receive(line){
      const stage=state
      if(!['pickup','complete'].includes(stage))return Promise.resolve(stop())
      return exclusive(stage,async()=>{
        check(arguments.length===1 && line===wire({version:1,kind:stage,binding}))
        await view()
        await unchanged()
        const q=freeze({stage,binding,head,previous:entry.receipt})
        const p=proof(q,await call(op.observe,operator,[q],'observe'))
        const row=rowFor(stage,head,entry.receipt,p.evidence,p.result)
        await commit(row)
        await advance(freeze({...entry,stage,receipt:row.receipt}))
        await unchanged()
        live('confirmed')
        state=stage==='pickup'?'complete':'finished'
        return status(stage)
      })
    }
    // Never reconstruct disclosure rights. Report only a checked prefix,
    // including the one-record gap of an interrupted conditional write.
    function reconcile(){
      return exclusive('fresh',async()=>{
        check(arguments.length===0)
        const rows=await read()
        check(Array.isArray(rows) && rows.length>=1)
        const now=await view()
        const chain=history.filter(e=>e.operation===a.operation)
        check(chain.length>=2 && digest(chain[1])===digest(claim))
        if(chain.length>=3)check(digest(chain[2])===digest(intent))
        const range=[[2,3],[3],[3,4],[4,5]][rows.length-1]
        check(range.includes(chain.length))
        // Pin each stage to one head. Before CAS the journal must name the
        // current ledger head. After CAS its receipt in the authenticated
        // ledger anchors the previous head, including the shared intent head
        // for consume and pickup. A recomputed pending receipt alone cannot.
        const heads={claimed:r.head}
        for(const [i,row] of rows.entries()){
          const stage=stages[i]
          const parent=['claimed','intent','intent','pickup'][i]
          check(pin(row.head,40))
          heads[parent]??=row.head
          check(heads[parent]===row.head)
          const previous=i===0?claim.receipt:i===3?rows[2].receipt:intent.receipt
          check(i<2?row.evidence===null:pin(row.evidence))
          check(i===3?pin(row.result):row.result===null)
          const canonical=rowFor(stage,row.head,previous,row.evidence,row.result)
          check(digest(canonical)===digest(row))
          if(i>=2 && chain[i+1])check(chain[i+1].receipt===row.receipt)
          distinct(canonical)
          journal.push(canonical)
        }
        heads[now.entry.stage]??=now.head
        check(heads[now.entry.stage]===now.head)
        const pins=[r.allocationHead,...Object.values(heads)]
        check(new Set(pins).size===pins.length)
        await unchanged()
        head=now.head
        entry=now.entry
        await view()
        live('reconcile')
        state='finished'
        return freeze({state:'observed',stage:entry.stage,record:journal.at(-1).stage,executable:false})
      })
    }
    return freeze({start,receive,reconcile})
  }catch{return refused}
}
