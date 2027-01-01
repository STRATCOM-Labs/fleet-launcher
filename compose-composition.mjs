// Offline composition only. All authority comes from the independently
// provisioned host. Nothing from a worker can supply this object or a grant.
import {isPromise,isProxy} from 'node:util/types'
import {createComposeCustody} from './compose-custody.mjs'
import {createWorkerIsolation} from './compose-isolation.mjs'
import {createComposeHandoff} from './compose-handoff.mjs'

const freeze=Object.freeze
const inactive=state=>freeze({state,executable:false})
const held=inactive('held')
const disabled=freeze({start:async()=>held,receive:async()=>held})
const aborted=Object.getOwnPropertyDescriptor(AbortSignal.prototype,'aborted').get
const positive=n=>Number.isSafeInteger(n) && n>0
const pin=s=>typeof s==='string' && s.length===64 && /^[0-9a-f]+$/.test(s) && !/^0+$/.test(s)
function check(ok){if(ok!==true)throw Error('held')}
function sync(x){
  if(isPromise(x)){
    Promise.prototype.then.call(x,undefined,()=>undefined)
    throw Error('held')
  }
  return x
}
function field(x,k){
  check(x && typeof x==='object' && !isProxy(x))
  const d=Object.getOwnPropertyDescriptor(x,k)
  check(d?.enumerable===true && Object.hasOwn(d,'value') && !isProxy(d.value))
  return d.value
}
function record(x,keys){
  const names=keys.split(' ')
  check(x!==null && typeof x==='object' && !isProxy(x) && Object.isFrozen(x) &&
    Object.getPrototypeOf(x)===Object.prototype && Reflect.ownKeys(x).length===names.length)
  for(const name of names)field(x,name)
  return x
}

// owner.storage is the original issuer port. acquire must durably exclude
// every backend before returning. Admission here is the first and only
// storage admission on a fresh pre-claim head. No adoption of an old job.
// owner.eligible(grant) independently verifies fresh scope, current head,
// empty prior history and standing approval before each initial mutation.
// owner.claim(grant, gate, hooks) uses its existing canonical conditional
// claim and must invoke gate synchronously at mutation under that exclusion.
// Return the original frozen {authority,operator} after confirmed readback.
// Bind hooks.now and immutable enumerable hooks.allocation on reservation,
// hooks.validate on authority, hooks.checkpoint on the Compose operator.
// The operator is null in reserved mode. validateRoot and validateOperator
// authenticate those exact identities and provide the original R4 evidence.
// All clocks share a monotonic timebase. On any withdrawal or uncertainty
// invalidate synchronously before visibility, including across restart.
// This adapter has no transport, retry, durable owner store or release API.
export function createComposeComposition(owner,grant){
  if(arguments.length!==2)return disabled
  let state='fresh',invalidate,lease,authority,operator,handoff,latest=0
  let verifying=false,reading=false
  function stop(){
    state='held'
    if(invalidate)invalidate()
    return held
  }
  try{
    record(owner,'storage plan lane mode challenge signal expires now eligible claim validateRoot validateOperator')
    const {plan,storage,lane,mode,signal,challenge}=owner
    record(storage,'original acquire inspect')
    check(storage.original===grant && Object.isFrozen(grant) && !isProxy(grant) &&
      [owner.now,owner.eligible,owner.claim,owner.validateRoot,owner.validateOperator,
        storage.acquire,storage.inspect].every(f=>typeof f==='function'))
    check(field(plan,'state')==='planned' && Object.isFrozen(plan) && field(plan,'executable')===false &&
      field(plan,'backend')==='compose' && field(plan,'trust')==='synthetic' &&
      field(plan,'profile')==='opencode-go' && field(plan,'provider')==='opencode' &&
      ['attached','reserved'].includes(mode) && pin(challenge))
    const entry=field(grant,'entry'),space=field(grant,'space'),table=field(grant,'table')
    const slot=plan.slots.find(s=>s.lane===lane)
    check(slot && field(entry,'lane')===lane && field(entry,'profile')===plan.profile &&
      field(entry,'role')===slot.role && field(entry,'level')===slot.level)
    const token=freeze({head:field(grant,'head'),entry})
    const deadlines=[owner.expires,plan.expires,field(grant,'expires'),field(table,'expires')]
    const starts=[plan.planned,field(grant,'issued'),field(table,'issued')]
    check(deadlines.concat(starts).every(positive))
    const deadline=Math.min(...deadlines)
    latest=Math.max(...starts)
    check(latest<deadline)
    function retained(){
      check(state!=='held' && Reflect.apply(aborted,signal,[])===false)
      if(lease){
        const {term}=lease.allocation
        const slot=Object.getOwnPropertyDescriptor(term,'current')
        check(slot?.configurable===true && slot.writable===false && slot.value===table)
      }
    }
    function sample(value){
      retained()
      check(positive(value) && value>=latest && value<deadline)
      latest=value
      return value
    }
    function now(){
      if(reading){stop();throw Error('held')}
      reading=true
      try{
        retained()
        sample(sync(owner.now()))
        // The last validator or clock can straddle a generation change.
        // Consume a fresh authenticated observation in this same critical
        // section, including its timestamp, before giving R4 the time.
        if(lease)bound()
        return latest
      }catch{stop();throw Error('held')}
      finally{reading=false}
    }
    function observation(){
      retained()
      const v=record(sync(storage.inspect()),
        'grant generation expires now original continuous authenticated exclusive durable legacyFenced clear')
      check(v.grant===grant && v.generation===grant.generation && v.expires===grant.expires)
      for(const k of ['original','continuous','authenticated','exclusive','durable','legacyFenced','clear'])
        check(v[k]===true)
      sample(v.now)
      return v
    }
    function eligible(){
      retained()
      check(sync(owner.eligible(grant)))
      observation()
      now()
    }
    // Register the original issuer's irreversible invalidator before storage
    // admission. The issuer rechecks this same token after acquisition.
    const source=freeze({original:grant,inspect:observation,
      acquire(cancel){
        check(state==='acquiring' && !invalidate)
        // The issuer has no returned allocation yet. Latch loss here as
        // well as in its term, even if acquisition restores the old view.
        invalidate=()=>{state='held';return cancel()}
        check(sync(storage.acquire(invalidate))===grant)
        retained()
        eligible()
        check(space.admit(token))
        return grant
      }})
    function bound(){
      check(lease.validate(lease.allocation))
      retained()
    }
    function verify(fn){
      if(verifying){stop();return false}
      verifying=true
      try{
        bound()
        const result=sync(fn())
        retained()
        if(result===false)stop()
        return result
      }catch{stop();return false}
      finally{verifying=false}
    }
    function validate(phase){
      return verify(()=>this===authority && sync(owner.validateRoot(authority,phase))===true)
    }
    function checkpoint(phase,context){
      return verify(()=>this===operator && owner.validateOperator(operator,phase,context))
    }
    async function reserve(){
      check(sync(owner.eligible(grant)))
      now()
      lease=createComposeCustody(source,grant)
      check(lease.state==='bound')
      bound()
      state='claiming'
      let active=true,used=false,winner=false,pair
      function gate(){
        if(!active || used || state!=='claiming'){stop();return false}
        used=true
        try{
          bound()
          check(space.check(token))
          eligible()
          winner=true
          return true
        }catch{stop();return false}
      }
      const hooks=freeze({allocation:lease.allocation,now,validate,checkpoint})
      try{pair=await owner.claim(grant,gate,hooks)}
      finally{active=false}
      check(winner && state==='claiming')
      bound()
      record(pair,'authority operator')
      authority=pair.authority
      operator=pair.operator
      const h=field(authority,'reservation'),a=field(authority,'authorization')
      const d=Object.getOwnPropertyDescriptor(h,'allocation')
      check(Object.isFrozen(authority) && field(authority,'validate')===validate &&
        field(authority,'plan')===plan && field(authority,'signal')===signal &&
        field(authority,'space')===space && field(authority,'lane')===lane &&
        field(h,'now')===now && field(h,'space')===space && field(h,'allocation')===lease.allocation &&
        d.writable===false && d.configurable===false &&
        field(a,'mode')===mode && field(a,'challenge')===challenge &&
        field(a,'operation')===entry.operation && field(a,'owner')===entry.owner &&
        field(a,'approval')===grant.approval && field(a,'expires')===owner.expires)
      check(mode==='reserved'?operator===null:field(operator,'validate')===checkpoint)
      now()
    }
    async function start(line){
      if(state!=='fresh' || arguments.length!==1)return stop()
      state='acquiring'
      try{
        check(mode==='reserved'?line===null:
          line===JSON.stringify({version:1,kind:'ready',challenge})+'\n')
        await reserve()
        retained()
        state='checking'
        if(mode==='reserved'){
          const decision=await createWorkerIsolation(plan,lane,authority.host,authority).inspect(null)
          check(decision.state==='pending' && decision.disclose(authority).state==='specified')
          now()
          state='reserved'
          return inactive('reserved')
        }
        handoff=createComposeHandoff(authority,operator)
        const pending=await handoff.start(line)
        check(pending.state==='pending')
        retained()
        state='pending'
        let used=false
        function disclose(caller){
          if(used)return state==='disclosing'?stop():held
          used=true
          try{
            check(arguments.length===1 && caller===owner && state==='pending')
            state='disclosing'
            const frame=pending.disclose(operator)
            // Preserve R4's last synchronous decision. No host calls here.
            check(state==='disclosing' && frame.state==='frame')
            state='pickup'
            return frame
          }catch{return stop()}
        }
        return freeze({state:'pending',disclose,executable:false})
      }catch{return stop()}
    }
    async function receive(line){
      const stage=state
      if(arguments.length!==1 || !['pickup','complete'].includes(stage))return stop()
      state='receiving'
      try{
        const result=await handoff.receive(line)
        check(state==='receiving' && result.state===stage)
        retained()
        state=stage==='pickup'?'complete':'finished'
        return result
      }catch{return stop()}
    }
    return freeze({start,receive})
  }catch{return disabled}
}
