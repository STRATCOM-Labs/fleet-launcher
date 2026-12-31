// Bounded consumer of the operator's canonical ledger. No persisted local queue.
import { createLedger } from './claim-ledger.mjs';
import { createHash } from 'node:crypto';
import { isProxy } from 'node:util/types';

const freeze=Object.freeze;
const digest=(...parts)=>createHash('sha256').update(JSON.stringify(['delivery/v1',...parts])).digest('hex');
const hash=x=>typeof x==='string' && /^[a-f0-9]{64}$/.test(x) && !/^0+$/.test(x);
const oid=x=>typeof x==='string' && /^[a-f0-9]{40}$/.test(x) && !/^0+$/.test(x);
const positive=x=>Number.isSafeInteger(x)&&x>0;
const label=x=>typeof x==='string' && /^[a-z][a-z0-9-]{0,30}$/.test(x) &&
  !/^(con|prn|aux|nul|com[0-9]|lpt[0-9])$/.test(x);
const distinct=items=>new Set(items).size===items.length;
function check(v){if(v!==true)throw Error('held');}
function data(x,k){
  const d=Object.getOwnPropertyDescriptor(x,k);
  check(d?.enumerable===true && Object.hasOwn(d,'value'));
  return d.value;
}
function fields(x,names){
  const keys=names.split(' ');
  check(x!==null && typeof x==='object' && !isProxy(x) &&
    Object.getPrototypeOf(x)===Object.prototype && Reflect.ownKeys(x).length===keys.length);
  return freeze(Object.fromEntries(keys.map(k=>[k,data(x,k)])));
}
function route(x){
  check(['claude-enterprise','opencode-go'].includes(x.profile) && label(x.role) &&
    label(x.lane) && ['L1','L2','L3'].includes(x.level) && hash(x.queue));
}
const bindingKeys='profile role level lane queue owner policy session config boot generation limit emptyLimit budget';
function binding(raw){
  const b=fields(raw,bindingKeys);
  route(b);
  const pins=[b.queue,b.owner,b.policy,b.session,b.config,b.boot];
  check(pins.every(hash) && distinct(pins) && positive(b.generation) &&
    positive(b.limit) && b.limit<=64 && positive(b.emptyLimit) && b.emptyLimit<=8 && positive(b.budget));
  return b;
}
const stages=['ready','claimed','intent','pickup','complete'];
const entryKeys='id revision task scope queue profile role level lane operation stage owner receipt';
function entry(raw){
  const e=fields(raw,entryKeys);
  route(e);
  const pins=[e.id,e.task,e.scope,e.queue,e.operation];
  check(positive(e.revision)&&stages.includes(e.stage));
  if(e.stage==='ready')check(e.owner===null&&e.receipt===null);
  else pins.push(e.owner,e.receipt);
  check(pins.every(hash)&&distinct(pins));
  return e;
}
const original=e=>digest('original',e.id,e.revision,e.task,e.scope,e.queue,e.profile,e.role,e.level,e.lane,e.operation);
const same=(a,b)=>Object.keys(a).every(k=>a[k]===b[k]);
const spent=new WeakSet();
const pause=Symbol();
const approvalKeys='current authorized exclusive legacyClear authenticated included fallback capacity quota supported paused challenge cost';

// Bare protocol harnesses retain the original two-port contract. Both
// shipped worker entries require the additional storage decision.
export async function runLoop(ledger,host,managed=false){
  let completed=0;
  const outcome=state=>freeze({state,completed});
  try{
    check(!spent.has(host));
    spent.add(host);
    const ports=[[host,'binding authorize deliver observe wait'],[ledger,'read advance reconcile']]
      .flatMap(([obj,names])=>names.split(' ').map(k=>[obj,k,obj[k]]));
    const storage=host.storage;
    if(managed || storage!==undefined)ports.push([host,'storage',storage]);
    const extend=host.extend;
    if(extend!==undefined)ports.push([host,'extend',extend]);
    const b=binding(host.binding());
    function guard(){
      check(ports.every(([obj,k,fn])=>typeof fn==='function' && obj[k]===fn));
      check(same(b,binding(host.binding())));
    }
    let head=null,revision=0,sequence=0,remaining=b.budget,empty=0,rounds=0,backoff=250,cost=null,attempted=false;
    const retained=new Map(),events=new Map(),seenHeads=new Set(),results=new Set();
    function event(e){
      if(e.receipt===null)return;
      const key=digest('transition',e);
      check(!events.has(e.receipt)||events.get(e.receipt)===key);
      events.set(e.receipt,key);
    }
    async function permit(step,e=null){
      guard();
      const challenge=digest('approval',b,++sequence,head,e,step,remaining);
      const a=fields(await host.authorize(freeze({owner:b.owner,session:b.session,step,head,entry:e,challenge})),approvalKeys);
      guard();
      check(a.challenge===challenge && a.authenticated===true && a.current===true);
      for(const key of ['authorized','exclusive','legacyClear','included','capacity','quota','supported'])check(a[key]);
      check(typeof a.paused==='boolean' && a.fallback===false && positive(a.cost));
      if(e!==null){
        check(a.cost<=remaining && (cost===null||cost===a.cost));
        cost=a.cost;
      }
      // A pause is a clean boundary only after checking current clearance,
      // including any unresolved predecessor. Never mask an in-flight effect.
      if(a.paused){
        check(!attempted);
        await snapshot(true);
        guard();
        throw pause;
      }
      return challenge;
    }
    async function snapshot(stopping=false,observed=null){
      if(!stopping && !observed)await permit('read');
      guard();
      const s=fields(await ledger.read(),'state head revision entries');
      guard();
      const rows=s.entries;
      check(s.state==='ok' && oid(s.head) && positive(s.revision) && s.revision>=revision &&
        !isProxy(rows) && Array.isArray(rows) && rows.length<=4096 && Reflect.ownKeys(rows).length===rows.length+1);
      const pool=new Map(),keys=new Set();
      for(let i=0;i<rows.length;i++){
        const e=entry(data(rows,String(i)));
        for(const x of [e.id,e.task,e.operation]){check(!keys.has(x));keys.add(x);}
        event(e);
        pool.set(e.operation,e);
      }
      if(s.head===head)check(s.revision===revision && pool.size===retained.size);
      else check(s.revision>revision && !seenHeads.has(s.head));
      for(const [op,old] of retained){
        const e=pool.get(op);
        check(!!e && original(old)===original(e));
        if(e.stage===old.stage)check(same(e,old));
        else check(s.head!==head && stages.indexOf(e.stage)>stages.indexOf(old.stage) &&
          (old.owner===null||old.owner===e.owner));
      }
      // Only after a native observation may a verified unrelated append
      // advance the cursor. createLedger checks the complete history prefix.
      // Keep every original lane and owner row byte-equivalent.
      if(observed){
        check(pool.has(observed.operation) && same(observed,pool.get(observed.operation)));
        for(const [op,e] of pool){
          if(e.lane===b.lane||e.owner===b.owner)check(retained.has(op)&&same(e,retained.get(op)));
        }
        check(s.head===head||[...pool].some(([op,e])=>!retained.has(op)||!same(e,retained.get(op))));
      }
      head=s.head;revision=s.revision;seenHeads.add(head);
      for(const [op,e] of pool)retained.set(op,e);
      for(const e of pool.values()){
        if(e.operation!==observed?.operation && e.stage!=='ready' && e.stage!=='complete' && (e.lane===b.lane || e.owner===b.owner)){
          await confirm(e);
          throw Error('held');
        }
      }
      // Completed entries still participate in replay, identity and receipt
      // checks. Only ready work must match the current queue and role.
      const lane=[...pool.values()].filter(e=>e.profile===b.profile && e.lane===b.lane && e.stage==='ready');
      check(lane.every(e=>e.queue===b.queue && e.role===b.role && e.level===b.level));
      return lane;
    }
    async function nextRound(){
      if(extend===undefined || rounds===32)return false;
      const grant=await permit('extend');
      const cursor={owner:b.owner,session:b.session,head,revision,round:++rounds,completed,remaining};
      const q=freeze({...cursor,challenge:digest('continue',grant,cursor)});
      guard();
      const reply=fields(await host.extend(q),'owner session head revision round completed remaining challenge authenticated approved');
      guard();
      check(same(q,reply) && reply.authenticated===true && typeof reply.approved==='boolean');
      return reply.approved;
    }
    async function confirm(e){
      guard();
      const r=fields(await ledger.reconcile(e.operation),'state head entry');
      guard();
      check(r.state==='ok' && r.head===head && same(e,entry(r.entry)));
    }
    async function advance(e,stage,proof){
      const challenge=await permit(stage,e);
      const receipt=proof??digest('reservation',stage,challenge,e,b,head);
      check(!events.has(receipt));
      const next=entry({...e,stage,owner:b.owner,receipt});
      guard();
      if(stage==='claimed' && (managed || storage!==undefined)){
        check(await host.storage(freeze({head,entry:next})));
        guard();
      }
      attempted=true;
      const r=fields(await ledger.advance(head,next),'state head entry');
      guard();
      check(r.state==='committed' && oid(r.head) && !seenHeads.has(r.head) && same(next,entry(r.entry)));
      head=r.head;seenHeads.add(head);
      check(positive(++revision));
      event(next);
      retained.set(next.operation,next);
      await confirm(next);
      return next;
    }
    async function transfer(e){
      const claim=await advance(e,'claimed');
      const intent=await advance(claim,'intent');
      const release=await permit('deliver',intent);
      // Reconciliation is allowed even under a hold. Only read() proves
      // current clearance, so check it again after asynchronous authorization.
      guard();
      const last=fields(await ledger.read(),'state head revision entries');
      guard();
      check(last.state==='ok' && last.head===head && last.revision===revision &&
        !isProxy(last.entries) && Array.isArray(last.entries) && last.entries.length===retained.size &&
        Reflect.ownKeys(last.entries).length===retained.size+1);
      const seen=new Set();
      for(let i=0;i<last.entries.length;i++){
        const row=entry(data(last.entries,String(i)));
        check(!seen.has(row.operation) && retained.has(row.operation) && same(row,retained.get(row.operation)));
        seen.add(row.operation);
      }
      check(same(intent,retained.get(intent.operation)));
      const token=digest('handoff',b,head,claim,intent,release);
      guard();
      // The operator must fence this exact head, intent and watcher atomically at send.
      const ack=fields(await host.deliver(freeze({entry:intent,head,binding:token,session:b.session})),'state binding');
      guard();
      check(ack.state==='queued' && ack.binding===token);
      let current=intent;
      for(const stage of ['pickup','complete']){
        await permit('observe-'+stage,current);
        guard();
        const q=freeze({stage,entry:current,head,binding:token,previous:current.receipt});
        const proof=fields(await host.observe(q),'stage binding previous authenticated durable independent receipt result');
        guard();
        check(proof.stage===stage && proof.binding===token && proof.previous===current.receipt &&
          proof.authenticated===true && proof.durable===true && proof.independent===true &&
          hash(proof.receipt) && proof.receipt!==token && !events.has(proof.receipt));
        if(stage==='pickup')check(proof.result===null);
        else{
          check(hash(proof.result) && !results.has(proof.result) && !events.has(proof.result) &&
            ![...Object.values(current),token,proof.receipt].includes(proof.result));
          results.add(proof.result);
        }
        // The independent durable receipt commits to the result in operator custody.
        // The proof stays bound to its original query. Only the next
        // conditional write uses the newly authenticated head.
        await snapshot(false,current);
        current=await advance(current,stage,proof.receipt);
      }
    }
    while(completed<b.limit && remaining>0){
      let [e]=await snapshot();
      if(!e && empty===b.emptyLimit){
        if(extend===undefined || rounds===32)return outcome('idle');
        const continued=await nextRound();
        // Continuation concerns waiting only. A task may have arrived
        // during that decision. Re-read before sleeping or reporting idle.
        [e]=await snapshot();
        if(!continued && !e)return outcome('idle');
        empty=0;
      }
      if(!e){
        await permit('wait');
        const ms=backoff;
        backoff=Math.min(4000,backoff*2);
        empty++;
        guard();
        const ack=fields(await host.wait(freeze({owner:b.owner,ms})),'state owner ms');
        guard();
        check(ack.state==='awake' && ack.owner===b.owner && ack.ms===ms);
        continue;
      }
      cost=null;attempted=false;
      try{await transfer(e);}
      catch(error){
        // A read can account for an ambiguous write. It never restores permission.
        if(attempted)try{guard();await ledger.reconcile(e.operation);}catch{}
        throw error;
      }
      completed++;remaining-=cost;empty=0;backoff=250;attempted=false;
    }
    return outcome('bounded');
  }catch(error){return outcome(error===pause?'paused':'held');}
}

// An inherited, operator-controlled parent is the only local link. The
// independently protected lane policy must authenticate it before use.
// The parent owns deadlines and must disconnect on uncertain or lost replies.
const consumed=new WeakSet();
export function localPort(link,owner,refId,current,renew){
  check(hash(owner) && typeof current==='function' && link.connected===true);
  check(!consumed.has(link));
  consumed.add(link);
  const send=link.send;
  check(typeof send==='function');
  let serial=0,pending=null,closed=false,inFlight=false;
  function close(){
    if(closed)return;
    closed=true;
    link.off('message',message);
    link.off('disconnect',close);
    if(pending)pending.reject(Error('held'));
    pending=null;
  }
  function message(raw){
    try{
      check(pending!==null && link.connected===true && link.send===send);
      // A renewal never resolves or repeats the outstanding exchange.
      const extension=!!raw && typeof raw==='object' && !isProxy(raw) && Object.hasOwn(raw,'renewal');
      const r=fields(raw,extension?'version owner serial request renewal':'version owner serial request value');
      check(r.version===1 && r.owner===owner && r.serial===serial && r.request===pending.request);
      if(extension){
        check(['observe','wait','extend'].includes(pending.method) && hash(r.renewal));
        check(renew(r.renewal,r.request,inFlight));
        return;
      }
      const p=pending;
      pending=null;
      p.resolve(r.value);
    }catch{close();}
  }
  link.on('disconnect',close);
  link.on('message',message);
  function alive(){check(!closed && link.connected===true && link.send===send);}
  async function exchange(method,payload){
    alive();
    if(pending){close();throw Error('held');}
    current(inFlight);
    if(method==='deliver'){check(!inFlight);inFlight=true;}
    const request=digest('local',owner,++serial,method,payload);
    const frame=freeze({version:1,owner,serial,request,method,payload});
    const value=await new Promise((resolve,reject)=>{
      pending={method,request,resolve,reject};
      try{send.call(link,frame,err=>{if(err)close();});}catch{close();}
    });
    alive();
    if(method==='observe' && payload.stage==='complete')inFlight=false;
    current(inFlight);
    return value;
  }
  const ledger=createLedger({
    owner,refId,
    snapshot:()=>exchange('snapshot',null),
    verify:request=>exchange('verify',request),
    compareAndSet:request=>exchange('compareAndSet',request)
  });
  const host=freeze({
    binding(){alive();return current(inFlight);},
    authorize:q=>exchange('authorize',q),
    storage:q=>exchange('space',q),
    deliver:q=>exchange('deliver',q),
    observe:q=>exchange('observe',q),
    extend:q=>exchange('extend',q),
    wait:q=>exchange('wait',q)
  });
  return freeze({ledger,host,close,attach:q=>exchange('attach',q),admit:q=>exchange('admit',q)});
}
