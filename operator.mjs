import { verifiedGuard } from './storage.mjs';
// Local operator. Only pre-enrolled handles may enter this module.
// No configuration import, endpoint discovery, provider login or credential copy.
import { createHash } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { createAuthority } from './authority.mjs';
import { workEntry } from './standalone.mjs';
import { isProxy } from 'node:util/types';

const frozen=Object.freeze;
const sha=x=>createHash('sha256').update(x).digest('hex');
const digest=(...x)=>sha(JSON.stringify(['delivery/v1',...x]));
const pin=x=>typeof x==='string' && /^[a-f0-9]{64}$/.test(x) && !/^0+$/.test(x);
const positive=x=>Number.isSafeInteger(x)&&x>0;
const label=x=>typeof x==='string' && /^[a-z][a-z0-9-]{0,30}$/.test(x) &&
  !/^(con|prn|aux|nul|com[0-9]|lpt[0-9])$/.test(x);
const selector=x=>typeof x==='string' && /^plugin:[a-z0-9][a-z0-9-]{0,62}@[a-z0-9][a-z0-9-]{0,62}$/.test(x);
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
function check(ok,reason='unconfirmed'){if(ok!==true)throw new Refusal(reason);}
class Refusal extends Error{}
function copy(x,depth=0){
  if(x===null||typeof x==='boolean'||typeof x==='string'||Number.isSafeInteger(x))return x;
  check(depth<10 && typeof x==='object' && !isProxy(x));
  const array=Array.isArray(x),keys=Object.keys(x);
  check(Object.getPrototypeOf(x)===(array?Array.prototype:Object.prototype) &&
    Reflect.ownKeys(x).length===keys.length+(array?1:0) && (!array||keys.length===x.length));
  const pairs=keys.map((k,i)=>{
    const d=Object.getOwnPropertyDescriptor(x,k);
    check(Object.hasOwn(d,'value') && (!array||k===String(i)) && k!=='__proto__');
    return [k,copy(d.value,depth+1)];
  });
  return frozen(array?pairs.map(p=>p[1]):Object.fromEntries(pairs));
}
function exact(x,names){
  const keys=names.split(' ');
  check(x!==null && typeof x==='object' && !Array.isArray(x) &&
    Object.keys(x).length===keys.length && keys.every(k=>Object.hasOwn(x,k)));
  return x;
}
const planKeys='profile role level lane queue policy config boot generation limit emptyLimit budget approval channel selector session location console fds refId journalRefId repositoryId';
function plan(raw){
  const x=exact(copy(raw),planKeys);
  check(label(x.role)&&label(x.lane)&&['L1','L2','L3'].includes(x.level)&&
    ['system','adjacent'].includes(x.location) && positive(x.generation) &&
    positive(x.limit)&&x.limit<=64&&positive(x.emptyLimit)&&x.emptyLimit<=8&&positive(x.budget));
  const ids=[x.refId,x.journalRefId,x.repositoryId];
  check(ids.every(k=>typeof k==='string' && /^[A-Za-z0-9_+-]{8,240}={0,2}$/.test(k)) &&
    new Set(ids).size===ids.length,'independent-refs-required');
  const pins=[x.queue,x.policy,x.config,x.boot,x.approval,x.console];
  if(x.session!==null)pins.push(x.session);
  check(pins.every(pin)&&new Set(pins).size===pins.length);
  check(x.profile==='claude-enterprise' ?
    x.channel==='claude-channel'&&selector(x.selector) :
    x.profile==='opencode-go'&&x.channel==='opencode-session'&&x.selector===null,'unsupported-profile');
  check(Array.isArray(x.fds)&&x.fds.length===3&&new Set(x.fds).size===3&&
    x.fds.every(fd=>Number.isSafeInteger(fd)&&fd>=0),'console-unavailable');
  return x;
}
// Diagnostic projection of the separately pinned work-only channel selection.
export function openingRequirements(raw){
  try{
    const lane=plan(raw);
    if(lane.session!==null)return frozen({state:'verify-original'});
    if(lane.profile==='claude-enterprise')return frozen({state:'verify-channel',selection:frozen(['--channels',lane.selector])});
    return frozen({state:'verify-attachment'});
  }catch(error){return frozen({state:'held',reason:error instanceof Refusal?error.message:'invalid-mapping'});}
}

const priorLinks=new WeakSet();
const bindingKeys='profile role level lane queue owner policy session config boot generation limit emptyLimit budget';
const entryKeys='id revision task scope queue profile role level lane operation stage owner receipt';
function checkEntry(e,lane,owner){
  exact(e,entryKeys);
  for(const k of ['queue','profile','role','level','lane'])check(e[k]===lane[k]);
  check([e.id,e.task,e.operation,e.scope].every(pin)&&positive(e.revision));
  check(e.stage==='ready'?e.owner===null&&e.receipt===null:e.owner===owner&&pin(e.receipt));
}
function clientHandle(native,lane,session){
  function checkTarget(){
    check(native.approved===true && native.enabled===true && native.exclusive===true &&
      native.channel===lane.channel && native.selector===lane.selector && native.session===session &&
      native.retries===false && native.redirects===false,'native-binding-unavailable');
  }
  checkTarget();
  if(lane.channel==='claude-channel'){
    const call=native.notification;
    check(typeof call==='function','approved-channel-required');
    return frozen({
      async submit(q,content,verifySpace){
        checkTarget();check(native.notification===call);
        const meta=frozen({operation:q.entry.operation,binding:q.binding});
        verifySpace();
        await call.call(native,frozen({method:'notifications/claude/channel',params:frozen({content,meta})}));
      },
      async observe(){checkTarget();return null;}
    });
  }
  const id=native.sessionID,request=native.request,execution=native.execution;
  check(typeof id==='string' && /^[a-zA-Z0-9_-]{1,160}$/.test(id) &&
    typeof request==='function' && typeof execution==='function','opencode-session-required');
  const api=native.client?.session,prompt=api?.prompt,accepts=native.accepts;
  check(typeof prompt==='function' && typeof accepts==='function','opencode-prompt-required');
  const base='/api/session/'+id;
  function bound(){
    checkTarget();
    check(native.sessionID===id && native.request===request && native.execution===execution &&
      native.client.session===api && api.prompt===prompt && native.accepts===accepts);
  }
  return frozen({
    async submit(q,content,verifySpace){
      // Use only the approved client method. The canonical work content
      // is text, never an inferred HTTP body or an additional instruction.
      bound();
      verifySpace();
      const reply=await prompt.call(api,frozen({sessionID:id,text:content}));
      bound();
      check(accepts.call(native,reply,q)===true,'enqueue-uncertain');
    },
    async observe(q,guard,renew){
      bound();
      const event=await execution.call(native,q,renew);
      guard();bound();
      check(event?.binding===q.binding && typeof event.event==='string' &&
        /^session\.execution\.[a-zA-Z0-9_.-]+$/.test(event.event),'execution-unconfirmed');
      const messages=await request.call(native,frozen({method:'GET',path:base+'/message'}),renew);
      guard();bound();
      check(messages?.status===200,'message-unconfirmed');
      return frozen({execution:event,messages});
    }
  });
}

// One IPC connection, one owner, one outstanding request. The operator's
// pre-existing withdrawal signal must also fire on deadline or custody loss.
export function supervise(link,raw,host,identities=new Map()){
  const lane=plan(raw);
  check(!priorLinks.has(link)&&link.connected===true);
  priorLinks.add(link);
  const space=host.storage;
  function requireSpace(e){
    check(host.storage===space && verifiedGuard(space,lane.approval).dispatch(e),'storage-changed');
  }
  const signal=host.signal,deadline=host.expires,send=link.send;
  let closed=false,busy=false,serial=0,owner,binding,authority,client,now=0;
  let remaining=lane.budget,completed=0,charge=null,grant=null,active=null;
  let latest=null,sequence=0,rounds=0,waits=0,ms=250,renewals=0;
  const spent=new Set();
  function guard(){
    check(host.storage===space && !closed && link.connected===true && link.send===send && host.signal===signal &&
      signal.aborted===false && host.expires===deadline && positive(deadline),'withdrawn');
    const t=host.now();
    check(positive(t) && t>=now && t<deadline,'deadline');
    now=t;
    check(host.check(lane,owner)===true && !closed && !signal.aborted,'custody-lost');
    return deadline-now;
  }
  function close(reason='closed'){
    if(closed)return;
    closed=true;
    link.off('message',onFrame);
    signal.removeEventListener('abort',cancel);
    if(link.connected)try{link.disconnect();}catch{}
    try{host.stopped?.(lane.lane,reason);}catch{}
  }
  const cancel=()=>close('withdrawn');
  async function checked(fn){
    guard();
    const value=await fn();
    guard();
    return value;
  }
  async function policy(method,q,paused=false){
    const p=exact(copy(await checked(()=>host.permit(method,q,binding))),
      'current authorized exclusive legacyClear authenticated included fallback capacity quota supported paused cost');
    for(const k of ['current','authorized','exclusive','legacyClear','authenticated','included','capacity','quota','supported'])
      check(p[k],'authorization-denied');
    check(p.fallback===false && positive(p.cost) &&
      (p.paused===false||paused&&p.paused===true),'paused-or-invalid');
    return p;
  }
  async function dispatch(method,q,renew){
    if(method==='admit'){
      const opening=openingRequirements(lane);
      check(opening.state!=='held',opening.reason);
      exact(q,'approval channel owner binding');
      check(!authority && q.owner===owner && q.approval===lane.approval && q.channel===lane.channel);
      binding=exact(q.binding,bindingKeys);
      for(const k of Object.keys(binding))check(binding[k]===(k==='owner'?owner:lane[k]),'lane-mismatch');
      const p=await policy(method,q);
      const config=await checked(()=>host.bind(q));
      check(config.owner===owner && config.approval===lane.approval && config.refId===lane.refId &&
        config.journalRefId===lane.journalRefId && config.repositoryId===lane.repositoryId,'authority-mismatch');
      // Inspect the operator's authenticated mappings across every lane
      // before a local decision. Durable global exclusion remains external.
      const inspect=config.inspect.bind(config);
      authority=createAuthority({...config,async inspect(request){
        const facts=copy(await checked(()=>inspect(request)));
        if(['commit','reserved'].includes(request.action)&&request.payload.stage==='claimed')
          check(verifiedGuard(space,lane.approval).check({head:request.head,entry:request.payload}),'storage-changed');
        if(['commit','reserved'].includes(request.action)&&request.payload.stage==='intent')
          requireSpace(request.payload);
        if(request.action==='consume')requireSpace(request.payload.entry);
        check(facts.authenticated===true && facts.historyVerified===true && facts.legacyFenced===true);
        const roots=request.history.filter(e=>e.stage==='ready');
        check(roots.length===facts.products.length);
        for(const [index,e] of roots.entries()){
          const product=facts.products[index];
          check(pin(product),'product-unverified');
          for(const [kind,id] of Object.entries({product,id:e.id,operation:e.operation,task:e.task})){
            const key=digest('mapping',lane.refId,kind,product,e);
            check(!identities.has(id)||identities.get(id)===key,'global-identity-conflict');
            identities.set(id,key);
          }
        }
        return facts;
      }});
      check(typeof authority.attach==='function','durable-attachment-required');
      check(await checked(()=>authority.admit(q)),'admission-denied');
      return {owner,channel:q.channel,approval:q.approval,enabled:p.supported,supported:p.supported,
        exclusive:p.exclusive,legacyClear:p.legacyClear,authenticated:p.authenticated,ledger:true,
        priorClear:true,included:p.included,fallback:p.fallback,quota:p.quota,capacity:p.capacity,paused:p.paused};
    }
    check(!!authority);
    if(method==='snapshot'){
      check(q===null);
      return checked(()=>authority.snapshot(null));
    }
    if(method==='verify'){
      check(q.owner===owner && q.refId===lane.refId);
      const proof=await checked(()=>authority.verify(q));
      if(proof?.authenticated===true && proof.clear===true && proof.head===q.head && proof.owner===owner &&
        proof.digest===q.digest && q.transition===null)latest=q;
      return proof;
    }
    if(method==='attach'){
      exact(q,'owner approval session');
      check(!client&&latest!==null&&q.owner===owner&&q.approval===lane.approval&&q.session===binding.session);
      await policy(method,q);
      const attached=await checked(()=>host.attach(q));
      const {session,receipt,native}=attached;
      check(pin(session)&&pin(receipt)&&(binding.session===null||session===binding.session),'session-mismatch');
      client=clientHandle(native,lane,session);
      const key=digest('session-owner',owner,lane.approval);
      check(!identities.has(session),'duplicate-session');
      identities.set(session,key);
      check(await checked(()=>authority.attach(frozen({owner,approval:lane.approval,session,receipt}))),
        'attachment-unconfirmed');
      binding=frozen({...binding,session});
      return {owner,session,receipt};
    }
    check(!!client);
    if(method==='authorize'){
      exact(q,'owner session step head entry challenge');
      check(q.owner===owner && q.session===binding.session && pin(q.challenge) &&
        ['read','wait','extend','claimed','intent','deliver','observe-pickup','pickup','observe-complete','complete'].includes(q.step));
      check(q.challenge===digest('approval',binding,++sequence,q.head,q.entry,q.step,remaining));
      if(q.entry!==null)checkEntry(q.entry,lane,owner);
      const p=await policy(method,q,true);
      if(q.entry!==null){
        check(p.cost<=remaining && (charge===null||charge===p.cost) && completed<lane.limit);
        charge=p.cost;
      }
      grant=p.paused?null:q;
      return {...p,challenge:q.challenge};
    }
    check(grant!==null);
    const g=grant;
    if(method==='space'){
      exact(q,'head entry');
      check(g.step==='claimed' && g.head===q.head && pin(q.entry.receipt) &&
        same(q.entry,{...g.entry,stage:'claimed',owner,receipt:q.entry.receipt}));
      check(verifiedGuard(space,lane.approval).admit(q),'storage-unavailable');
      return true;
    }
    grant=null;
    if(method==='compareAndSet'){
      check(['claimed','intent','pickup','complete'].includes(g.step) && g.head===q.expectedHeadOid);
      const update=JSON.parse(Buffer.from(q.fileChanges.additions[0].contents,'base64'));
      const e=update.history.at(-1);
      checkEntry(e,lane,owner);
      check(e.stage===g.step && same(e,{...g.entry,stage:g.step,owner,receipt:e.receipt}));
      if(g.step==='pickup'||g.step==='complete')check(active?.proof===e.receipt && active.stage===g.step);
      await policy(method,q);
      if(g.step==='claimed')check(verifiedGuard(space,lane.approval).check({head:g.head,entry:e}),'storage-changed');
      if(g.step==='intent')requireSpace(e);
      const reply=await checked(()=>authority.compareAndSet(q));
      if(reply?.state==='committed' && g.step==='complete'){
        completed++;remaining-=charge;charge=null;active=null;ms=250;waits=0;
      }
      return reply;
    }
    if(method==='wait'){
      exact(q,'owner ms');
      check(!active && g.step==='wait' && q.owner===owner && q.ms===ms && waits<lane.emptyLimit);
      await policy(method,q);
      // Only a verified head notification for this same grant can cut
      // the quiet wait short. The consumer must still read the new head.
      if(host.takeRefresh?.(g)===true)return {state:'awake',owner,ms:q.ms};
      const start=now;
      check(await checked(()=>host.quiet(q,renew)));
      check(now-start>=ms);
      waits++;ms=Math.min(4000,ms*2);
      return {state:'awake',owner,ms:q.ms};
    }
    if(method==='extend'){
      const cursor={owner,session:binding.session,head:g.head,revision:latest.revision,round:++rounds,completed,remaining};
      check(!active && g.step==='extend' && rounds<=32 && waits===lane.emptyLimit &&
        same(q,{...cursor,challenge:digest('continue',g.challenge,cursor)}));
      await policy(method,q);
      host.takeRefresh?.(g);
      const approved=await checked(()=>host.extend(q,renew));
      check(typeof approved==='boolean');
      if(approved)waits=0;
      return {...q,authenticated:true,approved};
    }
    if(method==='deliver'){
      exact(q,'entry head binding session');
      const e=q.entry;
      check(!active && g.step==='deliver' && g.head===q.head && same(g.entry,e) &&
        q.head===latest.head && e.stage==='intent' && q.session===binding.session && !spent.has(e.operation));
      const chain=latest.history.filter(x=>x.operation===e.operation);
      check(chain.length===3 && same(chain[2],e) && chain[1].owner===owner &&
        q.binding===digest('handoff',binding,q.head,chain[1],e,g.challenge));
      spent.add(e.operation);
      const prior=await checked(()=>authority.reconcile(e.operation));
      check(prior.state==='ok'&&prior.head===q.head&&same(prior.entry,e));
      check((await policy(method,q)).cost===charge);
      host.verifyWorker?.();
      check(await checked(()=>authority.consume(q)),'dispatch-uncertain');
      requireSpace(e);
      const task=exact(copy(await checked(()=>host.resolve(q))),
        'session operation task binding approved content digest');
      check(task.approved===true && task.operation===e.operation && task.session===binding.session &&
        task.binding===q.binding && task.task===e.task && typeof task.content==='string' &&
        task.content.length>0 && task.content.length<=65536 && sha(task.content)===task.digest,'task-unverified');
      active={binding:q.binding,operation:e.operation,stage:'intent',proof:e.receipt};
      host.verifyWorker?.();
      await checked(()=>client.submit(q,task.content,()=>requireSpace(e)));
      return {state:'queued',binding:q.binding};
    }
    check(method==='observe');
    exact(q,'stage entry head binding previous');
    check(active?.binding===q.binding && active.operation===q.entry.operation &&
      g.step==='observe-'+q.stage && g.head===q.head && same(g.entry,q.entry) &&
      q.previous===q.entry.receipt && q.previous===active.proof &&
      q.stage===(active.stage==='intent'?'pickup':'complete'));
    await policy(method,q);
    const observed=await checked(()=>client.observe(q,guard,renew));
    const proof=exact(copy(await checked(()=>host.evidence(q,observed,renew))),
      'stage binding previous authenticated independent durable receipt result');
    check(proof.stage===q.stage && proof.binding===q.binding && proof.previous===q.previous &&
      proof.authenticated===true && proof.independent===true && proof.durable===true &&
      pin(proof.receipt) && proof.receipt!==q.previous &&
      (q.stage==='pickup'?proof.result===null:pin(proof.result)&&![proof.receipt,proof.previous,q.binding,...Object.values(q.entry)].includes(proof.result)),'receipt-unconfirmed');
    check(await checked(()=>authority.record(frozen({query:q,proof}))),'record-uncertain');
    active.stage=q.stage;active.proof=proof.receipt;
    return proof;
  }
  async function onFrame(raw){
    try{
      guard();
      check(!busy);
      busy=true;
      const frame=exact(copy(raw),'version owner serial request method payload');
      const {version,request,method,payload}=frame;
      if(!owner){check(method==='admit'&&pin(frame.owner));owner=frame.owner;}
      check(version===1 && owner===frame.owner && ++serial===frame.serial &&
        request===digest('local',owner,serial,method,payload));
      const header=frozen({version,owner,serial,request});
      function reply(data){
        guard();
        check(busy && serial===frame.serial);
        send.call(link,{...header,...data},err=>{if(err)close('reply-uncertain');});
      }
      function renew(pinValue){
        check(['observe','extend','wait'].includes(method) && pin(pinValue) && ++renewals<=32);
        reply({renewal:pinValue});
      }
      const value=await dispatch(method,payload,frozen(Object.assign(renew,{header})));
      reply({value:copy(value)});
      busy=false;
    }catch(error){close(error instanceof Refusal?error.message:'unconfirmed');}
  }
  guard();
  link.on('message',onFrame);
  for(const name of ['disconnect','exit','error'])link.once(name,cancel);
  signal.addEventListener('abort',cancel,{once:true});
  return frozen({guard,close:()=>close(),get closed(){return closed;}});
}

// Private paired endpoints. No discovery, extra application or background service.
function privatePair(){
  const left=new EventEmitter(),right=new EventEmitter();
  function disconnect(){
    if(!left.connected)return;
    left.connected=right.connected=false;
    left.emit('disconnect');right.emit('disconnect');
  }
  for(const [a,b] of [[left,right],[right,left]]){
    a.connected=true;
    a.disconnect=disconnect;
    a.send=(frame,callback)=>{
      check(a.connected);
      const message=copy(frame);
      queueMicrotask(()=>{
        if(b.connected)b.emit('message',message);
        callback?.(b.connected?null:Error('disconnected'));
      });
    };
  }
  return [left,right];
}
const used=new WeakSet();
export async function runOperator(profile,lanes,operator){
  const controls=[],identities=new Map();
  const withdraw=()=>controls.forEach(c=>c.close());
  try{
    check(Array.isArray(lanes)&&lanes.length>0&&lanes.length<=64);
    const roster=frozen(lanes.map(plan));
    for(const lane of roster){const r=openingRequirements(lane);check(r.state!=='held',r.reason);}
    const refs=roster.flatMap(l=>[l.refId,l.journalRefId]);
    check(new Set(refs).size===refs.length,'independent-refs-required');
    const sessions=roster.map(l=>l.session).filter(Boolean);
    check(new Set(sessions).size===sessions.length,'duplicate-session');
    for(const key of ['lane','console','approval','queue'])check(new Set(roster.map(x=>x[key])).size===roster.length);
    check(roster.every(x=>x.profile===profile) && new Set(roster.flatMap(x=>x.fds)).size===roster.length*3);
    check(profile!=='opencode-go'||roster.length<=3,'go-capacity');
    const ports=operator.ports;
    const slots=roster.map(lane=>{
      const slot=ports.get(lane.lane);
      const {io,host}=slot;
      const samePort=()=>operator.ports===ports && ports.get(lane.lane)===slot &&
        slot.io===io && slot.host===host && same(copy(slot.lane),lane);
      return frozen({io,host,lane,samePort});
    });
    const consistent=()=>slots.every(s=>s.samePort());
    check(consistent(),'changed-port');
    for(const key of ['io','host'])check(new Set(slots.map(x=>x[key])).size===slots.length);
    for(const [i,slot] of slots.entries()){
      check(slot.io && slot.host && same(copy(slot.lane),roster[i]) &&
        !used.has(slot.io) && !used.has(slot.host),'dedicated-port-required');
      used.add(slot.io);used.add(slot.host);
    }
    check(await operator.preflight(roster)===true && consistent(),'preflight-denied');
    const prepared=[];
    for(const [i,lane] of roster.entries()){
      const {io,host}=slots[i];
      const proof=exact(copy(await operator.attest(lane)),
        'parent incarnation boot console approval selector external authenticated exclusive');
      check(positive(proof.parent)&&proof.parent===io.parent&&pin(proof.incarnation)&&
        proof.boot===lane.boot&&proof.console===lane.console&&proof.approval===lane.approval&&proof.selector===lane.selector&&
        proof.external===true&&proof.authenticated===true&&proof.exclusive===true,'parent-unverified');
      const current=()=>consistent() && proof.parent===io.parent && operator.current(lane,proof)===true &&
        proof.parent===io.parent && consistent();
      check(current(),'parent-withdrawn');
      let worker;
      const guarded=Object.create(host,{
        check:{value:(l,o)=>current() && host.check(l,o)===true && current()},
        verifyWorker:{value:()=>{check(typeof worker==='function');worker();}}
      });
      const [parent,child]=privatePair();
      const control=supervise(parent,lane,guarded,identities);
      controls.push(control);
      const args=frozen(['work',profile,lane.role,lane.level,lane.lane,lane.policy,lane.location]);
      prepared.push(async()=>{
        if(control.closed || !current()){withdraw();return frozen({lane:lane.lane,state:'held',completed:0});}
        const scoped=Object.create(io,{
          approvedSelector:{value:proof.selector},approvedConsole:{value:proof.console},
          approvedParent:{value:proof.parent},approvedGeneration:{value:lane.generation},startGuard:{value:control.guard},
          pinWorker:{value:fn=>{check(!worker);worker=fn;}}
        });
        const result=await workEntry(args,scoped,child);
        if(result.state==='held'||result.state==='paused')withdraw();
        control.close();
        return frozen({lane:lane.lane,state:result.state,completed:result.completed??0});
      });
    }
    const results=frozen(await Promise.all(prepared.map(fn=>fn())));
    const state=['held','paused','idle','bounded'].find(s=>results.some(r=>r.state===s));
    return frozen({state,lanes:results});
  }catch(error){
    withdraw();
    return frozen({state:'held',reason:error instanceof Refusal?error.message:'operator-unavailable'});
  }
}

// Replacement processes may inspect only the exact original operation.
export async function reconcileOriginal(config,operation){
  if(!pin(operation))return frozen({state:'held'});
  return createAuthority(config).reconcile(operation);
}

// The operator chooses an approved profile. No path, task text, module name
// or transport can be supplied by the request or the data-only roster.
export async function runConfigured(profile,access){
  try{
    check(['claude-enterprise','opencode-go'].includes(profile),'unsupported-profile');
    check(!!access,'trusted-operator-required');
    const original=access.policyPin(profile);
    check(pin(original),'independent-policy-pin-required');
    const bytes=await access.approved(profile);
    check(typeof bytes==='string' && bytes.length<=131072 && sha(bytes)===original,'policy-mismatch');
    const setup=exact(copy(JSON.parse(bytes)),'profile lanes');
    check(JSON.stringify(setup)===bytes && setup.profile===profile,'policy-mismatch');
    const ports=access.ports;
    const valid=()=>access.ports===ports && access.policyPin(profile)===original;
    check(valid(),'policy-withdrawn');
    return await runOperator(profile,setup.lanes,{
      ports:access.ports,
      preflight:async lanes=>valid() && await access.preflight(lanes)===true && valid(),
      attest:lane=>access.attest(lane),
      current:(lane,p)=>valid() && access.current(lane,p)===true && valid()
    });
  }catch(error){
    return frozen({state:'held',reason:error instanceof Refusal?error.message:'operator-unavailable'});
  }
}

import { openOperator, localStation } from './built-in-operator.mjs';

export async function bootstrap(argv,station){
  if(!Array.isArray(argv)||argv.length!==1||!['claude-enterprise','opencode-go'].includes(argv[0]))
    return frozen({state:'held',reason:'unsupported-profile'});
  try{
    const profile=argv[0];
    const access=await openOperator(profile,station===undefined?localStation(profile):station);
    return await runConfigured(profile,access);
  }catch{
    return frozen({state:'held',reason:'verified-local-access-required'});
  }
}


// Called only by an already enrolled native host. The request cannot carry
// executable code, client settings, session handles or task content.
export async function startHost(profile,runtime){
  if(!runtime)return frozen({state:'held',reason:'enrolled-host-required'});
  return bootstrap([profile],localStation(profile,runtime));
}

const pulls=new Set();
export async function workerPull(profile,runtime,input){
  try{
    const r=exact(copy(input),'profile lane session approval request');
    check(r.profile===profile && label(r.lane) && pin(r.session) && pin(r.approval) &&
      pin(r.request) && new Set([r.session,r.approval,r.request]).size===3);
    check(!pulls.has(r.request),'pull-already-observed');
    pulls.add(r.request);
    const station=localStation(profile,runtime);
    const pinValue=station.policyPin(profile);
    const verify=runtime.verifyPull;
    const valid=()=>runtime.verifyPull===verify && station.verified(profile,pinValue)===true &&
      verify.call(runtime,r,pinValue)===true;
    check(valid(),'unverified-pull');
    const bytes=station.read(profile);
    const root=copy(JSON.parse(bytes));
    // A worker may wake only its own independently approved, already
    // attached lane. Never let a pull cold-start a process or wake siblings.
    check(root.profile===profile && root.lanes.length===1 && sha(bytes)===pinValue);
    const lane=plan(root.lanes[0].lane);
    check(lane.lane===r.lane && lane.session===r.session && lane.approval===r.approval);
    return await bootstrap([profile],frozen({...station,verified:(p,h)=>
      p===profile && h===pinValue && valid()}));
  }catch{return frozen({state:'held',reason:'unverified-pull'});}
}

if(import.meta.main){
  const result=await bootstrap(process.argv.slice(2));
  console.log(JSON.stringify(result));
  process.exitCode=result.state==='held'?2:0;
}
