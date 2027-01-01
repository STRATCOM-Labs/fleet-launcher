import { bindInstallation, installationPin } from './github-app.mjs';
import { createSpaceGuard } from './storage.mjs';
// Standing policy and host evidence remain independently controlled.
// No endpoint selection, credential access, dynamic code or new processes.
import { createHash, randomBytes } from 'node:crypto';
import { isProxy } from 'node:util/types';
import { createOperatorAuthority } from './operator-authority.mjs';

const freeze=Object.freeze;
const sha=text=>createHash('sha256').update(text).digest('hex');
const digest=x=>sha(JSON.stringify(x));
const pin=x=>typeof x==='string' && /^[a-f0-9]{64}$/.test(x) && !/^0+$/.test(x);
const pos=x=>Number.isSafeInteger(x)&&x>0;
function check(value,why='missing-evidence'){if(value!==true)throw Error(why);}
function record(value,keys){
  check(value!==null && typeof value==='object' && !isProxy(value) &&
    Object.getPrototypeOf(value)===Object.prototype);
  const fields=keys.split(' ');
  check(Reflect.ownKeys(value).length===fields.length);
  return freeze(Object.fromEntries(fields.map(k=>{
    const d=Object.getOwnPropertyDescriptor(value,k);
    check(d?.enumerable===true && Object.hasOwn(d,'value'));
    return [k,d.value];
  })));
}
function freezeData(x){
  if(x && typeof x==='object'){
    for(const v of Object.values(x))freezeData(v);
    freeze(x);
  }
  return x;
}
const statusKeys='owner approval authenticated exclusive legacyFenced historyVerified approved reviewed supported included fallback quota capacity paused clear goActive predecessor';
const fields='profile role level lane queue policy config boot generation limit emptyLimit budget';
const ruleKeys=fields+' issued expires capability scope repository capacity cost';

export function validateProfile(profile,value){
  const {lane,standing}=record(value,'lane standing');
  const stdio=lane.channel===(profile==='claude-enterprise'?'claude-stdio':'opencode-stdio');
  const rule=record(standing,stdio?ruleKeys+' channel':ruleKeys);
  if(stdio)check(rule.channel===lane.channel && lane.selector===null);
  else if(profile==='claude-enterprise')check(lane.channel==='claude-channel' &&
    typeof lane.selector==='string' && /^plugin:[a-z0-9][a-z0-9-]{0,62}@[a-z0-9][a-z0-9-]{0,62}$/.test(lane.selector));
  else check(profile==='opencode-go' && lane.channel==='opencode-session' && lane.selector===null);
  const names=[lane.refId,lane.journalRefId,lane.repositoryId];
  check(names.every(x=>typeof x==='string'&&/^[A-Za-z0-9_+-]{8,240}={0,2}$/.test(x))&&new Set(names).size===3);
  const pins=[lane.approval,rule.queue,rule.policy,rule.config,rule.boot,rule.scope];
  check(pins.every(pin)&&new Set(pins).size===pins.length);
  check([rule.role,rule.lane].every(x=>typeof x==='string'&&/^[a-z][a-z0-9-]{0,30}$/.test(x)&&
    !/^(con|prn|aux|nul|com[0-9]|lpt[0-9])$/.test(x)) && !['b','g'].includes(rule.lane));
  check(['L1','L2','L3'].includes(rule.level)&&pos(rule.generation)&&pos(rule.budget)&&
    pos(rule.limit)&&rule.limit<=64&&pos(rule.emptyLimit)&&rule.emptyLimit<=8);
  check(rule.profile===profile && fields.split(' ').every(k=>rule[k]===lane[k]));
  check(pin(rule.scope) && ['review','propose'].includes(rule.capability) && pos(rule.repository) &&
    pos(rule.cost) && pos(rule.capacity) && pos(rule.issued) && pos(rule.expires) &&
    rule.issued<rule.expires && rule.cost<=rule.budget && rule.capacity<=(profile==='opencode-go'?3:64));
  return lane;
}

function bindLane(row,owner,device,current,messages,requests,installation){
  const deliveries=new Map();
  const {lane,standing}=row;
  const {refId,journalRefId,repositoryId,approval}=lane;
  const policy=freeze({refId,journalRefId,repositoryId,approval,standing});
  const identity=digest(policy);
  const stdio=Object.hasOwn(standing,'channel');
  const {signal,storage}=device;
  const {graphql}=installation;
  const guard=createSpaceGuard(storage,approval);
  const ports=['requestCurrent','exclusive','valid','session','observation','correlation','receipt','quiet','extend','status','now']
    .map(k=>[k,device[k]]);
  check(ports.every(([,fn])=>typeof fn==='function') && !!graphql &&
    signal?.aborted===false && typeof signal.addEventListener==='function');
  let attached=null,prior=0;
  function now(){
    const t=device.now();
    check(pos(t)&&t>=prior&&standing.issued<=t&&t<standing.expires);
    prior=t;
    return t;
  }
  function live(){
    check(storage===device.storage && signal===device.signal && signal.aborted===false && installation.current() &&
      ports.every(([k,fn])=>device[k]===fn) && current() && device.valid()===true);
    return now();
  }
  async function facts(request){
    live();
    const f=record(await device.status(request),stdio?statusKeys+' channel':statusKeys);
    if(stdio)check(f.channel===standing.channel);
    live();
    check(f.owner===owner && f.approval===approval && f.fallback===false &&
      typeof f.paused==='boolean' && (f.predecessor===null||pin(f.predecessor)));
    for(const k of ['authenticated','exclusive','legacyFenced','historyVerified','approved','reviewed',
      'supported','included','quota','capacity','clear'])check(f[k]);
    check(Number.isSafeInteger(f.goActive)&&f.goActive>=0&&f.goActive<=3);
    return f;
  }
  async function evidence(request){
    check(request.owner===owner && request.approval===approval && request.standing===identity);
    const f=await facts(request);
    // guardWrite asks for these facts again after request pacing and
    // directly before the canonical reserve and conditional ledger writes.
    const transition=request.payload?.payload;
    if(['commit','reserved'].includes(request.action) && transition?.stage==='claimed')
      check(guard.check({head:request.payload.head,entry:transition}),'storage-changed');
    if(['commit','reserved'].includes(request.action) && transition?.stage==='intent')
      check(guard.dispatch(transition),'storage-changed');
    if(request.action==='consume')check(guard.dispatch(transition.entry),'storage-changed');
    let observation=null;
    const payload=request.payload?.payload;
    const recordData=request.action==='record'?payload:
      request.action==='finalize' && payload?.kind==='record'?payload.data:null;
    if(recordData){
      const {query,proof}=recordData;
      observation=await device.observation(query);
      check(pin(observation)&&observation===digest({query,proof}));
    }
    const session=attached?.session??lane.session;
    return freeze({owner,approval,standing:identity,now:live(),session,
      attachment:attached?.receipt??(session===null?null:device.originalReceipt),
      authenticated:f.authenticated,exclusive:f.exclusive,legacyFenced:f.legacyFenced,
      historyVerified:f.historyVerified,approved:f.approved,reviewed:f.reviewed,supported:f.supported,
      included:f.included,fallback:f.fallback,quota:f.quota,capacity:f.capacity,paused:f.paused,clear:f.clear,
      goActive:f.goActive,predecessor:f.predecessor,observation,...(stdio?{channel:f.channel}:{})});
  }
  let pendingRead=null,refresh=null;
  function ready(signal){
    const s=record(signal,'owner head revision step challenge');
    live();
    check(refresh===null && pendingRead!==null && s.owner===owner && s.step===pendingRead.step &&
      s.challenge===pendingRead.challenge && pos(s.revision) && typeof s.head==='string' &&
      /^[a-f0-9]{40}$/.test(s.head) && !/^0+$/.test(s.head));
    refresh=s;
    return true;
  }
  const access=createOperatorAuthority(policy,freeze({
    owner,graphql:(doc,vars)=>graphql(doc,vars,write=>{
      live();
      check(device.requestCurrent(write)===true);
      live();
      return true;
    }),exclusive:work=>device.exclusive(work),evidence,requests,ready
  }));
  function verifyTask(q,task){
    check(task.approved===true && task.operation===q.entry.operation && task.session===attached.session &&
      task.binding===q.binding && task.task===q.entry.task && typeof task.content==='string' &&
      task.content.length<=65536 && task.digest===sha(task.content));
    const ref=record(JSON.parse(task.content),'version capability repository issue revision scope');
    check(JSON.stringify(ref)===task.content && ref.version===1 && ref.scope===standing.scope &&
      ref.repository===standing.repository && ref.capability===standing.capability && pos(ref.issue) &&
      typeof ref.revision==='string' && /^[a-f0-9]{40}$/.test(ref.revision) && !/^0+$/.test(ref.revision));
    check(digest(ref)===q.entry.task && q.entry.scope===standing.scope);
  }
  const host=freeze({
    storage:guard,signal,expires:standing.expires,now,
    check(l,id){
      live();
      return l.approval===approval && (id===undefined||id===owner);
    },
    // Only the independently enrolled operator can inspect an original.
    // The existing authority owns read-only journal and ledger reconciliation.
    async reconcile(operation){
      try{
        live();check(pin(operation));
        const report=await access.reconcile(operation);
        live();
        return report;
      }catch{return freeze({state:'held'});}
    },
    async bind(q){
      live();check(q.owner===owner&&q.approval===approval);
      return access.bind(q);
    },
    takeRefresh(grant){
      if(refresh===null)return false;
      check(refresh.step===grant.step && refresh.challenge===grant.challenge && grant.owner===owner);
      refresh=null;
      return true;
    },
    async permit(method,q){
      if(method==='authorize'){
        live();
        check(pendingRead===null && refresh===null);
        if(['wait','extend'].includes(q.step))pendingRead=q;
        const decision=await access.authorize(q);
        pendingRead=null;
        live();
        return decision;
      }
      const f=await facts(freeze({action:method,owner,approval,standing:identity,payload:q}));
      return {current:true,authorized:f.approved,exclusive:f.exclusive,legacyClear:f.legacyFenced,
        authenticated:f.authenticated,included:f.included,fallback:f.fallback,capacity:f.capacity,
        quota:f.quota,supported:f.supported,paused:f.paused,cost:standing.cost};
    },
    async attach(q){
      live();
      check(!attached && q.owner===owner && q.approval===approval && q.session===lane.session);
      const a=record(await device.session(q),
        'authenticated owner session receipt config boot channel selector native');
      live();
      check(a.authenticated===true && a.owner===owner && pin(a.session) && pin(a.receipt) &&
        a.config===lane.config && a.boot===lane.boot && a.channel===lane.channel && a.selector===lane.selector &&
        (lane.session===null || lane.session===a.session && a.receipt===device.originalReceipt));
      attached=a;
      return a;
    },
    async resolve(q){
      live();
      const task=record(await access.resolve(q),'session operation task binding approved content digest');
      live();verifyTask(q,task);
      return task;
    },
    async evidence(q,observed,renew){
      live();
      const c=record(await device.correlation(q,observed),
        'owner session client operation task binding previous stage message authenticated independent');
      live();
      check(c.authenticated===true && c.independent===true && c.owner===owner &&
        c.session===attached.session && c.client===lane.config &&
        c.operation===q.entry.operation && c.task===q.entry.task &&
        c.binding===q.binding && c.previous===q.previous && c.stage===q.stage && pin(c.message));
      if(q.stage==='pickup'){
        check(!messages.has(c.message) && !deliveries.has(q.binding));
        messages.add(c.message);
        deliveries.set(q.binding,c.message);
      }else check(q.stage==='complete' && deliveries.get(q.binding)===c.message);
      const proof=record(await device.receipt(q,observed,renew),
        'stage binding previous authenticated durable independent receipt result');
      check(pin(proof.receipt) && proof.binding===q.binding && proof.stage===q.stage &&
        proof.previous===q.previous && proof.authenticated===true && proof.independent===true &&
        proof.durable===true && (q.stage==='pickup'?proof.result===null:pin(proof.result)));
      check(await device.observation(q)===digest({query:q,proof}));
      live();
      return proof;
    },
    async quiet(q,renew){
      live();
      check(q.owner===owner && await device.quiet(q,renew)===true);
      live();return true;
    },
    async extend(q,renew){
      live();check(q.owner===owner && q.session===attached.session);
      const approved=await device.extend(q,renew);
      live();check(typeof approved==='boolean');
      return approved;
    }
  });
  return host;
}

// Wrapping a pre-enrolled console with a fresh owner nonce must never
// turn one physical capability into multiple authorized consumers.
const enrolled=new WeakSet();
// Protocol setup may precede admission. Only this module can allocate the
// nonce, and only the identical ticket can consume it once for its lane.
const pending=new WeakMap();
export function prepareWatcher(approval){
  check(pin(approval));
  const nonce=randomBytes(32).toString('hex');
  const ticket=freeze({approval,owner:digest(['watch/v1',approval,nonce])});
  pending.set(ticket,nonce);
  return ticket;
}
export async function openOperator(profile,station,ticket){
  check(['claude-enterprise','opencode-go'].includes(profile),'unsupported-profile');
  check(!!station,'trusted-access-required');
  const expected=station.policyPin(profile);
  check(pin(expected));
  const bytes=await station.read(profile);
  check(typeof bytes==='string' && bytes.length<=131072 && sha(bytes)===expected);
  const state=freezeData(JSON.parse(bytes));
  const manifest=record(state,'version profile lanes github');
  check(manifest.version===1 && manifest.profile===profile && JSON.stringify(state)===bytes &&
    Array.isArray(manifest.lanes) && manifest.lanes.length>0 &&
    manifest.lanes.length<=(profile==='opencode-go'?3:64));
  const lanes=manifest.lanes.map(x=>validateProfile(profile,x));
  for(const lane of lanes)installationPin(manifest.github,lane);
  const refs=lanes.flatMap(l=>[l.refId,l.journalRefId]);
  check(new Set(refs).size===refs.length);
  for(const key of ['lane','queue','approval','console'])check(new Set(lanes.map(l=>l[key])).size===lanes.length);
  const requests=station.requests;
  const {limit,writes,points,floor,reserve}=record(requests,'limit writes points floor reserve');
  check(pos(limit)&&pos(writes)&&writes<=limit&&pos(points)&&pos(floor)&&typeof reserve==='function');
  // Preserve the authority's original request pool across lanes and owners.
  // Never clone or replenish it when the current watcher changes.
  const current=()=>station.policyPin(profile)===expected && station.verified(profile,expected)===true &&
    station.requests===requests && requests.reserve===reserve && requests.limit===limit &&
    requests.writes===writes && requests.points===points && requests.floor===floor;
  check(current());
  const ports=new Map(),proofs=new Map(),messages=new Set();
  const projection=JSON.stringify({profile,lanes});
  for(const row of manifest.lanes){
    const {lane}=row;
    const nonce=ticket===undefined?randomBytes(32).toString('hex'):pending.get(ticket);
    if(ticket!==undefined)check(lanes.length===1 && pin(nonce) &&
      ticket.approval===lane.approval && pending.delete(ticket));
    const owner=digest(['watch/v1',lane.approval,nonce]);
    const device=await station.claim(lane,owner);
    check(current() && device.valid()===true && device.signal.aborted===false);
    const proof=record(device.parent,'parent incarnation boot console approval selector external authenticated exclusive');
    check(proof.external===true && proof.authenticated===true && proof.exclusive===true &&
      proof.parent===device.io.parent && proof.boot===lane.boot && proof.approval===lane.approval &&
      proof.selector===lane.selector && proof.console===lane.console && pin(proof.incarnation));
    const installation=bindInstallation(manifest.github,lane,device);
    const pinnedIO=device.io;
    check(!enrolled.has(pinnedIO),'console-in-use');
    enrolled.add(pinnedIO);
    const valid=()=>current() && installation.current() && device.io===pinnedIO && pinnedIO.parent===proof.parent &&
      Object.keys(proof).every(k=>device.parent[k]===proof[k]) && device.valid()===true;
    const host=bindLane(row,owner,device,valid,messages,requests,installation);
    // The independent issuer observes the watcher pin. The native session
    // remains unknown until the original startup and attachment are verified.
    let first=true;
    const io=Object.create(pinnedIO,{nonce:{value:()=>{
      if(first){first=false;return nonce;}
      return randomBytes(32).toString('hex');
    }}});
    proofs.set(lane.lane,{proof,valid});
    ports.set(lane.lane,freeze({lane,io,host}));
  }
  return freeze({
    ports,policyPin:p=>p===profile&&current()?sha(projection):null,
    approved:p=>p===profile&&current()?projection:null,
    preflight:rows=>current() && [...proofs.values()].every(s=>s.valid()) && JSON.stringify(rows)===JSON.stringify(lanes),
    attest:l=>proofs.get(l.lane).proof,
    current(l,p){
      const slot=proofs.get(l.lane);
      return slot.valid() && digest(p)===digest(slot.proof);
    }
  });
}

import { operatorRecords } from './standalone.mjs';

// The fixed roster and witness are data. Only an independently enrolled
// runtime can authenticate them and supply existing native client handles.
export function localStation(profile,runtime){
  let files,prior=0;
  function clock(){
    const t=runtime.now();
    check(pos(t)&&t>=prior);
    prior=t;
    return t;
  }
  return freeze({
    get requests(){return runtime?.requests;},
    policyPin(p){
      check(p===profile);
      if(runtime!==undefined)check(runtime?.platform==='win32' && !!runtime.fs);
      files??=operatorRecords(profile,runtime?.platform,runtime?.fs);
      return files.approval();
    },
    read(p){check(p===profile);return files.bytes();},
    verified(p,h){
      return p===profile && files.approval()===h && runtime?.accepts(p,h)===true;
    },
    async claim(lane,owner){
      const original=files.bytes();
      const challenge=randomBytes(32).toString('hex');
      const d=await runtime.enroll(lane,owner,challenge);
      const witness=files.witness(lane.lane);
      const raw=witness();
      const a=freezeData(record(JSON.parse(raw),
        'version profile lane approval owner challenge parent issued expires'));
      check(JSON.stringify(a)===raw && a.version===1 && a.profile===profile &&
        a.lane===lane.lane && a.approval===lane.approval && a.owner===owner &&
        a.challenge===challenge && pos(a.issued) && pos(a.expires) &&
        a.issued<a.expires && a.expires-a.issued<=300000);
      const {attested,valid,session,Service,verifyService,io,parent}=d;
      const signal=d.signal,discover=Service?.discover;
      check(typeof session==='function'&&typeof attested==='function'&&typeof valid==='function');
      if(lane.channel==='opencode-session')check(typeof discover==='function'&&typeof verifyService==='function');
      let activeProof=a,activeBytes=raw,origin=null;
      const seals=[];
      check(d.io.fs===runtime.fs && parent.incarnation===a.parent.incarnation);
      function active(){
        const t=clock();
        return t>=activeProof.issued && t<activeProof.expires && d.io===io && d.parent===parent &&
          d.signal===signal && !signal.aborted && d.attested===attested && d.valid===valid &&
          d.Service===Service && d.verifyService===verifyService && Service?.discover===discover &&
          d.session===session &&
          Object.keys(a.parent).every(k=>parent[k]===a.parent[k]) &&
          valid.call(d)===true && attested.call(d,activeProof)===true;
      }
      function verify(){
        check(active() && files.bytes()===original && witness()===raw &&
          seals.every(([read,text])=>read()===text) && active());
        if(!origin || seals.length===32)return;
        const sequence=seals.length+1;
        const read=files.successor(lane.lane,sequence);
        if(!read)return;
        const text=read();
        const next=freezeData(record(JSON.parse(text),
          'version profile lane approval owner challenge parent issued expires previous sequence session receipt'));
        check(JSON.stringify(next)===text && next.sequence===sequence && next.previous===sha(activeBytes) &&
          next.session===origin.session && next.receipt===origin.receipt &&
          pos(next.issued) && pos(next.expires) && next.issued>activeProof.issued &&
          next.expires>activeProof.expires && next.expires-next.issued<=300000 &&
          next.issued<=clock() && Object.keys(a).every(k=>k==='issued'||k==='expires'||digest(a[k])===digest(next[k])) &&
          attested.call(d,next)===true && read()===text && active());
        seals.push([read,text]);
        activeProof=next;activeBytes=text;
        check(active());
      }
      verify();
      let used=false;
      return Object.create(d,{
        valid:{value:()=>{verify();return true;}},
        session:{value:async q=>{
          verify();check(!used);used=true;
          if(lane.channel==='opencode-session'){
            check(d.Service===Service && d.verifyService===verifyService &&
              typeof Service?.discover==='function' && typeof verifyService==='function');
            const existing=await Service.discover();
            verify();
            check(verifyService.call(d,existing)===true);
          }
          verify();
          const result=record(await session.call(d,q),
            'authenticated owner session receipt config boot channel selector native challenge');
          verify();
          const {challenge:observed,...attachment}=result;
          check(observed===challenge && pin(attachment.session) && pin(attachment.receipt));
          origin=attachment;
          return freeze(attachment);
        }}
      });
    }
  });
}
