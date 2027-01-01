import { bindInstallation, installationPin } from './github-app.mjs';
import { verifiedGuard } from './storage.mjs';
// One connection, one consumer. Native stdout carries protocol replies only.
import { createHash, randomUUID, randomBytes } from 'node:crypto';
import { createAuthority } from './authority.mjs';
import { createLedger } from './claim-ledger.mjs';
import { runLoop } from './delivery.mjs';
import { createOperatorAuthority } from './operator-authority.mjs';

const freeze=Object.freeze;
const held=freeze({state:'held'});
const sha=x=>createHash('sha256').update(x).digest('hex');
const digest=x=>sha(JSON.stringify(x));
const pin=x=>typeof x==='string' && /^[a-f0-9]{64}$/.test(x) && !/^0+$/.test(x);
function check(ok){if(ok!==true)throw Error('held');}
function parse(line){
  check(line.length>0&&line.length<=65536);
  const s=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(line);
  const stack=[];
  // JSON.parse checks syntax. Reject duplicate decoded member names before
  // interpreting the result, including alternative Unicode escape spellings.
  for(let i=0;i<s.length;i++){
    const c=s[i];
    if(c==='{'||c==='['){
      check(stack.length<32);
      stack.push(c==='{'?new Set():null);
    }else if(c==='}'||c===']')stack.pop();
    else if(c==='"'){
      const start=i;
      while(++i<s.length && s[i]!=='"')if(s[i]==='\\')i++;
      let j=i+1;
      while(j<s.length && /[ \t\r]/.test(s[j]))j++;
      if(s[j]===':'){
        const keys=stack.at(-1),key=JSON.parse(s.slice(start,i+1));
        check(keys instanceof Set && !keys.has(key));
        keys.add(key);
      }
    }
  }
  const value=JSON.parse(s);
  check(value!==null && typeof value==='object' && !Array.isArray(value));
  return value;
}

// Only the enrolled SDK reader supplies this read-only refresh. Keep the
// last local authorization synchronous and adjacent to the actual write.
const refreshSession=Symbol('original session refresh');

function originalWriter(output,writer){
  return typeof writer==='function'&&output?.write===writer&&output.writable!==false&&
    !output.destroyed&&!output.writableEnded&&!output.writableFinished;
}

export const managedWrite=Symbol("protected final write");
export async function serveLines(input,output,pull,authorizeWrite,signal,writer=output?.write){
  let closed=false,closing,interrupt;
  const lost=new Promise(resolve=>{interrupt=resolve;});
  function stop(){
    if(!closed){
      closed=true;
      interrupt();
      closing=Promise.resolve().then(()=>pull.disconnect()).then(()=>true,()=>false);
    }
    return closing;
  }
  async function active(promise){
    const value=await Promise.race([promise,lost]);
    check(!closed&&originalWriter(output,writer));
    return value;
  }
  let outstanding=null,tail=Promise.resolve();
  async function respond(frame){
    check(!closed&&originalWriter(output,writer));
    const reply=await active(pull.handle(frame));
    if(reply===null)return;
    const line=JSON.stringify(reply);
    check(!closed && Buffer.byteLength(line)<=65536);
    // Responses may be ready out of order. Never overlap two writes.
    const write=tail.then(async()=>{
      check(!closed);
      // Wait out any previous OS backpressure *before* refreshing authority.
      if(output.writableNeedDrain===true){
        let drained;
        try{
          await active(new Promise(resolve=>{drained=resolve;output.once('drain',resolve);}));
        }finally{output.off('drain',drained);}
      }
      const sensitive=frame.method==='tools/call' && !Object.hasOwn(reply,'error');
      // A ping flush can outlive the session seen by the exchange.
      const refresh=sensitive && authorizeWrite[refreshSession];
      if(refresh)await active(refresh());
      return active(new Promise((resolve,reject)=>{
        // Nothing may await between the last disclosure check and write.
        check(output.writableNeedDrain!==true&&!output.writableLength&&!output.writableCorked);
        const managed=output[managedWrite]===writer;
        let allowed=false,inside=true;
        const final=()=>{
          check(inside&&!allowed&&!closed&&originalWriter(output,writer));
          if(sensitive)check(authorizeWrite(reply,frame.params));
          allowed=true;
          return true;
        };
        if(!managed)final();
        check(!closed&&typeof writer==='function'&&output.write===writer&&!output.destroyed&&!output.writableEnded&&
          output.writable!==false&&!output.writableLength&&!output.writableCorked);
        const complete=error=>{
          try{check(allowed&&!error&&!closed&&originalWriter(output,writer));resolve();}
          catch{reject(Error('held'));}
        };
        try{
          if(managed)writer.call(output,line+'\n',complete,final);
          else writer.call(output,line+'\n',complete);
          check(allowed);
        }finally{inside=false;}
      }));
    });
    tail=write;
    await write;
    check(originalWriter(output,writer)&&!Object.hasOwn(reply,'error'));
  }
  async function accept(frame){
    if(outstanding){
      check(frame.method==='ping' && Object.hasOwn(frame,'id') && frame.id!==outstanding.id);
      await respond(frame);
      return;
    }
    if(frame.method!=='tools/call'||frame.params?.name!=='fleet_pull'){
      await respond(frame);return;
    }
    const token={id:frame.id};
    outstanding=token;
    // Leave the reader available to detect a disconnected caller or a
    // correlated liveness ping. Never run another tool in parallel.
    respond(frame).then(()=>{if(outstanding===token)outstanding=null;},stop);
  }
  const listeners=[[input,'error'],[input,'close'],[input,'end'],[output,'error'],[output,'close']];
  const buffer=Buffer.alloc(65536);
  let length=0;
  try{
    signal?.addEventListener('abort',stop,{once:true});
    for(const [stream,name] of listeners)stream.once(name,stop);
    const it=input[Symbol.asyncIterator]();
    while(!closed){
      check(originalWriter(output,writer));
      const {done,value}=await active(it.next());
      if(done)break;
      check(Buffer.isBuffer(value));
      for(const byte of value){
        check(!closed);
        if(byte!==10){
          check(length<buffer.length);
          buffer[length++]=byte;
          continue;
        }
        const frame=parse(buffer.subarray(0,length));
        length=0;
        await accept(frame);
      }
    }
    check(!closed && length===0 && outstanding===null);
    check(await stop());
    return freeze({state:'closed'});
  }catch{return held;}
  finally{
    await stop();
    signal?.removeEventListener('abort',stop);
    for(const [stream,name] of listeners)stream.off(name,stop);
  }
}

import { openOperator,prepareWatcher } from './built-in-operator.mjs';
function exact(x,names){
  const keys=names.split(' ');
  check(x!==null && typeof x==='object' && Object.getPrototypeOf(x)===Object.prototype &&
    Reflect.ownKeys(x).length===keys.length && keys.every(k=>Object.hasOwn(Object.getOwnPropertyDescriptor(x,k)??{},'value')));
  return x;
}
function deferred(){
  let wake;
  const promise=new Promise(resolve=>{wake=resolve;});
  return {promise,wake};
}

// The sole existing delivery loop parks at disclosure and after each
// confirmed proof. A native request never selects an operation or role.
const connectedOwner=Symbol('private connection owner');
const disclosureChecks=new WeakMap();
export async function enrollPull(profile,station){
  const access=await openOperator(profile,station,station[connectedOwner]);
  const bytes=access.approved(profile);
  const {lanes}=JSON.parse(bytes);
  const expected=sha(bytes);
  check(lanes.length===1 && await access.preflight(lanes)===true);
  const lane=freeze(lanes[0]),slot=access.ports.get(lane.lane);
  const {host,io}=slot;
  const {session,approval,channel}=lane;
  check(pin(session) && lane.selector===null &&
    channel===(profile==='claude-enterprise'?'claude-stdio':'opencode-stdio'));
  const parent=await access.attest(lane);
  check(parent.parent===io.parent && parent.boot===lane.boot && parent.console===lane.console &&
    parent.approval===approval && parent.selector===null);
  const owner=digest(['watch/v1',approval,io.nonce()]);
  const {role,level,queue,policy,config,boot,generation,limit,emptyLimit,budget}=lane;
  const binding=freeze({profile,role,level,lane:lane.lane,queue,owner,policy,session,config,boot,
    generation,limit,emptyLimit,budget});
  const {signal}=host;
  let closed=false,busy=false,serial=0,active=null,proof=null,request=null,phase='pull';
  let answer=null,resume=null,started=false,finished=false;
  function guard(){
    check(!closed && host.signal===signal && signal.aborted===false && access.policyPin(profile)===expected &&
      access.ports.get(lane.lane)===slot && access.current(lane,parent)===true && host.check(lane,owner)===true &&
      !closed && !signal.aborted);
  }
  function stop(){
    closed=true;
    answer?.wake(null);resume?.wake();
    signal.removeEventListener('abort',stop);
  }
  signal.addEventListener('abort',stop,{once:true});
  async function checked(fn){
    guard();
    const result=await fn();
    guard();
    return result;
  }
  const admission=freeze({approval,channel,owner,binding});
  const cfg=await checked(()=>host.bind(admission));
  check(cfg.owner===owner && cfg.refId===lane.refId && cfg.journalRefId===lane.journalRefId &&
    cfg.repositoryId===lane.repositoryId && cfg.approval===approval && cfg.channel===channel);
  const authority=createAuthority(cfg);
  check(await checked(()=>authority.admit(admission)));
  const attached=await checked(()=>host.attach({owner,approval,session}));
  check(attached.session===session && pin(attached.receipt));
  check(await checked(()=>authority.attach({owner,approval,session,receipt:attached.receipt})));
  const stored=createLedger({refId:lane.refId,owner,
    snapshot:()=>checked(()=>authority.snapshot(null)),verify:q=>checked(()=>authority.verify(q)),
    compareAndSet:q=>checked(()=>authority.compareAndSet(q))});
  const snap=await checked(()=>stored.read());
  check(snap.state==='ok' && snap.entries.every(e=>e.lane!==lane.lane || ['ready','complete'].includes(e.stage)));
  async function park(value,next){
    guard();
    check(!!answer && !resume);
    const gate=deferred();
    resume=gate;phase=next;answer.wake(value);
    await gate.promise;
    guard();
  }
  const ledger=freeze({
    read:()=>stored.read(),
    advance:(h,e)=>stored.advance(h,e),
    async reconcile(operation){
      const result=await checked(()=>stored.reconcile(operation));
      if(proof && result.state==='ok' && result.entry.stage===proof.proof.stage){
        const {query,proof:p}=proof;
        check(query.entry.operation===operation && result.entry.owner===owner &&
          result.entry.receipt===p.receipt && result.head!==query.head);
        const original=await checked(()=>authority.reconcile(operation));
        check(original.state==='ok' && original.head===result.head && digest(original.entry)===digest(result.entry));
        const value=proof;
        proof=null;
        if(p.stage==='complete')active=null;
        await park(value,p.stage==='complete'?'pull':'complete');
      }
      return result;
    }
  });
  let grant;
  const consumer=freeze({
    binding(){guard();return binding;},
    storage(q){
      guard();
      check(grant?.step==='claimed' && grant.head===q.head && q.entry.owner===owner &&
        q.entry.stage==='claimed' && grant.entry.operation===q.entry.operation);
      return verifiedGuard(host.storage,approval).admit(q);
    },
    async authorize(q){
      grant=q;
      const decision=await checked(()=>host.permit('authorize',q));
      return {...decision,challenge:q.challenge};
    },
    async wait(q){
      if(!host.takeRefresh(grant)){
        const before=host.now();
        check(await checked(()=>host.quiet(q)));
        check(host.now()-before>=q.ms);
      }
      return {state:'awake',owner,ms:q.ms};
    },
    async extend(q){
      host.takeRefresh(grant);
      return {...q,authenticated:true,approved:await checked(()=>host.extend(q))};
    },
    async deliver(q){
      check(phase==='pull' && !active && request.action==='pull' && q.session===session);
      const prior=await checked(()=>authority.reconcile(q.entry.operation));
      check(prior.state==='ok' && prior.head===q.head && digest(prior.entry)===digest(q.entry));
      check(await checked(()=>authority.consume(q)));
      check(verifiedGuard(host.storage,approval).dispatch(q.entry));
      const task=await checked(()=>host.resolve(q));
      check(verifiedGuard(host.storage,approval).dispatch(q.entry));
      active=q;
      await park(freeze({state:'ready',delivery:q,task}),'pickup');
      return {state:'queued',binding:q.binding};
    },
    async observe(q){
      check(!!active && request.action==='observe' && q.stage===phase && request.stage===phase &&
        q.binding===active.binding && q.binding===request.binding &&
        request.operation===q.entry.operation && request.previous===q.previous);
      const p=await checked(()=>host.evidence(q,null));
      check(request.result===null && (q.stage==='pickup'?p.result===null:pin(p.result)));
      proof=freeze({query:q,proof:p});
      check(await checked(()=>authority.record(proof)));
      return p;
    }
  });
  function end(status){
    finished=true;
    if(!closed && (status.state==='idle'||status.state==='bounded') && !active && phase==='pull')
      answer?.wake(freeze({state:'empty'}));
    else stop();
  }
  async function exchange(raw){
    try{
      const names='action owner serial';
      const action=raw.action;
      const r=freeze({...exact(raw,names+(action==='observe'?' stage operation binding previous result':
        action==='reconcile'?' operation':''))});
      check(r.owner===owner && r.serial===++serial);
      if(action==='disconnect'){stop();return;}
      guard();
      check(!busy);
      busy=true;
      if(action==='check'){
        return freeze({owner,session,approval,authenticated:true,exclusive:true,current:true});
      }
      if(action==='reconcile'){
        check(pin(r.operation));
        return await checked(()=>authority.reconcileNative(r.operation));
      }
      check((phase==='pull' && action==='pull') ||
        (action==='observe' && r.stage===phase && active && r.binding===active.binding &&
        r.operation===active.entry.operation && r.result===null));
      if(finished){check(action==='pull');return freeze({state:'empty'});}
      request=r;
      answer=deferred();
      if(!started){
        started=true;
        runLoop(ledger,consumer,true).then(end,stop);
      }else{
        const release=resume;
        resume=null;
        release.wake();
      }
      const result=await answer.promise;
      guard();
      check(!!result);
      return result;
    }catch{stop();throw Error('held');}
    finally{busy=false;}
  }
  const port=freeze({lane:lane.lane,session,approval,owner,exchange});
  disclosureChecks.set(port,entry=>verifiedGuard(host.storage,approval).dispatch(entry));
  return port;
}

import { invocationSpec, createNativePull } from './native-pull.mjs';
import { nativePlatform, nativeFiles, nativeSession, inspectNativePermit, operatorRecords } from './standalone.mjs';

import { confirmRoute as confirmObservedRoute,nativeMessage,confirmInitial,initialInstruction } from './native-observation.mjs';

const modules=['native-host','native-observation','native-pull','standalone','operator-authority',
  'built-in-operator','authority','claim-ledger','delivery','storage','github-app'].map(x=>x+'.mjs');
const positive=x=>Number.isSafeInteger(x)&&x>0;
function project(raw){
  const value=JSON.parse(raw);
  check(JSON.stringify(value)===raw);
  return value;
}
function uniform(root){
  const lanes=root.version===1?[root]:root.lanes;
  check((root.version===1||root.version===2) && Array.isArray(lanes) && lanes.length>0 && lanes.length<=64);
  const mode=lanes[0].capture;
  check((mode===undefined || mode==='native-v1' || mode==='native-v2') &&
    lanes.every(a=>a.capture===mode && a.profile===lanes[0].profile &&
      a.operator===lanes[0].operator && a.expires===lanes[0].expires &&
      typeof a.lane==='string' && /^[a-z][a-z0-9-]{0,30}$/.test(a.lane)));
  return lanes;
}

// Pin each available original while waiting only for absent inputs. Do not
// treat a withdrawn, malformed or changed observation as a new enrollment.
async function originalWindow(io,root,signal){
  const raw=nativeFiles(io),items=uniform(root),first=items[0],pid=io.pid,parent=io.parent;
  const operator=operatorRecords(first.profile,io.platform,io.fs);
  const seen=new Map();
  let time=io.now(),tick=io.tick(),deadline=tick+first.expires-time;
  function authorized(){
    const t=io.now(),m=io.tick();
    check(raw.current() && digest(root)===sha(raw.text) && operator.approval()===first.operator &&
      pid===io.pid && parent===io.parent && !signal.aborted && positive(t) && t>=time &&
      t>=first.issued && t<first.expires && Number.isSafeInteger(m) && m>=tick && m<deadline);
    time=t;tick=m;
    return true;
  }
  function observe(name,present,load){
    if(!present){check(!seen.has(name));return null;}
    const v=load(),hash=digest(v);
    check(v!==null && (!seen.has(name)||seen.get(name)===hash));
    seen.set(name,hash);return v;
  }
  const get=key=>observe(key,raw.available(key),()=>raw.readEvidence(key));
  let found,original;
  const ready=(requireInitial=false)=>{
    if(root.version===2){
      const grant=get('group');
      check(grant?.policy===sha(raw.text) && grant.authorized===true && grant.paused===false &&
        grant.partitioned===true && grant.operator===first.operator);
    }
    const identity=root.version===2 && !first.capture?get('worker-'+pid):null;
    if(identity)check(identity.policy===sha(raw.text) && identity.authenticated===true &&
      identity.pid===pid && identity.parent===parent && items.some(a=>a.lane===identity.lane));
    let candidate;
    for(const a of items){
      const name=a.lane;
      const principal=get(name+(a.capture?'-host':'-lease'));
      const route=a.capture?null:get(name+'-route');
      if(route!==null){
        check(route.authenticated===true && route.attached===true && route.exclusive===true &&
          route.profile===a.profile && route.console===a.console && route.boot===a.boot);
        if(principal)check(digest(route)===principal.route);
      }
      if(root.version===2 && principal?.worker!==pid && identity?.lane!==name)continue;
      const permit=observe(name+'.permit',raw.hasPermit(name),()=>raw.original(name));
      if(principal){
        check(principal.authenticated===true && principal.operator===a.operator && positive(principal.worker));
        const active=a.capture?principal.lease:principal;
        check(active.approved===true && active.clear===true && active.paused===false);
      }
      const selected=root.version===1 || (a.capture?principal?.worker===pid:identity?.lane===name);
      if(!selected)continue;
      check(!candidate);
      if(principal){
        check(principal.worker===pid && principal.parent===parent);
        if(a.capture)check(typeof principal.pending==='boolean' && principal.original===true &&
          principal.independent===true && principal.attached===true && principal.console===a.console);
        else check(pin(principal.route) && (principal.first===null || pin(principal.first)));
      }
      // Existing first-message evidence can arrive independently of the
      // lease or route. Absence cannot be interpreted as permission to send.
      let waiting=!a.capture && !route;
      if(a.profile==='opencode-go'){
        const sdk=a.capture==='native-v2';
        const k=name+(sdk?'-message':a.capture?'-user':'-first');
        const pending=principal && (a.capture?principal.pending:principal.first===null);
        const initial=observe(k,raw.available(k),()=>({value:raw.readEvidence(k)}));
        if(initial){
          const v=initial.value;
          if(v===null)check(!a.capture && (!principal || pending));
          else{
            check(!pending);
            if(sdk){
              exact(v,'sessionID messageID service registration authenticated original');
              check(identifier(v.sessionID) && identifier(v.messageID) && pin(v.service) &&
                pin(v.registration) && v.authenticated===true && v.original===true);
              if(principal)check(v.sessionID===principal.nativeId && v.service===principal.service &&
                v.registration===principal.registration);
            }else{
              check(confirmInitial({profile:a.profile},v,a.prompt));
              if(!a.capture && principal)check(digest(v)===principal.first);
            }
          }
        }else if(!pending || !a.capture)waiting=true;
      }
      if(!permit || !principal)continue;
      check(permit.operation===a.operation && permit.boot===a.boot && permit.console===a.console &&
        permit.receipt===principal.receipt && permit.session===principal.session && permit.expires>time);
      if(a.capture && (a.capture==='native-v1'||a.profile==='claude-enterprise') && !get(name+'-session'))continue;
      if(requireInitial && waiting)continue;
      candidate={name,permit};
    }
    if(!candidate)return false;
    found=candidate.name;original=candidate.permit;
    return true;
  };
  await untilPresent(io,signal,first.expires,authorized,ready);
  // A native client may publish the original reference only after it has
  // received initialize. Keep the same pins on both sides of that handshake.
  return {laneName:found,session:original.session,recheck:()=>authorized() && ready(),
    complete:()=>untilPresent(io,signal,first.expires,authorized,()=>ready(true))};
}

function roster(records,io,selected,index){
  const root=project(records.text);
  uniform(root);
  if(root.version===1)return {item:root,count:1,slot:0,verify:()=>true};
  exact(root,'version capacity budget lanes');
  const {lanes,capacity,budget}=root;
  check(root.version===2 && positive(capacity) && positive(budget) && Array.isArray(lanes) &&
    lanes.length>0 && lanes.length<=capacity && capacity<=(lanes[0].profile==='opencode-go'?3:64));
  const first=lanes[0];
  for(const a of lanes){
    for(const key of ['profile','operator','policy','boot','node','channel','prompt','server','expires'])
      check(a[key]===first[key]);
    check(digest(a.members)===digest(first.members));
  }
  for(const key of ['lane','operation','console'])check(new Set(lanes.map(a=>a[key])).size===lanes.length);
  const grant=()=>records.readEvidence('group');
  const shared=exact(grant(),'policy operator authorized partitioned paused expires');
  check(shared.policy===sha(records.text) && shared.operator===first.operator && shared.authorized===true &&
    shared.partitioned===true && shared.paused===false && shared.expires===first.expires);
  const worker=()=>records.readEvidence('worker-'+io.pid);
  let link;
  if(selected===null){
    link=exact(worker(),'policy parent pid lane route authenticated');
    check(link.policy===shared.policy && link.parent===io.parent && link.pid===io.pid &&
      link.authenticated===true && pin(link.route));
    index=lanes.findIndex(x=>x.lane===link.lane);
  }
  // Multi-lane admission requires independently attached distinct incarnations.
  // Never infer independent custody from a label or a shared service PID.
  function attachments(){
    const routes=lanes.map(a=>{
      check(/^[a-z][a-z0-9-]{0,30}$/.test(a.lane) && !['b','g'].includes(a.lane));
      const r=records.readEvidence(a.lane+'-route');
      check(r.profile===a.profile && r.boot===a.boot && r.console===a.console &&
        r.authenticated===true && r.exclusive===true && r.attached===true &&
        typeof r.nativeId==='string' && /^[a-zA-Z0-9_-]{1,160}$/.test(r.nativeId));
      for(const field of ['registration','session','receipt','instance'])check(pin(r[field]));
      return r;
    });
    for(const field of ['registration','session','receipt','instance','nativeId'])
      check(new Set(routes.map(r=>r[field])).size===routes.length);
    const policy=project(operatorRecords(first.profile,io.platform,io.fs).bytes());
    check(digest(policy)===shared.operator);
    const leases=routes.map((r,i)=>{
      const a=lanes[i],lease=records.readEvidence(a.lane+'-lease');
      const row=policy.lanes[i].lane;
      check(digest(lease.github)===digest(policy.github));
      check(row.lane===a.lane && lease.version===1 && lease.operator===shared.operator &&
        lease.approval===row.approval && lease.channel===a.channel &&
        lease.registration===r.registration && lease.session===r.session && lease.receipt===r.receipt &&
        lease.console===a.console && lease.parent===r.parent && lease.boot===a.boot &&
        lease.created===r.created && lease.expires===a.expires && lease.route===digest(r) &&
        pin(lease.custody) && positive(lease.worker) && lease.fallback===false && lease.paused===false);
      for(const field of ['exclusive','priorClear','legacyFenced','authenticated','historyVerified',
        'approved','reviewed','supported','included','quota','capacity','clear'])check(lease[field]===true);
      const peer=exact(records.readEvidence('worker-'+lease.worker),'policy parent pid lane route authenticated');
      check(peer.pid===lease.worker && peer.parent===lease.parent && peer.lane===a.lane &&
        peer.authenticated===true && peer.route===lease.route && peer.policy===shared.policy);
      return lease;
    });
    for(const field of ['worker','custody'])check(new Set(leases.map(l=>l[field])).size===leases.length);
    check(digest(routes[index])===link.route && leases[index].worker===link.pid);
    return digest([routes,leases]);
  }
  const peers=link?attachments():null;
  const item=lanes[index];
  check(!!item);
  function verify(){
    check(digest(grant())===digest(shared) && records.current());
    if(link)check(attachments()===peers && digest(worker())===digest(link) && link.parent===io.parent &&
      link.route===digest(records.readEvidence(item.lane+'-route')));
    return true;
  }
  verify();
  return {item,slot:index,count:lanes.length,capacity,budget,verify};
}
function validateLane({lane,standing}){
  exact(lane,'profile role level lane queue policy config boot generation limit emptyLimit budget approval channel selector session location console fds refId journalRefId repositoryId');
  exact(standing,'profile role level lane queue policy config boot generation limit emptyLimit budget issued expires capability scope repository capacity cost channel');
  const ids=[lane.refId,lane.journalRefId,lane.repositoryId];
  check(ids.every(x=>typeof x==='string' && /^[A-Za-z0-9_+-]{8,240}={0,2}$/.test(x)) &&
    new Set(ids).size===ids.length);
  const keys=[lane.queue,lane.policy,lane.config,lane.boot,lane.approval,lane.console];
  if(lane.session!==null)keys.push(lane.session);
  check(keys.every(pin) && new Set(keys).size===keys.length);
  check(['L1','L2','L3'].includes(lane.level) && typeof lane.role==='string' &&
    /^[a-z][a-z0-9-]{0,30}$/.test(lane.role));
}
function partitions(rows,group){
  const lanes=rows.map(x=>x.lane);
  const unique=list=>check(new Set(list).size===list.length);
  for(const field of ['lane','approval','queue','console'])unique(lanes.map(l=>l[field]));
  unique(lanes.flatMap(l=>[l.refId,l.journalRefId]));
  unique(lanes.map(l=>l.session).filter(x=>x!==null));
  unique(lanes.flatMap(l=>l.fds));
  let total=0;
  for(const {lane:l,standing:s} of rows){
    check(Array.isArray(l.fds) && l.fds.length===3 &&
      (l.fds.join(',')==='0,1,2' && l.fds.every((v,i)=>v===i) ||
        l.fds.every(fd=>Number.isSafeInteger(fd)&&fd>=3&&fd<=255)));
    check(positive(l.budget) && positive(s.capacity) && s.capacity>=group.count);
    total+=l.budget;
  }
  check(Number.isSafeInteger(total) && total<=group.budget);
}
// Read only the protected, scope-limited observations. These in-memory
// projections grant no permissions and cannot replace the independent source.
function captureView(io){
  const files=nativeFiles(io),root=project(files.text);
  const items=root.version===1?[root]:root.lanes;
  if(!items.some(x=>Object.hasOwn(x,'capture')))return files;
  check(items.length>0 && items.length<=64 && items.every(a=>['native-v1','native-v2'].includes(a.capture) &&
    typeof a.lane==='string' && /^[a-z][a-z0-9-]{0,30}$/.test(a.lane)));
  const read=k=>files.readEvidence(k),has=k=>files.available(k);
  const remote=a=>a.capture==='native-v2' && a.profile==='opencode-go';
  function host(a){
    return captureOwner(read(a.lane+'-host'),a);
  }
  function enrollment(a){
    const h=host(a),p=files.original(a.lane),go=a.profile==='opencode-go';
    const raw=remote(a)?{id:h.nativeId,projectID:h.projectID,locationPin:h.locationPin}:read(a.lane+'-session');
    check(p.policy===a.policy && p.operation===a.operation && p.boot===a.boot &&
      p.console===a.console && p.session===h.session && p.receipt===h.receipt &&
      p.native.config===a.config && p.attached===true);
    if(go){
      exact(raw,'id projectID locationPin');
      check(raw.id===h.nativeId && pin(raw.locationPin) && pin(h.modelPin));
    }else{
      exact(raw,'hook_event_name session_id');
      check(raw.hook_event_name==='SessionStart' && raw.session_id===h.nativeId &&
        h.agent===null && h.modelPin===null && !h.pending);
    }
    const route={profile:a.profile,registration:h.registration,session:p.session,receipt:p.receipt,
      boot:p.boot,console:p.console,created:p.created,client:p.pid,parent:h.parent,service:h.service,
      nativeId:h.nativeId,instance:h.instance,authenticated:h.authenticated,exclusive:h.lease.exclusive,
      attached:h.attached,origin:go?{id:raw.id,projectID:raw.projectID,locationPin:raw.locationPin,
        agent:h.agent,modelPin:h.modelPin}:null};
    check(confirmObservedRoute(route,a.profile,h.registration,p,h.parent));
    return {h,route};
  }
  function initial(a){
    const user=exact(read(a.lane+'-user'),'type id text time');
    check(positive(user.time) && confirmInitial({profile:a.profile},user,a.prompt));
    return user;
  }
  function worker(pid){
    const matches=items.filter(a=>has(a.lane+'-host') && host(a).worker===pid);
    check(matches.length===1);
    const a=matches[0],{h,route}=enrollment(a);
    return {policy:sha(files.text),parent:h.parent,pid,lane:a.lane,route:digest(route),authenticated:h.authenticated};
  }
  function readEvidence(key){
    const match=/^worker-([1-9][0-9]*)$/.exec(key);
    if(match)return worker(Number(match[1]));
    const a=items.find(a=>['route','first','confirmed','lease'].some(k=>key===a.lane+'-'+k));
    if(!a)return read(key);
    const {h,route}=enrollment(a);
    if(key===a.lane+'-route')return route;
    const user=a.profile==='claude-enterprise'||h.pending||remote(a)?null:initial(a);
    if(key===a.lane+'-first')return user;
    if(key===a.lane+'-confirmed'){
      check(h.pending);
      return {route:digest(route),reservation:digest(read(a.lane+'-instruction')),
        authenticated:h.authenticated,original:h.original,user:initial(a)};
    }
    exact(h.lease,captureFields);
    return {worker:h.worker,route:digest(route),first:remote(a)?h.first:h.pending?null:digest(user),version:1,
      operator:h.operator,approval:h.approval,channel:a.channel,registration:h.registration,session:h.session,
      receipt:h.receipt,parent:h.parent,created:route.created,boot:route.boot,console:route.console,
      source:a.profile==='opencode-go'?'opencode-session':'claude-session',...h.lease};
  }
  function available(key){
    for(const a of items){
      const prefix=a.lane+'-';
      if(key===prefix+'confirmed')return has(prefix+(remote(a)?'message':'user'));
      if(key===prefix+'route'||key===prefix+'lease'){
        if(!has(prefix+'host'))return false;
        if(remote(a))return files.hasPermit(a.lane);
        if(!has(prefix+'session'))return false;
        return key===prefix+'route'||a.profile==='claude-enterprise'||host(a).pending||has(prefix+'user');
      }
    }
    if(/^worker-[0-9]+$/.test(key))return items.some(a=>has(a.lane+'-host') && 'worker-'+host(a).worker===key);
    return has(key);
  }
  return freeze({...files,readEvidence,available});
}

// The native event supplies correlation only. Success comes exclusively
// from the independent retained outcome for this exact task and claim.
function fromOutcome(fact,route,native,q,message,lane,original){
  const o=exact(fact,'sessionID toolID initial service observation owner operation task binding stage previous durable independent authenticated receipt result');
  const toolID=route.profile==='opencode-go'?native.assistant.content[0].id:native.tool_use_id;
  const go=route.profile==='opencode-go';
  check(o.service===route.service && o.initial===(go?native.initial:null) &&
    o.observation===digest(go?native.assistant:native));
  check(o.sessionID===route.nativeId && o.toolID===toolID && o.authenticated===true &&
    o.independent===true && o.durable===true && o.stage===q.stage && o.binding===q.binding &&
    o.operation===q.entry.operation && o.task===q.entry.task && o.owner===q.entry.owner && o.previous===q.previous);
  return {owner:o.owner,session:original.session,client:lane.config,operation:o.operation,task:o.task,
    binding:o.binding,previous:o.previous,stage:o.stage,message,authenticated:o.authenticated,
    independent:o.independent,durable:o.durable,receipt:o.receipt,result:o.result};
}

export const supervisedInvocation=Symbol("supervised invocation");
// Shared policy checks only. No session, reservation, provider or delivery.
function policyInputs(io,selected,records,group,preview=false){
  const a=exact(group.item,
    'version profile lane channel role level policy boot console operation config issued expires authorized authenticated protected legacyFenced exclusive included quota fallback paused capacity reviewed nativeEvidence independent scope operator node members server prompt'+(Object.hasOwn(group.item,'capture')?' capture':''));
  if(Object.hasOwn(a,'capture'))check(['native-v1','native-v2'].includes(a.capture));
  const profile=a.profile,claude=profile==='claude-enterprise';
  check(a.version===1 && (claude||profile==='opencode-go') && (selected===null || profile===selected) &&
    a.channel===(claude?'claude-stdio':'opencode-stdio') && a.fallback===false && a.paused===false &&
    /^[a-z][a-z0-9-]{0,30}$/.test(a.lane) && !['b','g'].includes(a.lane));
  for(const key of ['authorized','authenticated','protected','legacyFenced','exclusive','included',
    'quota','capacity','reviewed','nativeEvidence','independent'])check(a[key]);
  for(const key of ['node','prompt','server','policy','boot','console','operation','config','scope','operator'])check(pin(a[key]));
  exact(a.members,modules.join(' '));
  const command=[io.node,records.entry];
  const shared=preview?null:io[supervisedInvocation];
  if(shared)check(group.count===1&&shared.profile===profile&&Object.isFrozen(shared));
  // Only the fixed server descriptor and prompt are used in a preview.
  // Never create a session identity or pass these preview arguments to a client.
  const sessionId=shared?shared.sessionId:claude?
    (preview?'00000000-0000-4000-8000-000000000000':randomUUID()):null;
  const spec=invocationSpec(profile,{sessionId,command});
  if(shared)check(shared.argv===digest(spec.argv));
  check(digest(spec.server)===a.server && sha(spec.prompt)===a.prompt);
  const files=operatorRecords(profile,io.platform,io.fs);
  const bytes=files.bytes();
  check(files.approval()===a.operator && sha(bytes)===a.operator);
  const manifest=exact(project(bytes),'version profile lanes github');
  check(manifest.version===1 && manifest.profile===profile && manifest.lanes.length===group.count);
  for(const row of manifest.lanes){validateLane(row);installationPin(manifest.github,row.lane);}
  if(group.budget)partitions(manifest.lanes,group);
  const {lane,standing}=exact(manifest.lanes[group.slot],'lane standing');
  for(const k of ['profile','role','level','lane','policy','config','boot','channel'])
    check(lane[k]===a[k] && standing[k]===a[k]);
  check(lane.console===a.console && lane.location==='system' && lane.selector===null &&
    (group.budget!==undefined || digest(lane.fds)===digest([0,1,2])) && standing.scope===a.scope && pin(lane.approval) &&
    ['review','propose'].includes(standing.capability) && positive(standing.repository));
  for(const k of ['queue','generation','budget','limit','emptyLimit'])check(lane[k]===standing[k]);
  check(pin(lane.queue) && positive(standing.budget) && positive(standing.limit) && standing.limit<=64 &&
    positive(standing.emptyLimit) && standing.emptyLimit<=8 && positive(standing.generation) &&
    positive(standing.capacity) && standing.capacity<=(claude?64:3) &&
    positive(standing.cost) && standing.cost<=standing.budget);
  check([a.issued,a.expires,standing.issued,standing.expires].every(positive) &&
    a.issued>=standing.issued && a.expires<=standing.expires);
  return {a,files,bytes,manifest,lane,standing,sessionId};
}

function startupConsent(records,a,lane,parent){
  const consent=records.readEvidence(a.lane+'-startup');
  exact(consent,'profile approval channel operator nativeConfig server prompt executable authorized automatic authenticated parent expires');
  check(consent.profile===a.profile && consent.approval===lane.approval &&
    consent.channel===a.channel && consent.operator===a.operator && consent.nativeConfig===a.config &&
    consent.server===a.server && consent.prompt===a.prompt && consent.executable===a.node &&
    consent.authorized===true && consent.automatic===true && consent.authenticated===true &&
    consent.parent===parent && consent.expires===a.expires);
  return consent;
}

// Admission and the worker must agree on every field affecting custody,
// included capacity and request metering. A capture has no caller-selected
// source. Its profile determines the source in the projected lease.
const leaseFacts='exclusive priorClear legacyFenced authenticated historyVerified approved reviewed supported included fallback quota capacity paused clear goActive predecessor expires github limits';
const projectedFields='worker route first version operator approval channel registration session receipt parent created boot console custody source '+leaseFacts;
const captureFields='custody '+leaseFacts;
function attachmentLease(lease,a,manifest,captured=false){
  exact(lease,captured?captureFields:projectedFields);
  if(!captured){
    check(lease.source===(a.profile==='claude-enterprise'?'claude-session':'opencode-session') &&
      (pin(lease.first)||(a.profile==='opencode-go'&&lease.first===null)));
  }
  check(pin(lease.custody) && lease.expires===a.expires && lease.fallback===false && lease.paused===false &&
    Number.isSafeInteger(lease.goActive)&&lease.goActive>=0&&lease.goActive<(a.profile==='opencode-go'?3:4) &&
    (lease.predecessor===null||pin(lease.predecessor)));
  for(const k of ['exclusive','priorClear','legacyFenced','authenticated','historyVerified','approved',
    'reviewed','supported','included','quota','capacity','clear'])check(lease[k]);
  const {limit,writes,points,floor}=exact(lease.limits,'limit writes points floor');
  check([limit,writes,points,floor].every(positive)&&writes<=limit);
  check(digest(lease.github)===digest(manifest.github));
  return freeze({limit,writes,points,floor});
}

function captureOwner(h,a){
  const remote=a.capture==='native-v2'&&a.profile==='opencode-go';
  exact(h,'operator approval worker parent instance service registration session receipt console authenticated independent attached original nativeId agent modelPin pending lease'+(remote?' projectID locationPin first':''));
  check(h.operator===a.operator && h.console===a.console && pin(h.approval) &&
    h.authenticated===true && h.independent===true && h.attached===true && h.original===true &&
    positive(h.worker) && positive(h.parent) && h.worker!==h.parent && pin(h.instance) &&
    pin(h.registration) && typeof h.pending==='boolean');
  if(remote)check(h.pending?h.first===null:pin(h.first));
  return h;
}

// Arrival of a route can lag behind its permit. Once observed, neither
// the route nor its independent owner may disappear or change in enrollment.
function enrollmentAttachment(records,input,ticket,permit,prior,count){
  const {a,lane,manifest}=input;
  const read=(suffix,last)=>{
    const key=a.lane+suffix;
    const value=records.available(key)?records.readEvidence(key):null;
    if(last)check(value!==null && digest(value)===last);
    return value;
  };
  const route=read('-route',prior?.route);
  const owner=read(a.capture?'-host':'-lease',prior?.owner);
  if(route){
    check(confirmObservedRoute(route,a.profile,permit.registration,
      {...permit,operation:a.operation,boot:a.boot,console:a.console},route.parent));
    if(count===1)check(route.parent===ticket.parent);
  }
  check(owner!==null);
  check(owner.authenticated===true && owner.approval===lane.approval &&
    owner.operator===a.operator && owner.session===permit.session &&
    owner.receipt===permit.receipt && owner.console===a.console &&
    owner.registration===permit.registration && positive(owner.worker) && positive(owner.parent));
  if(count===1||owner.worker===ticket.pid)
    check(owner.worker===ticket.pid && owner.parent===ticket.parent);
  if(route)check(route.parent===owner.parent);
  if(a.capture){
    captureOwner(owner,a);
    if(route)check(route.nativeId===owner.nativeId && route.instance===owner.instance);
  }else{
    check(owner.version===1 && owner.channel===a.channel && owner.boot===a.boot &&
      owner.created===permit.created && pin(owner.route) && (!route||owner.route===digest(route)));
  }
  attachmentLease(a.capture?owner.lease:owner,a,manifest,!!a.capture);
  return freeze({...permit,route:route&&digest(route),owner:digest(owner),
    worker:owner.worker,custody:(a.capture?owner.lease:owner).custody});
}

// Check every lane before protected enrollment. Dynamic attachment evidence
// still belongs to the original bounded readiness and custody checks.
export function checkEnrollmentPolicy(profile,io,records,ticket,bytes,previous){
  const permits=[],used=new Set();
  check(ticket.mode==='startup'||ticket.mode==='attached');
  const first=roster(records,io,profile,0);
  // A supervised startup carries exactly one restricted invocation.
  if(ticket.mode==='startup')check(first.count===1);
  for(let i=0;i<first.count;i++){
    const group=i===0?first:roster(records,io,profile,i);
    const input=policyInputs(io,profile,records,group,true);
    const {a,lane}=input;
    check(input.bytes===bytes && a.issued<=ticket.expires && ticket.expires<=a.expires);
    if(ticket.mode==='startup')startupConsent(records,a,lane,ticket.parent);
    const permit=inspectNativePermit(io,a,lane.session,ticket,previous?.[i]);
    if(permit.session!==null){
      for(const identity of [permit.session,permit.receipt,permit.registration,permit.pid]){
        check(!used.has(identity));
        used.add(identity);
      }
    }
    permits.push(ticket.mode==='attached'?
      enrollmentAttachment(records,input,ticket,permit,previous?.[i],first.count):permit);
    // roster() requires identical package pins for all group members.
    if(i===0)records.verify(a.node,a.members);
    check(group.verify());
  }
  if(ticket.mode==='attached'){
    for(const field of ['worker','custody']){
      const ids=permits.map(p=>p[field]).filter(Boolean);
      check(new Set(ids).size===ids.length);
      if(field==='worker'&&ids.length===permits.length)check(ids.includes(ticket.pid));
    }
  }
  return Object.freeze(permits);
}

function authorized(io,selected,index=0){
  const records=selected===null?captureView(io):nativeFiles(io);
  const group=roster(records,io,selected,index);
  const {a,files,bytes,manifest,lane,standing,sessionId}=policyInputs(io,selected,records,group);
  let t=0,elapsed=0;
  function current(){
    check(group.verify() && records.current() && files.bytes()===bytes && files.approval()===a.operator);
    const tick=io.tick(),now=io.now();
    check(positive(now) && now>=t && now>=a.issued && now<a.expires &&
      Number.isSafeInteger(tick) && tick>=0 && (!t||tick<elapsed));
    if(!t)elapsed=tick+a.expires-now;
    check(positive(elapsed));t=now;
    return true;
  }
  current();
  records.verify(a.node,a.members);
  const session=nativeSession(io,a,lane.fds,lane.session);
  return {a,session,records,current,sessionId,manifest,lane,standing,count:group.count,deadline:elapsed};
}
// Only the enrolled operator receives this factory. The native IO and MCP
// frames never carry the installation. Each invocation pins the original
// operator slot and the live clock, including through the last send guard.
function operatorBinding(operator,io){
  const first=Object.getOwnPropertyDescriptor(operator,'githubApp');
  check(first?.enumerable===true && Object.hasOwn(first,'value'));
  const app=first.value,now=io.now;
  function verify(){
    const slot=Object.getOwnPropertyDescriptor(operator,'githubApp');
    check(slot?.enumerable===true && Object.hasOwn(slot,'value') && slot.value===app &&
      Reflect.ownKeys(operator).length===1 && !('graphql' in operator) &&
      !('githubApp' in io) && !('graphql' in io) && io.now===now && typeof now==='function');
    return true;
  }
  verify();
  return freeze({get githubApp(){verify();return app;},get now(){verify();return now;}});
}

// The operator never inherits a local process-start default. Require a
// separate already authorized worker launch capability for every opening.
const launchPeer=Symbol('startup peer');
function workerPlatform(io,profile,authority,selection){
  check(io!==null&&typeof io==='object'&&typeof selection==='function');
  const binding=selection();
  const {attest,open}=exact(binding,'attest open');
  check(typeof attest==='function'&&typeof open==='function'&&open!==io.spawn);
  const {pid,parent,now,tick}=io,peer=io[launchPeer];
  const target=freeze({profile,pid,parent});
  let seal,prior=0,priorTick=0,expires=Infinity,deadline=Infinity,origin;
  function verify(limit=Infinity,monotonic=Infinity){
    check(selection()===binding&&binding.attest===attest&&binding.open===open&&open!==io.spawn&&
      io.pid===pid&&io.parent===parent&&io.now===now&&positive(pid)&&positive(parent));
    const a=exact(attest.call(binding,target),
      'profile pid parent operator worker incarnation authenticated exclusive isolated restricted inherited issued expires');
    check(a.profile===profile&&a.pid===pid&&a.parent===parent&&pin(a.operator)&&pin(a.worker)&&
      pin(a.incarnation)&&new Set([a.operator,a.worker,a.incarnation]).size===3&&
      a.authenticated===true&&a.exclusive===true&&a.isolated===true&&a.restricted===true&&
      a.inherited===false&&positive(a.issued)&&positive(a.expires));
    const enrollment=authority?authority(a):Number.MAX_SAFE_INTEGER;
    check(positive(enrollment)&&io.tick===tick&&io[launchPeer]===peer);
    if(peer)check(peer.valid()&&positive(peer.expires));
    const current=digest(a);
    seal??=current;
    const m=tick.call(io),t=now.call(io);
    origin??={t,m};
    expires=Math.min(expires,a.expires,limit,enrollment,peer?.expires??Infinity);
    deadline=Math.min(deadline,monotonic,origin.m+(expires-origin.t),m+(expires-t));
    check(positive(expires)&&positive(deadline)&&Number.isSafeInteger(m)&&m>=priorTick&&m<deadline&&
      seal===current&&positive(t)&&t>=prior&&a.issued<=t&&t<expires&&
      selection()===binding&&binding.attest===attest&&binding.open===open&&io.now===now);
    prior=t;priorTick=m;
    return true;
  }
  verify();
  const proxy=Object.create(io);
  Object.defineProperty(proxy,'spawn',{value:(image,args,options,confirmOriginal)=>{
    let used=false,available=true;
    const guard=()=>{
      check(available&&!used);
      used=true;
      // Only numeric comparisons follow the shared final clock sample.
      const last=confirmOriginal(verify);
      check(last.now>=prior&&last.tick>=priorTick&&last.now<expires&&last.tick<deadline);
      return true;
    };
    verify();
    try{
      const started=open.call(binding,image,args,options,guard);
      check(used);
      return started;
    }finally{available=false;}
  }});
  return {io:proxy,verify};
}

export function openNativeOperator(profile,operator,launchHost,authority){
  const original=launchHost?.workerLaunch;
  const attest=original?.attest,open=original?.open;
  const selection=()=>{
    check(!!original&&launchHost.workerLaunch===original&&original.attest===attest&&original.open===open);
    return original;
  };
  const refuse=async()=>held;
  try{
    check(profile==='claude-enterprise'||profile==='opencode-go');
    const {githubApp}=exact(operator,'githubApp');
    const {inspect,view,commit}=exact(githubApp,'inspect view commit');
    function binding(io){
      check(operator.githubApp===githubApp && githubApp.inspect===inspect &&
        githubApp.view===view && githubApp.commit===commit);
      return operatorBinding(operator,io);
    }
    return freeze({
      async startup(io){
        try{
          const source=binding(io);
          const worker=workerPlatform(io,profile,authority,selection);
          return await startBound([profile],worker.io,source,worker.verify);
        }catch{return held;}
      },
      async attached(io=nativePlatform(),input=process.stdin,output=process.stdout){
        try{
          check(input?.isTTY!==true&&output?.isTTY!==true);
          const writer=output.write;
          check(typeof writer==='function');
          return await connected(io,input,output,binding(io),profile,writer);
        }catch{return held;}
      }
    });
  }catch{return freeze({startup:refuse,attached:refuse});}
}

export async function bootstrapNative(argv,io,operator,launchHost){
  if(!Array.isArray(argv)||argv.length!==1)return held;
  return openNativeOperator(argv[0],operator,launchHost).startup(io);
}
async function startBound(argv,io,operator,verifyWorker){
  try{
    check(Array.isArray(argv)&&argv.length===1&&['claude-enterprise','opencode-go'].includes(argv[0]));
    const plans=[];
    const first=authorized(io,argv[0]);
    const baseline=first.records.text;
    const access=bindInstallation(first.manifest.github,first.lane,operator);
    for(let i=0;i<first.count;i++){
      const plan=i===0?first:authorized(io,argv[0],i);
      const {a,session,lane,records}=plan;
      check(records.text===baseline);
      const consent=startupConsent(records,a,lane,io.parent);
      const verify=()=>{
        records.verify(a.node,a.members);
        check(plan.current() && access.current());
        const app=operator.githubApp.inspect();
        check(positive(app.expires)&&io.parent===consent.parent &&
          digest(records.readEvidence(a.lane+'-startup'))===digest(consent));
        return verifyWorker(Math.min(consent.expires,app.expires),plan.deadline);
      };
      session.preflight();
      plans.push({...plan,verify});
    }
    const current=()=>plans.every(p=>p.verify());
    const results=[];
    // Only pre-existing distinct interactive descriptors. A partial launch
    // remains reserved and stops further openings on any withdrawal.
    for(const {session,sessionId,lane} of plans){
      check(current());
      const {state}=await session.start(sessionId,current);
      check(current() && ['requested','skipped'].includes(state));
      results.push(freeze({lane:lane.lane,state}));
    }
    if(results.length===1)return freeze({state:results[0].state});
    return freeze({state:results.some(x=>x.state==='requested')?'requested':'skipped',lanes:freeze(results)});
  }catch{return held;}
}

// Protected per-incarnation data only. The launcher cannot issue a grant,
// turn a hook invocation into success, or write its own receipt evidence.
// Missing data may arrive on the enrolled connection. Only absence can wait.
// A replacement, a closed transport or an expired window ends reconciliation.
async function untilPresent(io,signal,expires,current,present){
  for(let turn=0;turn<=8;turn++){
    check(!signal.aborted && current());
    if(present()){check(current() && !signal.aborted);return;}
    const ms=Math.min(25*2**turn,400),before=io.tick();
    check(turn<8 && io.now()+ms<expires);
    const cell=new Int32Array(new SharedArrayBuffer(4));
    const cancel=()=>{Atomics.store(cell,0,1);Atomics.notify(cell,0);};
    signal.addEventListener('abort',cancel,{once:true});
    try{
      check(!signal.aborted);
      const waiting=(io.waitAsync??Atomics.waitAsync)(cell,0,0,ms);
      check(waiting.async===true && await waiting.value==='timed-out' && io.tick()-before>=ms);
    }finally{signal.removeEventListener('abort',cancel);}
  }
}
export async function nativePort(io,operator){
  return preparePort(io,{current:()=>true,abort:new AbortController()},operatorBinding(operator,io));
}
// Promise SDK 2.7.0. Read only the original session and individually
// authorized message IDs. Reject wrappers, partial replies and extra blocks.
function identifier(x){return typeof x==='string' && /^[A-Za-z0-9_-]{1,160}$/.test(x);}
async function exactReader(io,records,a,lane,route,current,quota){
  const prefix=lane.lane+'-';
  const config=exact(records.readEvidence(prefix+'sdk'),
    'client service package endpoint route incarnation registration approval authorized authenticated closureVerified localOnly retries redirect expires');
  check([config.client,config.service,config.package,config.endpoint].every(pin) &&
    config.route===digest(route) && config.incarnation===route.service &&
    config.registration===route.registration && config.approval===lane.approval &&
    config.authorized===true && config.authenticated===true && config.closureVerified===true &&
    config.localOnly===true && config.retries===false && config.redirect===false && config.expires===a.expires);
  const acquire=io.sdk;
  const sessionID=route.nativeId;
  let reference=null,created;
  function data(record,key){
    const field=Object.getOwnPropertyDescriptor(record,key);
    check(field?.enumerable===true && Object.hasOwn(field,'value'));
    return field.value;
  }
  function modelIdentity(value){
    const variant=Object.hasOwn(value,'variant');
    exact(value,variant?'id providerID variant':'id providerID');
    const model={id:data(value,'id'),providerID:data(value,'providerID')};
    if(variant)model.variant=data(value,'variant');
    check(Object.values(model).every(x=>typeof x==='string' && x.length>0) &&
      digest(model)===route.origin.modelPin);
    return model;
  }
  function verify(){
    check(acquire===io.sdk && current() && digest(records.readEvidence(prefix+'sdk'))===digest(config));
    if(reference)check(digest(records.readEvidence(prefix+'message'))===reference);
    quota();
    return current();
  }
  check(typeof acquire==='function' && verify());
  const {Service,OpenCode}=await acquire(freeze(config));
  check(verify());
  const endpoint=await Service.discover();
  check(verify());
  const url=endpoint.url;
  check(typeof url==='string' && /^https?:\/\/(?:127\.0\.0\.1|\[::1\]):[1-9][0-9]{0,4}\/?$/.test(url) &&
    sha(url)===config.endpoint && new URL(url).port!=='' && endpoint.url===url);
  const client=OpenCode.make({baseUrl:url,headers:Service.headers(endpoint)});
  const api=client.session,get=api.get,messages=api.message,read=messages.get;
  function valid(){
    return client.session===api && api.get===get && api.message===messages && messages.get===read &&
      endpoint.url===url && verify();
  }
  async function original(){
    check(valid());
    const info=await get.call(api,{sessionID});
    check(valid() && info!==null && typeof info==='object' &&
      Object.getPrototypeOf(info)===Object.prototype && data(info,'id')===sessionID &&
      data(info,'projectID')===route.origin.projectID);
    const location=data(info,'location'),stamp=data(data(info,'time'),'created');
    check(location!=null && digest(location)===route.origin.locationPin && positive(stamp));
    // The independently approved route remains mandatory even when the SDK
    // omits optional metadata. Any present field must agree with that route.
    if('agent' in info)check(data(info,'agent')===route.origin.agent);
    if('model' in info)modelIdentity(data(info,'model'));
    if(created===undefined)created=stamp;
    check(stamp===created && valid());
  }
  await original();
  async function message(messageID){
    check(identifier(messageID) && valid());
    const row=await read.call(messages,{sessionID,messageID});
    check(valid() && row.id===messageID && positive(row.time?.created));
    return row;
  }
  async function initial(){
    const ref=exact(records.readEvidence(prefix+'message'),'sessionID messageID service registration authenticated original');
    check(ref.sessionID===sessionID && ref.service===route.service && ref.registration===route.registration &&
      ref.authenticated===true && ref.original===true);
    reference=digest(ref);
    const v=await message(ref.messageID);
    const user=freeze({type:v.type,id:v.id,text:v.text,time:v.time.created});
    check(confirmInitial(route,user,a.prompt));
    return user;
  }
  async function tool(q,user,fact){
    const {messageID,...outcome}=fact;
    const source=exact(outcome,'sessionID toolID initial service observation owner operation task binding stage previous durable independent authenticated receipt result');
    check(source.authenticated===true && source.independent===true && source.durable===true &&
      source.service===route.service && source.sessionID===sessionID && source.initial===user.id &&
      source.owner===q.entry.owner && source.task===q.entry.task && source.operation===q.entry.operation &&
      source.previous===q.previous && source.stage===q.stage && source.binding===q.binding &&
      identifier(messageID) && messageID!==user.id && identifier(source.toolID) && pin(source.observation));
    await original();
    const m=await message(messageID);
    check(m.type==='assistant' && m.agent===route.origin.agent && !Object.hasOwn(m,'retry') &&
      !Object.hasOwn(m,'error') && Array.isArray(m.content) && m.content.length===1);
    const model=modelIdentity(data(m,'model'));
    const t=m.content[0];
    check(t.type==='tool' && t.id===source.toolID && t.name==='fleet_pull' && positive(t.time?.created) &&
      t.state.status==='completed' && Array.isArray(t.state.content) && t.state.content.length===2);
    check(t.state.input!==null && typeof t.state.input==='object' && !Array.isArray(t.state.input) && Object.keys(t.state.input).length===0);
    const content=t.state.content.map(b=>{
      check(b.type==='text' && typeof b.text==='string' && Buffer.byteLength(b.text)<=65536);
      return {type:'text',text:b.text};
    });
    const row={type:'assistant',id:m.id,agent:m.agent,model,time:m.time.created,content:[
      {type:'tool',id:t.id,name:t.name,time:t.time.created,state:{status:'completed',input:{},content}}]};
    check(digest(row)===source.observation && valid());
    return freeze({row,source});
  }
  return freeze({client,original,initial,tool,valid});
}

async function preparePort(io,connection,operator){
  const {a,session,records,current,manifest,lane,standing}=authorized(io,null);
  const {profile,channel,approval}=lane;
  const source=()=>records.readEvidence(lane.lane+'-route');
  const route=source();
  const original=session.attached(false,route);
  const {receipt,registration}=original;
  check(lane.session===null || lane.session===original.session);
  const read=()=>records.readEvidence(lane.lane+'-lease');
  const lease=read();
  const limits=attachmentLease(lease,a,manifest);
  const {limit,writes,points,floor}=limits;
  check(lease.worker===io.pid && lease.route===digest(route) && lease.version===1 && lease.operator===a.operator && lease.approval===approval &&
    lease.channel===channel && lease.registration===registration && lease.session===original.session &&
    lease.receipt===receipt && lease.parent===io.parent && lease.created===original.created &&
    lease.boot===a.boot && lease.console===a.console);
  const installation=bindInstallation(manifest.github,lane,operator);
  const first=()=>records.readEvidence(lane.lane+'-first');
  const confirmed=()=>records.readEvidence(lane.lane+'-confirmed');
  const live=()=>installation.current() && connection.current() && lease.worker===io.pid && lease.parent===io.parent &&
    current() && digest(read())===digest(lease) && digest(source())===lease.route &&
    current() && connection.current() && lease.worker===io.pid && lease.parent===io.parent;
  const acquired=a.capture==='native-v2' && profile==='opencode-go';
  const reader=acquired?await exactReader(io,records,a,lane,route,
    ()=>live() && digest(session.attached(true,route))===digest(original) && live(),quota):null;
  let user,firstPin=lease.first;
  if(lease.first===null){
    // Only the original idle, verified service may consume this instruction.
    // The operator owns the admission and message observations. A lost
    // acknowledgement leaves the registration fence in place.
    check(profile==='opencode-go');
    const spec=invocationSpec(profile,{sessionId:null,command:[io.node,records.entry]});
    const consent=()=>records.readEvidence(lane.lane+'-instruction');
    const pinning=exact(consent(),
      'operator approval registration custody session route service instruction original authorized included empty expires');
    check(pinning.operator===a.operator && pinning.approval===approval &&
      pinning.registration===registration && pinning.custody===lease.custody &&
      pinning.session===original.session && pinning.route===lease.route && pinning.service===route.service &&
      pinning.instruction===a.prompt && pinning.original===true && pinning.authorized===true &&
      pinning.included===true && pinning.empty===true && pinning.expires===a.expires);
    const sdk=()=>records.readEvidence(lane.lane+'-sdk');
    const config=exact(sdk(),'client service package endpoint route incarnation registration approval authorized authenticated closureVerified localOnly retries redirect expires');
    check([config.client,config.service,config.package,config.endpoint].every(pin) &&
      config.route===lease.route && config.incarnation===route.service &&
      config.registration===registration && config.approval===approval &&
      config.authorized===true && config.authenticated===true && config.closureVerified===true &&
      config.localOnly===true && config.retries===false && config.redirect===false && config.expires===a.expires);
    const acquire=io.sdk,reservation=digest(pinning);
    check(typeof acquire==='function');
    const valid=(sent=false)=>{
      check(live() && digest(session.attached(false,route))===digest(original) &&
        digest(consent())===reservation && digest(sdk())===digest(config) && acquire===io.sdk);
      quota();
      if(!sent)check(first()===null && !records.available(lane.lane+'-confirmed'));
      return live();
    };
    valid();
    check(!session.hasReservation(digest(['instruction',registration])));
    let client=reader?.client;
    if(!reader){
    const {Service,OpenCode}=await acquire(freeze(config));
    valid();
    const endpoint=await Service.discover();
    valid();
    const url=endpoint.url;
    check(typeof url==='string' && /^https?:\/\/(?:127\.0\.0\.1|\[::1\]):[1-9][0-9]{0,4}\/?$/.test(url) &&
      sha(url)===config.endpoint && new URL(url).port!=='' && endpoint.url===url);
    // SDK authentication goes directly from discovery to the SDK constructor.
    client=OpenCode.make({baseUrl:url,headers:Service.headers(endpoint)});
    check(endpoint.url===url && valid());
    }
    const activate=()=>{
      valid();
      session.reserve(digest(['instruction',registration]),reservation);
      // The final window rechecks emptiness after reservation.
      valid();
    };
    if(reader){
      // A changed session after reservation leaves the single-use fence
      // intact. The SDK read must finish before the synchronous send guard.
      const api=client.session,send=api.prompt;
      check(typeof send==='function' && reader.valid());
      activate();
      await reader.original();
      const reserved=()=>check(reader.valid() && client.session===api && api.prompt===send &&
        session.reserved(digest(['instruction',registration]),reservation));
      await initialInstruction(client,route,spec.prompt,a.prompt,valid,reserved);
    }else await initialInstruction(client,route,spec.prompt,a.prompt,valid,activate);
    await untilPresent(io,connection.abort.signal,a.expires,()=>valid(true) && first()===null &&
      session.reserved(digest(['instruction',registration]),reservation),
      ()=>records.available(lane.lane+'-confirmed'));
    if(reader){
      user=await reader.initial();
      check(valid(true));
    }else{
    const confirmation=exact(confirmed(),'route reservation authenticated original user');
    check(confirmation.route===lease.route && confirmation.reservation===reservation &&
      confirmation.authenticated===true && confirmation.original===true && valid(true));
    firstPin=digest(confirmation);
    user=confirmation.user;
    }
  }else{
    user=reader?await reader.initial():first();
    check(digest(user)===firstPin);
  }
  check(confirmInitial(route,user,a.prompt));
  if(reader)await reader.original();
  let active=false,claimed=false,busy=false;
  const abort=connection.abort;
  const status=()=>{
    check(live() && !abort.signal.aborted);
    const now=session.attached(active,route);
    check((reader ? reader.valid() : lease.first===null ? first()===null && digest(confirmed())===firstPin : digest(first())===firstPin) && digest(now)===digest(original) && live());
    return now;
  };
  const enrollment=digest(['native-owner/v1',registration,lease.custody,approval,io.pid,io.nonce()]);
  const key=digest([lane.refId,approval,lease.custody]);
  // Pin independently witnessed bytes, including native identity. A
  // completed journal entry never licenses a changed external observation.
  const retained=new Map();
  function verifyRetained(){
    for(const [key,value] of retained)check(digest(records.readEvidence(key))===value);
  }
  function observeAvailable(key){
    if(!records.available(key)){
      check(!retained.has(key));
      return false;
    }
    const value=digest(records.readEvidence(key));
    check(!retained.has(key)||retained.get(key)===value);
    retained.set(key,value);
    return true;
  }
  const messages=new Map(),nativePins=new Map();
  let fetched=null;
  function event(q){
    const automatic=!!a.capture;
    const sourceKey=(automatic?'tool-':'native-')+q.binding,raw=reader?fetched.row:records.readEvidence(sourceKey);
    const native=automatic&&profile==='opencode-go'?{sessionID:route.nativeId,initial:user.id,assistant:raw}:raw;
    if(automatic)minimalTool(profile,native,!!reader);
    const message=nativeMessage(route,user,native,{task:q.entry.task,operation:q.entry.operation,
      binding:q.binding,prompt:a.prompt});
    check(!messages.has(message)||messages.get(message)===q.binding);
    messages.set(message,q.binding);
    check(!retained.has(sourceKey)||retained.get(sourceKey)===digest(raw));
    if(!reader)retained.set(sourceKey,digest(raw));
    else{
      check(!nativePins.has(q.binding)||nativePins.get(q.binding)===digest(raw));
      nativePins.set(q.binding,digest(raw));
    }
    const key=(automatic?'outcome-':'')+q.stage+'-'+q.binding;
    const fact=records.readEvidence(key);
    if(reader)check(digest(fact)===fetched.original);
    const data=automatic?{operator:a.operator,approval,...fromOutcome(reader?fetched.source:fact,route,native,q,message,lane,original)}:exact(fact,
      'operator approval owner session client operation task binding previous stage message authenticated independent durable receipt result');
    check(data.operator===a.operator && data.approval===approval && data.owner===owner &&
      data.session===original.session && data.client===lane.config && data.operation===q.entry.operation &&
      data.task===q.entry.task && data.binding===q.binding && data.previous===q.previous &&
      data.stage===q.stage && data.message===message && pin(data.message) && data.authenticated===true &&
      data.independent===true && data.durable===true && pin(data.receipt));
    const {stage,binding,previous,authenticated,durable,independent,receipt,result}=data;
    check(stage==='pickup'?result===null:stage==='complete'&&pin(result));
    const value=digest(fact);
    check(!retained.has(key)||retained.get(key)===value);
    retained.set(key,value);
    return freeze({data:freeze(data),proof:freeze({stage,binding,previous,authenticated,durable,independent,receipt,result})});
  }
  let owner,observed=null,capture=null,pendingDisclosure=null;
  const projected=JSON.stringify({...manifest,lanes:[{lane:{...lane,session:original.session},standing}]});
  const identity=sha(projected);
  let debit=limit,writeBalance=writes,pointBalance=points,previousIdle=io.tick();
  let pendingRequest=null;
  const requests=freeze({...limits,async reserve(ticket){
    check(live()&&claimed&&busy&&ticket.floor===floor);
    const {weight,write,idleMs}=ticket;
    check(weight===(write?5:1) && ticket.left===--debit && debit>=0 &&
      ticket.writes===(write?--writeBalance:writeBalance) && writeBalance>=0 &&
      ticket.points<=pointBalance-weight && ticket.points>=0);
    pointBalance=ticket.points;
    if(write){
      if(reader)await reader.original();
      verifyRetained();
    }
    if(idleMs>0)check(io.tick()-previousIdle>=idleMs);
    // Capacity is externally partitioned and debit-only. Provider metadata
    // and this local budget alone cannot grant a physical request.
    quota();
    pendingRequest=write;
    return live();
  }});
  function quota(){
    const cap=exact(records.readEvidence(lane.lane+'-quota'),
      'custody approval scope external included paced remaining resetAt expires');
    check(cap.custody===lease.custody && cap.approval===approval && cap.scope===standing.scope &&
      cap.external===true && cap.included===true && cap.paced===true &&
      positive(cap.remaining) && cap.remaining>floor+points && positive(cap.resetAt) &&
      positive(cap.expires) && io.now()<Math.min(cap.resetAt,cap.expires));
  }
  const local={
    [connectedOwner]:connection.ticket,requests,policyPin:()=>identity,read:()=>projected,verified:(p,h)=>p===profile&&h===identity&&live(),
    async claim(l,id){
      check(!claimed && l.approval===approval && l.session===original.session && pin(id));
      status();
      claimed=true;owner=id;
      session.reserve(key,digest([enrollment,id]));
      const parent={parent:io.parent,incarnation:lease.custody,boot:a.boot,console:a.console,
        approval,selector:null,external:true,authenticated:lease.authenticated,exclusive:lease.exclusive};
      return {
        parent,io,signal:abort.signal,get githubApp(){return operator.githubApp;},get now(){return operator.now;},originalReceipt:receipt,
        storage:freeze({fs:io.fs,now:io.now,proof:()=>records.readEvidence('storage-proof'),read:()=>{
          check(live());
          return records.readEvidence('storage');
        }}),
        valid:live,
        requestCurrent(write){
          check(busy&&claimed&&pendingRequest===write&&!abort.signal.aborted);
          pendingRequest=null;
          verifyRetained();
          quota();
          status();
          return live();
        },
        async exclusive(work){
          check(!busy && live());busy=true;
          try{
            const value=await work();
            check(live());
            return value;
          }finally{busy=false;}
        },
        async status(q){
          status();
          // guardWrite repeats this check for both the reservation and ledger CAS.
          verifyRetained();
          if(q.action==='authorize' && q.payload.step==='wait')previousIdle=io.tick();
          const {authenticated,exclusive,legacyFenced,historyVerified,approved,reviewed,supported,
            included,fallback,quota,capacity,paused,clear,goActive,predecessor}=lease;
          return {owner,approval,authenticated,exclusive,legacyFenced,historyVerified,approved,reviewed,
            supported,included,fallback,quota,capacity,paused,clear,goActive,predecessor,channel};
        },
        async session(){
          status();
          return {authenticated:lease.authenticated,owner,session:original.session,receipt,config:a.config,
            boot:a.boot,channel,selector:null,native:null};
        },
        async correlation(q){
          if(a.capture)await untilPresent(io,abort.signal,a.expires,()=>{
            status();verifyRetained();return live();
          },()=>{
            // Observe both sides, even when the first is absent.
            const tool=reader!==null||observeAvailable('tool-'+q.binding);
            const outcome=observeAvailable('outcome-'+q.stage+'-'+q.binding);
            return tool && outcome;
          });
          if(reader){
            const fact=records.readEvidence('outcome-'+q.stage+'-'+q.binding);
            fetched=freeze({...await reader.tool(q,user,fact),original:digest(fact)});
          }
          capture=freeze({query:digest(q),original:event(q)});
          const {owner,session,client,operation,task,binding,previous,stage,message,authenticated,independent}=capture.original.data;
          return {owner,session,client,operation,task,binding,previous,stage,message,authenticated,independent};
        },
        async receipt(q){
          check(capture?.query===digest(q));
          verifyRetained();
          const {proof}=capture.original;
          observed=digest({query:q,proof});
          return proof;
        },
        async observation(q){
          verifyRetained();
          check(capture?.query===digest(q) && digest({query:q,proof:capture.original.proof})===observed);
          return observed;
        },
        async quiet(q){
          check(q.owner===owner && positive(q.ms) && q.ms<=4000 && live());
          const remaining=q.ms-(io.tick()-previousIdle);
          if(remaining>0){
            check(io.now()+remaining<a.expires);
            const word=new Int32Array(new SharedArrayBuffer(4));
            const cancel=()=>{
              Atomics.store(word,0,1);
              Atomics.notify(word,0);
            };
            abort.signal.addEventListener('abort',cancel,{once:true});
            try{
              check(!abort.signal.aborted);
              const wait=io.waitAsync??Atomics.waitAsync;
              const result=wait(word,0,0,remaining);
              check(result.async===true && await result.value==='timed-out');
            }finally{abort.signal.removeEventListener('abort',cancel);}
          }
          return !abort.signal.aborted && live() && io.tick()-previousIdle>=q.ms;
        },
        async extend(q){return live() && q.round<=32 && io.now()+4000<a.expires;}
      };
    }
  };
  const port=await enrollPull(profile,local);
  const exchange=async r=>{
    if(r.action==='disconnect'){abort.abort();return port.exchange(r);}
    verifyRetained();
    if(r.action==='pull'){
      check(!active);
      if(reader)await reader.original();
      status();
    }
    const result=await port.exchange(r);
    if(r.action==='pull' && result.state==='ready'){
      if(reader)await reader.original();
      status();
      pendingDisclosure=freeze({entry:result.delivery.entry,content:result.task.digest,operation:result.task.operation,binding:result.task.binding});
      active=true;
    }
    if(r.action==='observe'){
      check(Object.isFrozen(result) && Object.isFrozen(result.proof));
      const original=event(result.query);
      check(digest(original.proof)===digest(result.proof) &&
        digest(result)===observed);
      if(r.stage==='complete'){active=false;status();}
    }
    if(r.action==='check')status();
    verifyRetained();
    return result;
  };
  let disclosed=null;
  function authorizeWrite(reply,params){
    const blocks=reply.result.content;
    if(params.name!=='fleet_pull'){
      const stage=params.name==='fleet_complete'?'complete':'pickup';
      check(params.name==='fleet_'+stage && active===(stage==='pickup') && !pendingDisclosure &&
        blocks.length===1 && blocks[0].type==='text' && blocks[0].text===JSON.stringify({state:stage}));
      const captured=capture?.original.data;
      check(captured?.stage===stage && captured.operation===params.arguments.operation &&
        captured.binding===params.arguments.binding && observed!==null);
      status();
      quota();
      check(live());
      verifyRetained();
      check(disclosed?.operation===captured.operation && disclosed.binding===captured.binding &&
        disclosureChecks.get(port)(disclosed.entry));
      if(stage==='complete')disclosed=null;
      capture=null;
      observed=null;
      return true;
    }
    if(blocks.length===1 && !pendingDisclosure && !active){
      check(project(blocks[0].text).state==='empty');status();return live();
    }
    const original=pendingDisclosure;
    pendingDisclosure=null;
    check(!!original && active && blocks.length===2 && sha(blocks[0].text)===original.content);
    const ticket=exact(project(blocks[1].text),'operation binding');
    check(ticket.operation===original.operation && ticket.binding===original.binding);
    verifyRetained();
    check(digest(session.attached(false,route))===digest(status()));
    quota();
    check(live());
    verifyRetained();
    check(!disclosed && disclosureChecks.get(port)(original.entry));
    disclosed=original;
    return true;
  }
  if(reader)Object.defineProperty(authorizeWrite,refreshSession,{value:reader.original});
  return freeze({profile,authorizeWrite,port:freeze({...port,exchange})});
}

// Profile argument is the only explicit opening form. No arguments denotes
// the preapproved native stdio connection, never another opening request.
// Issuer-only projection of an independently authenticated, minimal record.
// No stdin, connection, worker request or argument carries evidence. Access
// separation and protection of the input and outputs are host prerequisites.
function minimalTool(profile,native,modelRef=false){
  if(profile==='claude-enterprise'){
    exact(native,'session_id hook_event_name tool_name tool_use_id tool_input tool_response');
    exact(native.tool_response,'content');
  }else{
    exact(native,'sessionID initial assistant');
    const a=exact(native.assistant,'type id agent model time content');
    const t=exact(a.content[0],'type id name time state');
    exact(t.state,'status input content');
    check(positive(t.time) && positive(a.time));
    const valid=s=>typeof s==='string' && /^[A-Za-z0-9._:/-]{1,128}$/.test(s);
    if(modelRef){
      const m=exact(a.model,Object.hasOwn(a.model,'variant')?'id providerID variant':'id providerID');
      check(Object.values(m).every(valid));
    }else check(valid(a.model));
  }
}
function projectNative(io,profile){
  const files=nativeFiles(io);
  const input='issuer-'+io.pid;
  const read=()=>files.readEvidence(input);
  const g=exact(read(),'policy operator approval worker parent pid issuer incarnation authenticated independent exclusive authorized registration session receipt instance service origin nativeId issued expires stage data');
  const root=project(files.text);
  const index=root.version===1?0:project(operatorRecords(profile,io.platform,io.fs).bytes()).lanes.findIndex(x=>x.lane.approval===g.approval);
  const {a,lane,standing,session,current,records,manifest}=authorized(io,profile,index);
  check(g.pid===io.pid && g.issuer===io.parent && g.policy===sha(records.text) && g.operator===a.operator &&
    g.approval===lane.approval && g.authenticated===true && g.independent===true &&
    g.exclusive===true && g.authorized===true && pin(g.incarnation) && pin(g.instance) &&
    g.incarnation!==g.instance && positive(g.worker) && positive(g.parent) &&
    new Set([g.worker,g.parent,g.pid,g.issuer]).size===4 && positive(g.issued) && positive(g.expires) &&
    g.issued>=a.issued && g.expires<=a.expires && g.issued<g.expires);
  const original=records.original(a.lane);
  const route={profile,registration:g.registration,session:g.session,receipt:g.receipt,boot:a.boot,
    console:a.console,created:original.created,client:original.pid,parent:g.parent,service:g.service,
    nativeId:g.nativeId,instance:g.instance,authenticated:g.authenticated,exclusive:g.exclusive,
    attached:original.attached,origin:g.origin};
  if(profile==='opencode-go')exact(g.origin,'id projectID locationPin agent modelPin');
  const enrollment=g.stage==='enroll';
  const instant=io.tick(),start=io.now();
  function verify(){
    check(current() && digest(read())===digest(g) && io.pid===g.pid && io.parent===g.issuer);
    const observed=session.attached(!enrollment,route,g.parent);
    check(observed.registration===g.registration && observed.receipt===g.receipt &&
      observed.session===g.session && current());
    const now=io.now(),tick=io.tick();
    check(start>=g.issued && now>=start && now<g.expires && tick>=instant && tick-instant<g.expires-start);
  }
  verify();
  const publish=(key,data)=>records.publish(key,data,verify);
  const prefix=lane.lane+'-';
  if(enrollment){
    const {lease,user}=exact(g.data,'lease user');
    attachmentLease(lease,a,manifest,true);
    check(lease.predecessor===null);
    if(user!==null){exact(user,'type id text time');check(positive(user.time));}
    const pending=profile==='opencode-go' && user===null;
    if(!pending)check(confirmInitial(route,user,a.prompt));
    publish(prefix+'route',route);
    publish(prefix+'first',user);
    if(root.version===2)publish('worker-'+g.worker,{policy:g.policy,parent:g.parent,pid:g.worker,
      lane:lane.lane,route:digest(route),authenticated:g.authenticated});
    publish(prefix+'lease',{worker:g.worker,route:digest(route),first:pending?null:digest(user),version:1,
      operator:g.operator,approval:g.approval,channel:lane.channel,registration:g.registration,
      session:g.session,receipt:g.receipt,parent:g.parent,created:original.created,boot:a.boot,console:a.console,
      source:profile==='opencode-go'?'opencode-session':'claude-session',...lease});
    return freeze({state:'projected'});
  }
  if(g.stage==='initial'){
    const {user}=exact(g.data,'user');
    exact(user,'type id text time');
    check(profile==='opencode-go' && positive(user.time) && confirmInitial(route,user,a.prompt));
    const consent=records.readEvidence(prefix+'instruction'),reservation=digest(consent);
    const lease=records.readEvidence(prefix+'lease');
    check(lease.worker===g.worker && lease.first===null && lease.route===digest(route) && lease.custody===consent.custody &&
      lease.registration===g.registration && lease.approval===g.approval && lease.clear===true &&
      lease.operator===g.operator && lease.paused===false && lease.included===true && lease.fallback===false &&
      consent.session===g.session && consent.approval===g.approval && consent.registration===g.registration &&
      consent.authorized===true && consent.instruction===a.prompt && consent.service===g.service &&
      records.readEvidence(prefix+'first')===null && digest(records.readEvidence(prefix+'route'))===lease.route &&
      session.reserved(digest(['instruction',g.registration]),reservation));
    publish(prefix+'confirmed',{route:lease.route,reservation,authenticated:g.authenticated,original:consent.original,user});
    return freeze({state:'projected'});
  }
  const {stage}=g;
  const {native,source}=exact(g.data,'native source');
  exact(source,'operation binding owner task previous receipt durable result');
  const {binding,owner,task,operation,previous,receipt,durable,result}=source;
  const fields=[binding,owner,task,operation,previous,receipt];
  if(stage==='complete')fields.push(result);
  else check(stage==='pickup' && result===null);
  check(fields.every(pin) && new Set(fields).size===fields.length && durable===true);
  const lease=records.readEvidence(prefix+'lease');
  let user=records.readEvidence(prefix+'first');
  if(lease.first===null){
    const c=exact(records.readEvidence(prefix+'confirmed'),'route reservation authenticated original user');
    check(user===null && c.route===lease.route && c.authenticated===true && c.original===true &&
      c.reservation===digest(records.readEvidence(prefix+'instruction')) &&
      session.reserved(digest(['instruction',g.registration]),c.reservation));
    user=c.user;
  }else check(lease.first===digest(user));
  check(lease.worker===g.worker && lease.route===digest(route) && digest(records.readEvidence(prefix+'route'))===lease.route &&
    lease.approval===g.approval && lease.registration===route.registration &&
    lease.operator===g.operator && lease.clear===true && lease.paused===false && lease.included===true &&
    lease.fallback===false && lease.expires===a.expires);
  minimalTool(profile,native);
  const message=nativeMessage(route,user,native,{task,operation,binding,prompt:a.prompt});
  const blocks=profile==='opencode-go'?native.assistant.content[0].state.content:native.tool_response.content;
  const spec=exact(project(blocks[0].text),'version capability repository issue revision scope');
  check(spec.version===1 && spec.scope===standing.scope && spec.capability===standing.capability &&
    spec.repository===standing.repository && positive(spec.issue) && typeof spec.revision==='string' &&
    /^[a-f0-9]{40}$/.test(spec.revision) && !/^0+$/.test(spec.revision));
  const evidence={operator:a.operator,approval:g.approval,owner,session:g.session,client:a.config,
    operation,task,binding,previous,stage,message,authenticated:g.authenticated,independent:g.independent,
    durable,receipt,result};
  if(stage==='pickup')publish('native-'+binding,native);
  else{
    const prior=records.readEvidence('pickup-'+binding);
    for(const k of ['operator','approval','owner','session','client','operation','task','binding','message'])
      check(prior[k]===evidence[k]);
    check(prior.stage==='pickup' && prior.receipt===previous && prior.result===null &&
      prior.durable===true && prior.authenticated===true && prior.independent===true &&
      digest(records.readEvidence('native-'+binding))===digest(native));
  }
  publish(stage+'-'+binding,evidence);
  return freeze({state:'projected'});
}

// Initialize the actual protocol before SDK discovery. Only the authenticated
// consumer can satisfy a tool exchange. Ping uses the protocol's read-only path.
// Only a previously absent sibling may appear during this window. A
// withdrawn or replaced projection invalidates the entire original cohort.
async function waitForRoster(root,files,io,signal,current){
  if(root.version===1)return;
  check(root.version===2 && Array.isArray(root.lanes) && root.lanes.length>0 && root.lanes.length<=64);
  const grant=files.readEvidence('group');
  const seen=new Map();
  function observe(key){
    if(!files.available(key)){check(!seen.has(key));return null;}
    const v=files.readEvidence(key),pin=digest(v);
    check(!seen.has(key)||seen.get(key)===pin);
    seen.set(key,pin);
    return v;
  }
  await untilPresent(io,signal,grant.expires,()=>current() && digest(files.readEvidence('group'))===digest(grant) &&
    grant.authorized===true && grant.paused===false && grant.partitioned===true && grant.policy===sha(files.text) &&
    positive(grant.expires) && io.now()<grant.expires,()=>{
      let ready=true;
      for(const lane of root.lanes){
        const route=observe(lane.lane+'-route');
        const lease=observe(lane.lane+'-lease');
        if(!route||!lease)ready=false;
        if(route)check(route.attached===true && route.authenticated===true && route.exclusive===true);
        if(lease){
          check(positive(lease.worker) && lease.clear===true && lease.paused===false && lease.approved===true);
          if(!observe('worker-'+lease.worker))ready=false;
        }
      }
      return ready;
    });
}

async function connected(io,input,output,operator,profilePin,writer){
  check(originalWriter(output,writer));
  const files=captureView(io),root=project(files.text);
  const pid=io.pid,parent=io.parent;
  const first=root.version===1?root:root.lanes[0];
  check(first.profile===profilePin);
  const initial=operatorRecords(first.profile,io.platform,io.fs);
  const bytes=initial.bytes();
  check(initial.approval()===first.operator && sha(bytes)===first.operator);
  const approved=project(bytes);
  const installation=bindInstallation(approved.github,approved.lanes[0].lane,operator);
  const controller=new AbortController();
  const cancel=()=>controller.abort();
  const sockets=[[input,'end'],[input,'close'],[input,'error'],[output,'close'],[output,'error']];
  for(const [stream,name] of sockets)stream.once(name,cancel);
  let window;
  try{window=await originalWindow(io,root,controller.signal);}
  finally{for(const [stream,name] of sockets)stream.off(name,cancel);}
  const {laneName,session}=window;
  const setup=root.version===1?root:root.lanes.find(x=>x.lane===laneName);
  const profile=setup.profile;
  const roster=operatorRecords(profile,io.platform,io.fs);
  const row=project(roster.bytes()).lanes.find(x=>x.lane.lane===laneName);
  const {approval}=row.lane;
  check(window.recheck()&&originalWriter(output,writer));
  const ticket=prepareWatcher(approval),{owner}=ticket;
  const current=()=>originalWriter(output,writer) && !controller.signal.aborted && installation.current() && io.pid===pid && io.parent===parent &&
    files.current() && roster.approval()===setup.operator && io.now()>=setup.issued && io.now()<setup.expires &&
    originalWriter(output,writer);
  check(current());
  let starting,bound;
  const port=freeze({lane:laneName,session,approval,owner,async exchange(q){
    if(q.action==='disconnect'){
      controller.abort();
      if(bound)return bound.port.exchange(q);
      return;
    }
    check(!!starting && current());
    await starting;
    check(!!bound && current());
    return bound.port.exchange(q);
  }});
  const real=createNativePull(profile,port);
  const reader=freeze({
    async handle(frame){
      const reply=await real.handle(frame);
      if(frame.method==='notifications/initialized' && reply===null){
        check(!starting && current());
        starting=(async()=>{
          await window.complete();
          await waitForRoster(root,files,io,controller.signal,()=>current() && window.recheck());
          check(window.recheck());
          const candidate=await preparePort(io,{ticket,current,abort:controller},operator);
          for(const field of ['lane','session','approval','owner'])check(candidate.port[field]===port[field]);
          check(current());
          bound=candidate;
        })();
        starting.catch(()=>controller.abort());
      }
      return reply;
    },
    disconnect:real.disconnect
  });
  const authorize=(reply,params)=>current() && bound.authorizeWrite(reply,params);
  Object.defineProperty(authorize,refreshSession,{get:()=>bound?.authorizeWrite[refreshSession]});
  const result=await serveLines(input,output,reader,authorize,controller.signal,writer);
  return bound?result:held;
}

// Pre-authorized SessionStart and PostToolUse only. Never return hook
// input, read transcripts or interpret an MCP response as an outcome.
async function captureHook(io,input){
  check(input?.isTTY===false || (input && input.isTTY===undefined));
  const files=nativeFiles(io),root=project(files.text),items=uniform(root);
  const parent=io.parent,pid=io.pid;
  check(items.every(a=>a.profile==='claude-enterprise' && a.capture==='native-v2'));
  const eligible=items.filter(a=>files.available(a.lane+'-host') &&
    files.readEvidence(a.lane+'-host').parent===parent);
  check(eligible.length===1);
  const {a,lane,standing,session,records,current}=authorized(io,'claude-enterprise',items.indexOf(eligible[0]));
  const prefix=lane.lane+'-',h=records.readEvidence(prefix+'host'),p=records.original(lane.lane);
  check(records.text===files.text && h.worker!==pid && h.parent===parent && p.pid===parent &&
    h.operator===a.operator && h.approval===lane.approval && h.session===p.session && h.receipt===p.receipt &&
    h.console===p.console && h.original===true && h.authenticated===true && h.independent===true &&
    h.attached===true && h.service===null && h.pending===false && h.lease.expires===a.expires &&
    h.lease.fallback===false && h.lease.paused===false && h.lease.clear===true);
  for(const k of ['exclusive','priorClear','legacyFenced','authenticated','historyVerified','approved',
    'reviewed','supported','included','quota','capacity'])check(h.lease[k]===true);
  const route={profile:a.profile,registration:h.registration,session:p.session,receipt:p.receipt,
    boot:p.boot,console:p.console,created:p.created,client:p.pid,parent,service:null,
    nativeId:h.nativeId,instance:h.instance,authenticated:h.authenticated,exclusive:h.lease.exclusive,
    attached:p.attached,origin:null};
  function verify(){
    check(current() && io.pid===pid && io.parent===parent &&
      digest(records.readEvidence(prefix+'host'))===digest(h) &&
      session.attached(true,route).registration===h.registration && current());
  }
  verify();
  const bytes=Buffer.alloc(65536);
  let length=0;
  try{
    for await(const part of input){
      check(Buffer.isBuffer(part) && length+part.length<=bytes.length);
      length+=part.copy(bytes,length);
    }
    const value=parse(bytes.subarray(0,length));
    const {hook_event_name,session_id}=value;
    check(session_id===route.nativeId);
    if(hook_event_name==='SessionStart'){
      records.publish(prefix+'session',{hook_event_name,session_id},verify);
    }else{
      check(hook_event_name==='PostToolUse');
      const started=exact(records.readEvidence(prefix+'session'),'hook_event_name session_id');
      check(started.session_id===session_id && started.hook_event_name==='SessionStart');
      const {tool_name,tool_use_id,tool_input,tool_response}=value;
      check(!Object.hasOwn(tool_response,'isError') || tool_response.isError===false);
      const blocks=tool_response.content;
      const event={session_id,hook_event_name,tool_name,tool_use_id,tool_input,tool_response:{content:blocks}};
      minimalTool(a.profile,event);
      const task=exact(project(blocks[0].text),'version capability repository issue revision scope');
      check(task.version===1 && task.scope===standing.scope && task.repository===standing.repository &&
        task.capability===standing.capability && positive(task.issue) &&
        typeof task.revision==='string' && /^[a-f0-9]{40}$/.test(task.revision) && !/^0+$/.test(task.revision));
      const {operation,binding}=exact(project(blocks[1].text),'operation binding');
      nativeMessage(route,null,event,{operation,binding,task:sha(blocks[0].text),prompt:a.prompt});
      records.publish('tool-'+binding,event,()=>{
        check(digest(records.readEvidence(prefix+'session'))===digest(started));
        verify();
      });
    }
    return freeze({state:'observed'});
  }finally{bytes.fill(0);}
}

// An existing protected Windows endpoint accepts one independently identified
// peer per pipe. Only framed MCP and status pass over the pipe. A name is not
// a credential. The issuer must retain both pipe ends and their ACLs.
import { createConnection } from 'node:net';
import { EventEmitter } from 'node:events';
const pipeBase='\\\\.\\pipe\\fleet-operator-';
function association(io,mode){
  const files=nativeFiles(io),a=uniform(project(files.text))[0];
  const pid=io.pid,parent=io.parent,now=io.now,key='bridge-'+pid;
  const grant=exact(files.readEvidence(key),
    'profile mode policy operator pid parent incarnation endpoint authenticated protected exclusive isolated issued expires');
  check(grant.profile===a.profile&&grant.mode===mode&&grant.operator===a.operator&&
    grant.policy===sha(files.text)&&grant.pid===pid&&grant.parent===parent&&
    pin(grant.incarnation)&&pin(grant.endpoint)&&grant.incarnation!==grant.endpoint&&
    grant.authenticated===true&&grant.protected===true&&grant.exclusive===true&&grant.isolated===true&&
    positive(grant.issued)&&positive(grant.expires)&&grant.issued>=a.issued&&grant.expires<=a.expires);
  const seal=digest(grant);
  let prior=0;
  function current(){
    check(files.current()&&io.pid===pid&&io.parent===parent&&io.now===now&&digest(files.readEvidence(key))===seal);
    const t=now.call(io);
    check(positive(t)&&t>=prior&&t>=grant.issued&&t<grant.expires);
    prior=t;
    return true;
  }
  files.verify(a.node,a.members);
  current();
  return {grant,seal,current};
}
export const terminalWrite=Symbol("terminal receipt");
function writeWire(stream,line,checkLive){
  return new Promise((resolve,reject)=>{
    check(Buffer.byteLength(line)<=65537&&checkLive()===true);
    stream.write(line,e=>e?reject(e):resolve());
  });
}
async function* lines(source){
  const bytes=Buffer.alloc(65536);
  let n=0;
  try{
    for await(const part of source){
      check(Buffer.isBuffer(part));
      for(const b of part){
        if(b===10){
          const frame=parse(bytes.subarray(0,n));
          n=0;
          yield frame;
        }else{check(n<bytes.length);bytes[n++]=b;}
      }
    }
    check(n===0);
  }finally{bytes.fill(0);}
}
function localPipe(name){
  return new Promise((resolve,reject)=>{
    const wire=createConnection({path:name});
    wire.once('error',reject);
    wire.once('connect',()=>resolve(wire));
  });
}
async function forwardCommand(argv,io,input,output){
  let socket,closed=false;
  try{
    check(Array.isArray(argv)&&argv.length<=1&&!('githubApp' in io)&&!('graphql' in io));
    const startup=argv.length===1;
    const {grant,seal,current}=association(io,startup?'startup':'attached');
    if(startup)check(argv[0]===grant.profile&&io.interactive()===true);
    else check(input?.isTTY!==true&&output?.isTTY!==true&&typeof input?.[Symbol.asyncIterator]==='function'&&
      typeof output?.write==='function');
    const dial=io.connectOperator??localPipe;
    socket=await dial(pipeBase+grant.endpoint);
    const valid=()=>!closed&&!socket.destroyed&&(io.connectOperator??localPipe)===dial&&current();
    const reader=lines(socket);
    await writeWire(socket,JSON.stringify({open:seal})+'\n',valid);
    const first=await reader.next();
    check(!first.done&&exact(first.value,'accepted').accepted===seal&&valid());
    let sending;
    if(!startup){
      sending=(async()=>{
        for await(const frame of lines(input)){
          check(frame.jsonrpc==='2.0'&&typeof frame.method==='string');
          await writeWire(socket,JSON.stringify(frame)+'\n',valid);
        }
        await writeWire(socket,'{"finish":true}\n',valid);
      })();
      sending.catch(()=>{closed=true;socket.destroy();});
    }
    // The operator owns the only MCP output writer. Even a well-formed
    // JSON-RPC reply on this control channel is a protocol violation.
    const {value,done}=await reader.next();
    check(!done&&valid());
    const {state,challenge}=exact(value,'state challenge');
    check(pin(challenge));
    check(startup?['requested','skipped'].includes(state):state==='closed');
    if(sending)await sending;
    const ack=digest(['peer-end/v1',seal,state,challenge]);
    await writeWire(socket,JSON.stringify({ack})+'\n',valid);
    const final=await reader.next();
    check(!final.done&&exact(final.value,'confirmed').confirmed===ack&&current());
    return freeze({state});
  }catch{return held;}
  finally{closed=true;socket?.destroy();}
}

// Operator-side entry for an already accepted, OS-authenticated local pipe.
// Endpoint, PID and principal proof originate outside the request stream.
export async function serveNativePeer(profile,operator,socket,peer,enrolled){
  let closed=false;
  try{
    const {io,mode,attest,output}=exact(peer,'io mode attest output');
    const write=output?.write;
    check(mode==='startup'?output===null:
      output!==socket&&output?.isTTY!==true&&typeof write==='function'&&output.writable===true);
    check(mode==='startup'||mode==='attached');
    const {grant,seal,current}=association(io,mode);
    check(profile===grant.profile);
    function valid(){
      check(!closed&&!socket.destroyed&&peer.io===io&&peer.attest===attest&&peer.mode===mode&&
        enrolled()===true&&attest.call(peer,socket,seal,output)===true&&current()&&
        peer.output===output&&(!output||(output.write===write&&output.writable===true&&
          !output.destroyed&&!output.writableEnded)));
      return true;
    }
    valid();
    const it=lines(socket);
    const first=await it.next();
    check(!first.done&&exact(first.value,'open').open===seal&&valid());
    const clock=io.now;
    const bound=mode==='startup'?
      Object.create(io,{[launchPeer]:{value:freeze({expires:grant.expires,valid})}}):
      Object.create(io,{now:{value:()=>{check(io.now===clock&&valid());return clock.call(io);}}});
    await writeWire(socket,JSON.stringify({accepted:seal})+'\n',valid);
    let result;
    if(mode==='startup')result=await operator.startup(bound);
    else{
      const input=new EventEmitter();
      const terminate=()=>{closed=true;input.emit('close');};
      socket.once('close',terminate);
      socket.once('error',terminate);
      input[Symbol.asyncIterator]=async function*(){
        for(;;){
          const {value,done}=await it.next();
          check(!done&&valid());
          if(Object.hasOwn(value,'finish')){check(exact(value,'finish').finish===true);return;}
          check(value.jsonrpc==='2.0'&&typeof value.method==='string');
          yield Buffer.from(JSON.stringify(value)+'\n');
        }
      };
      result=await operator.attached(bound,input,output);
    }
    check(mode==='startup'?['requested','skipped'].includes(result.state):result.state==='closed');
    const state=result.state,challenge=io.nonce();
    check(pin(challenge));
    const receipt=digest(['peer-end/v1',seal,state,challenge]);
    await writeWire(socket,JSON.stringify({state,challenge})+'\n',valid);
    const ack=await it.next();
    check(!ack.done&&exact(ack.value,'ack').ack===receipt&&valid());
    if(socket[terminalWrite]){
      check(socket[terminalWrite]({seal,state,challenge,receipt},valid)===receipt);
    }else{
      await writeWire(socket,JSON.stringify({confirmed:receipt})+'\n',valid);
    }
    return freeze({state:result.state});
  }catch{return held;}
  finally{closed=true;socket?.end();}
}

export async function nativeCommand(argv,io,input,output){
  try{
    if(argv.length===2 && argv[0]==='hook' && argv[1]==='claude-enterprise')return await captureHook(io,input);
    if(argv.length===2 && argv[0]==='project')return projectNative(io,argv[1]);
    return await forwardCommand(argv,io,input,output);
  }catch{return held;}
}

if(import.meta.main){
  const args=process.argv.slice(2);
  if(process.execArgv.length!==0||Object.hasOwn(process.env,'NODE_OPTIONS')||
    Object.hasOwn(process.env,'NODE_V8_COVERAGE'))process.exitCode=2;
  else{
    const reply=await nativeCommand(args,nativePlatform(),process.stdin,process.stdout);
    if(args.length && args[0]!=='hook' && reply.state!=='requested')console.log(JSON.stringify(reply));
    process.exitCode=reply.state==='held'?(args[0]==='hook'?1:2):reply.state==='requested'?3:0;
  }
}
