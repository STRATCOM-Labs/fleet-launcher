// An existing supervisor must supply a protected, exclusive pair of standard
// streams to both endpoints. No subprocess, service discovery or DLL loader.
import { createHash, randomUUID } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { readSync, writeSync } from 'node:fs';
import { nativePlatform, nativeFiles, operatorRecords } from './standalone.mjs';
import { invocationSpec } from './native-pull.mjs';
import { installationPin } from './github-app.mjs';
import { validateProfile } from './built-in-operator.mjs';
import { managedWrite, terminalWrite, supervisedInvocation, checkEnrollmentPolicy } from './native-host.mjs';
import { openManagedWindowsHost } from './operator-host.mjs';

const held=Object.freeze({state:'held'});
const check=value=>{if(value!==true)throw Error('held');};
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const pin=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x)&&!/^0+$/.test(x);
const positive=x=>Number.isSafeInteger(x)&&x>0;
const maxFrame=8388608;
// Only a protected enrollment challenge ends by sampling its own channel's
// validity. A generic guard cannot stand in for the channel check.
const finalChecks=new WeakMap();
const previewRegistration=Symbol('registration snapshot');
// WindowsEntry emits a flat, ordered launch receipt. Match its wire form
// before JSON.parse can collapse duplicate names, including escaped aliases.
const launchWire=/^\{"seal":"[a-f0-9]{64}","invocation":"[a-f0-9]{64}","pid":[1-9][0-9]{0,9},"created":"[1-9][0-9]{0,18}","confirmed":true,"isolated":true,"receipt":"[a-f0-9]{64}"\}$/u;

// A synchronous, one-shot final challenge. The peer services only read-only
// custody checks inside this exchange. The signed assertion stays in .NET.
export function operatorFrames(read,write,valid){
  let serial=0,stopped=false,pending=false,nested=0;
  function transfer(fn,bytes){
    let offset=0;
    while(offset<bytes.length){
      check(valid());
      const n=fn(bytes,offset,bytes.length-offset);
      check(positive(n)&&n<=bytes.length-offset);
      offset+=n;
    }
  }
  function send(obj,oneShot=false){
    const body=Buffer.from(JSON.stringify(obj));
    check(body.length>0&&body.length<=maxFrame);
    const prefix=Buffer.alloc(4);
    prefix.writeUInt32LE(body.length);
    const frame=Buffer.concat([prefix,body]);
    // A positive enrollment confirmation follows its final observation
    // directly. A partial write leaves the challenge unresolved.
    if(oneShot)check(write(frame,0,frame.length)===frame.length);
    else transfer(write,frame);
  }
  function receive(id,action){
    const prefix=Buffer.alloc(4);
    transfer(read,prefix);
    const length=prefix.readUInt32LE();
    check(length>0&&length<=maxFrame);
    const body=Buffer.alloc(length);
    transfer(read,body);
    // The managed encoder writes exactly id, state, value. Parse only the
    // value so a second envelope key cannot override a contradictory first one.
    const raw=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(body);
    const head='{"id":'+id+',"state":"';
    const state=raw.startsWith(head+'guard"')?'guard':'ok';
    const start=head+state+'","value":';
    check(raw.startsWith(start)&&raw.endsWith('}'));
    const encoded=raw.slice(start.length,-1);
    if(action==='open'&&state==='ok')check(launchWire.test(encoded));
    const value=JSON.parse(encoded);
    check(valid());
    return {id,state,value};
  }
  return (action,payload=null,guard)=>{
    try{
      check(!stopped&&serial<1000000&&typeof action==='string'&&
        (!pending||(!guard&&['ready','preflight','approval','endpoint','worker','installation','peer','console','custody','registration'].includes(action))));
      // WindowsEntry.Confirm reads at most 512 frames including confirm itself.
      if(pending)check(++nested<512);
      const id=++serial;
      send({id,action,payload});
      let r=receive(id,action);
      if(guard){
        check(r.state==='guard'&&r.value===null&&!pending);
        pending=true;nested=0;
        let ok=false;
        try{ok=guard()===true&&!stopped;}finally{
          pending=false;
          const enrollment=ok&&['reserve','sign','exchange','commit','register'].includes(action);
          if(enrollment&&finalChecks.get(guard)!==valid)check(valid());
          send({id,action:'confirm',payload:ok},enrollment);
        }
        check(ok);
        r=receive(id,action);
      }
      check(r.state==='ok'&&!stopped);
      return r.value;
    }catch{stopped=true;throw Error('held');}
  };
}

function stream(call,terminal){
  const link=new EventEmitter();
  Object.defineProperty(link,terminalWrite,{value:terminal});
  link.write=(data,done)=>{
    try{check(!link.destroyed&&call('control',data)===true);done();}
    catch{done(Error('held'));}
  };
  link.end=()=>{
    check(!link.writableEnded);
    link.writableEnded=true;
    link.destroyed=true;
    check(call('close')===true);
  };
  link[Symbol.asyncIterator]=async function*(){
    while(!link.destroyed){
      const chunk=call('poll');
      if(chunk===null){await new Promise(resolve=>setImmediate(resolve));continue;}
      check(typeof chunk==='string'&&chunk.length>0&&chunk.length<=87384);
      const data=Buffer.from(chunk,'base64');
      check(data.length<=65536&&data.toString('base64')===chunk);
      yield data;
    }
  };
  return link;
}

// Collapse duplicate reads only in one synchronous authorization turn. Every
// physical request, guard and yield starts a new view. The supervisor rechecks
// the pinned lease, process and original handles again on confirmation.
function scopedInspections(raw,valid){
  const readOnly=new Set(['ready','preflight','approval','endpoint','worker','installation','peer','console']);
  let cache=null,depth=0,serial=0;
  return (action,payload=null,guard)=>{
    if(readOnly.has(action)&&!guard){
      if(!cache){
        const epoch=cache=new Map();
        queueMicrotask(()=>{if(cache===epoch)cache=null;});
      }
      const key=JSON.stringify([action,payload]);
      if(cache.has(key))return cache.get(key);
      check(cache.size<32&&++serial<=1000000);
      const value=raw(action,payload);
      cache.set(key,value);
      return value;
    }
    cache=null;
    check(!depth&&++serial<=1000000);
    const final=guard&&(()=>{
      check(!depth);
      depth=1;cache=null;
      try{return guard();}finally{cache=null;depth=0;}
    });
    if(final)finalChecks.set(final,valid);
    try{return raw(action,payload,final);}finally{cache=null;}
  };
}

// The operator principal is a plan identity. The bridge's operator pin is
// the digest of the independently approved roster. Match each in its domain.
function authorityRefs(profile,plan,lanes,bytes){
  const manifest=JSON.parse(bytes);
  check(JSON.stringify(manifest)===bytes&&Object.keys(manifest).length===4&&
    manifest.version===1&&manifest.profile===profile&&Array.isArray(manifest.lanes)&&
    Array.isArray(lanes)&&lanes.length>0&&lanes.length<=64&&manifest.lanes.length===lanes.length);
  const fields=('profile role level lane queue policy config boot generation limit emptyLimit budget '+
    'approval channel selector session location console fds refId journalRefId repositoryId').split(' ');
  const used=new Set();
  return Object.freeze(manifest.lanes.map((row,index)=>{
    const lane=validateProfile(profile,row),a=lanes[index];
    check(Object.keys(lane).length===fields.length&&fields.every(k=>Object.hasOwn(lane,k))&&
      (lane.session===null||pin(lane.session))&&pin(lane.console));
    const approved=installationPin(manifest.github,lane);
    check(hash(installationPin(plan.github,lane))===hash(approved));
    for(const k of ['profile','lane','role','level','channel','policy','config','boot','console'])
      check(a[k]===lane[k]);
    check(a.scope===row.standing.scope&&a.issued>=row.standing.issued&&a.expires<=row.standing.expires&&
      lane.location==='system'&&lane.selector===null);
    const {refId:ledger,journalRefId:journal,repositoryId:repository}=lane;
    check(!used.has(ledger)&&!used.has(journal));
    used.add(ledger);used.add(journal);
    return Object.freeze({ledger,journal,repository});
  }));
}

// The managed peer checks its retained process and handles on every read.
// Compare that ticket with the separately protected bridge before enrollment.
// Do not consult a disposed startup endpoint when attaching its successor.
function initialCustody(profile,plan,io,records,read,valid,now,tick){
  // Session and operator observations share one monotonic clock history.
  const source=Object.create(io,{now:{value:now},tick:{value:tick}});
  const binding=hash(plan),policy=JSON.parse(records.text);
  const lanes=policy.version===1?[policy]:policy.lanes;
  const policyId=createHash('sha256').update(records.text).digest('hex');
  const disk=io.fs,roster=operatorRecords(profile,io.platform,disk);
  const bytes=roster.bytes(),approval=roster.approval();
  const refs=authorityRefs(profile,plan,lanes,bytes);
  check(JSON.stringify(policy)===records.text);
  const fields='profile mode policy operator pid parent incarnation endpoint authenticated protected exclusive isolated issued expires'.split(' ');
  const keys=['mode','seal','endpoint','incarnation','pid','parent','expires'];
  const identity=t=>hash(keys.map(k=>t[k]));
  let initial,permits;
  function verify(expected,refresh,expires=Infinity,launched=null,registration=null){
    const t=read('endpoint',binding);
    check(t&&Object.keys(t).length===keys.length&&keys.every(k=>Object.hasOwn(t,k))&&
      ['startup','attached'].includes(t.mode)&&[t.seal,t.endpoint,t.incarnation].every(pin)&&
      new Set([t.seal,t.endpoint,t.incarnation]).size===3&&
      [t.pid,t.parent,t.expires].every(positive)&&t.pid!==t.parent&&t.pid!==io.pid&&t.expires<=plan.expires);
    const id=identity(t);
    const transition=!!launched&&id!==initial;
    if(transition){
      check(expected&&initial!==undefined&&t.mode==='attached'&&
        permits.length===1&&permits[0].session===null);
    }else if(initial!==undefined)check(id===initial);
    if(expected)check(id===identity(expected));
    if(refresh)refresh();
    const g=records.readEvidence('bridge-'+t.pid);
    check(Object.keys(g).length===fields.length&&fields.every(k=>Object.hasOwn(g,k))&&
      g.operator===approval&&roster.bytes()===bytes&&roster.approval()===approval&&
      io.fs===disk&&io.platform==='win32');
    check(hash(g)===t.seal&&g.profile===profile&&g.mode===t.mode&&g.policy===policyId&&
      g.pid===t.pid&&g.parent===t.parent&&g.endpoint===t.endpoint&&g.incarnation===t.incarnation&&
      g.expires===t.expires&&positive(g.issued)&&g.authenticated===true&&g.protected===true&&
      g.exclusive===true&&g.isolated===true&&(policy.version===1||policy.version===2)&&
      Array.isArray(lanes)&&lanes.length>0&&lanes.length<=64&&pin(g.operator)&&
      lanes.every(a=>a.profile===profile&&a.operator===g.operator&&a.issued<=g.issued&&g.expires<=a.expires));
    if(!launched){
      // The enrollment fence is bound to the initial endpoint only. The
      // protected peer retains cancellation through physical submission.
      const request=Object.freeze({binding,roster:approval,policy:policyId,seal:t.seal,refs});
      check(read('custody',request)===hash(request));
    }
    // Independently supplied by the supervisor for this exact endpoint.
    // The permit digests are ordered by the protected roster, including peers.
    const fence=read('registration',t.seal);
    permits=checkEnrollmentPolicy(profile,source,records,t,bytes,transition?undefined:permits);
    if(launched)check(permits[0].pid===launched.pid);
    const snapshot=Object.freeze({seal:t.seal,permits:hash(permits.map(p=>p.permit)),
      issued:Math.max(...permits.map(p=>p.issued)),expires:Math.min(...permits.map(p=>p.expires))});
    check(hash(fence)===hash(snapshot));
    if(registration&&registration!==previewRegistration)check(hash(registration)===hash(snapshot));
    check(hash(plan)===binding&&valid(g.issued,Math.min(t.expires,expires),permits));
    initial=id;
    return registration===previewRegistration?snapshot:true;
  }
  return verify;
}

function projection(profile,plan,io,call,original,raw,windows,now){
  let launch=null,expected=null,terminal=null,start=null;
  const receipts=[];
  const ticks=x=>typeof x==='string'&&/^[1-9][0-9]{0,18}$/.test(x)&&BigInt(x)<=3155378975999999999n;
  function confirm(value,guard){
    check(!terminal&&active?.seal===value.seal&&pin(value.receipt)&&guard());
    if(value.state==='skipped'){
      check(!launch&&start?.seal===value.seal&&pin(value.challenge));
      const {seal,invocation}=start;
      const decision={seal,invocation,challenge:value.challenge};
      check(call('skip',decision,guard)===hash(['no-launch/v1',seal,invocation,value.challenge]));
      check(guard());
    }
    check(call('terminal',value,guard)===value.receipt);
    terminal=Object.freeze({...value});
    return terminal.receipt;
  }
  const binding=hash(plan);
  let assertionUntil;
  // Retain the exact independently validated records, never a mutable alias.
  function remember(name,value){
    const issued=Object.getOwnPropertyDescriptor(value,'issued')?.value;
    const expires=Object.getOwnPropertyDescriptor(value,'expires')?.value;
    check(positive(issued)&&positive(expires)&&issued<expires);
    const id=hash(value);
    if(windows[name])check(windows[name].id===id);
    else windows[name]=Object.freeze({id,issued,expires});
    return value;
  }
  function refresh(){
    check(raw('ready')===true&&hash(raw('preflight'))===windows.preflight.id&&
      hash(raw('approval',binding))===windows.approval.id);
    if(windows.installation)check(hash(raw('installation'))===windows.installation.id);
  }
  function enroll(action,payload,guard){
    if(action==='sign'){
      assertionUntil=payload.expires*1000;
      check(positive(assertionUntil));
    }
    const deadline=Math.min(plan.previous?.expires??Infinity,
      action==='sign'||action==='exchange'?assertionUntil:Infinity);
    if(action==='commit')check(!!windows.installation);
    const current=()=>original(undefined,refresh,deadline);
    check(current());
    return call(action,payload,()=>{
      if(guard)check(guard());
      return current();
    });
  }
  const authority={
    now,preflight:()=>remember('preflight',call('preflight')),
    approval:id=>remember('approval',call('approval',id)),
    reserve:(binding,ticket)=>enroll('reserve',{binding,ticket}),
    commit:(binding,ticket,receipt)=>enroll('commit',{binding,ticket,receipt}),
    revoke:()=>false,endpoint:binding=>call('endpoint',binding)
  };
  const stop=Object.freeze({}),proof=Object.freeze({}),slot=Object.freeze({
    Open(image,args,cwd,guard){
      check(active?.io[supervisedInvocation]?.argv===hash(args));
      const child=call('open',{image,args,cwd},guard);
      check(!launch&&start?.seal===active.seal&&child?.seal===start.seal&&
        child.invocation===start.invocation&&Object.keys(child).join(' ')==='seal invocation pid created confirmed isolated receipt'&&
        positive(child.pid)&&child.pid<=2147483647&&child.pid!==start.pid&&child.pid!==io.pid&&
        ticks(child.created)&&BigInt(child.created)>=BigInt(active.created)&&child.confirmed===true&&child.isolated===true&&
        child.receipt===hash(['worker-start/v1',start.seal,start.invocation,child.pid,child.created]));
      launch=Object.freeze({pid:child.pid,created:child.created});
      return child;
    }
  });
  let active;
  const operator={
    SignAssertion(key,app,issued,expires,guard){
      check(enroll('sign',{key,app,issued,expires},guard)===true);
      return proof;
    },
    Exchange(assertion,guard,cancel){
      check(assertion===proof&&cancel===stop);return enroll('exchange',null,guard);
    },
    BindRefs(ledger,journal){check(call('refs',{ledger,journal})===true);},
    View:(data,guard)=>call('view',data,guard),
    Commit:(data,guard)=>call('advance',data,guard),
    // This command is Contents only. No Issues or revocation RPC is available.
    Issue(){throw Error('held');},
    async ListenOnce(endpoint,process,created,guard,cancel,ready){
      check(cancel===stop);
      check(active?.process===process&&active.created===created);
      check(call('listen',{endpoint,created},guard)===true);
      const released=await new Promise(resolve=>check(ready(resolve)===true));
      check(released===true);
      check(guard()===true&&call("accept",active.seal)===true);
      return active;
    },
    VerifyPeer(pipe,process,created){
      return active===pipe&&active.process===process&&active.created===created&&call('peer',active.seal)===true;
    },
    OriginalOutput(writer,current){
      check(active?.writer===writer&&writer!==null&&current(writer));
      return (line,checkWrite)=>call('output',line,()=>current(writer)&&checkWrite());
    },
    Withdraw(){throw Error('held');}
  };
  const station={operator,stop,
    pending:seal=>active?.seal===seal&&call('pending',seal)===true,
    cancel(){check(call('cancel')===true);},
    dispose(pipe){check(pipe===active&&call('dispose',pipe.seal)===true);active=undefined;},
    ready:(name,subject,worker)=>name===profile&&subject===plan.operator&&worker===plan.worker&&call('ready')===true,
    installation:()=>remember('installation',call('installation')),refs:()=>call('references'),
    worker:t=>call('worker',t),workerSlot:()=>slot,
    channel(ticket){
      if(active?.seal===ticket.seal)return active;
      const {pid,parent,seal,incarnation,mode}=ticket;
      check(!active&&!terminal);
      if(expected){
        check(mode==='attached'&&seal===expected.seal&&incarnation===expected.incarnation&&
          pid===expected.worker&&parent===expected.parent);
      }
      // After terminal disposal, validate the newly observed attachment
      // against its own bridge and the original startup receipt.
      const observed=expected?launch:null;
      const snapshot=original(ticket,refresh,Infinity,observed,previewRegistration);
      const proof=hash(snapshot);
      let confirmed=false;
      const registration=call('register',Object.freeze({ticket,registration:snapshot}),()=>{
        check(!confirmed);
        confirmed=original(ticket,refresh,Infinity,observed,snapshot);
        return confirmed;
      });
      check(confirmed&&registration?.registration===proof&&
        registration.seal===seal&&registration.incarnation===incarnation&&
        ticks(registration.created)&&registration.retained===true&&
        (!expected||registration.created===expected.workerCreated));
      const source=Object.create(io);
      if(mode==='startup'){
        const sessionId=profile==='claude-enterprise'?randomUUID():null;
        const {argv}=invocationSpec(profile,{sessionId,command:[io.node,nativeFiles(io).entry]});
        const request={seal,profile,sessionId,argv};
        const receipt=call('invocation',request);
        check(!start&&receipt===hash(request));
        start=Object.freeze({pid,seal,incarnation,invocation:receipt});
        Object.defineProperty(source,supervisedInvocation,{value:Object.freeze({profile,sessionId,argv:hash(argv)})});
      }
      Object.defineProperties(source,{pid:{value:pid},parent:{value:parent},spawn:{value:undefined},
        interactive:{value:()=>mode==='startup'&&call('console',seal)===true},
        consoleReady:{value:()=>false}});
      active=Object.freeze({process:Object.freeze({pid}),created:registration.created,seal,incarnation,
        io:source,writer:mode==='startup'?null:Object.freeze({seal})});
      return active;
    },
    stream(pipe){check(pipe===active);return stream(call,confirm);},
    console(emit){
      const output=new EventEmitter();
      output.writable=true;
      output.write=(line,cb,checkWrite)=>{
        try{check(emit(line,checkWrite)===true);cb();}
        catch{output.writable=false;cb(Error('held'));}
      };
      Object.defineProperty(output,managedWrite,{value:output.write});
      return output;
    },
    child(observed){
      const handle=Object.assign(new EventEmitter(),{pid:observed.pid,exitCode:null,signalCode:null});
      // The supervisor already confirmed this exact startup and retains exit
      // observation. This microtask only publishes its authenticated receipt.
      queueMicrotask(()=>handle.emit('spawn'));
      return handle;
    }
  };
  const host=openManagedWindowsHost(profile,plan,authority,station);
  async function advance(status,more){
    check(!active&&!!terminal&&terminal.state===status.state&&!receipts.includes(terminal.receipt));
    const {seal,receipt}=terminal;
    receipts.push(receipt);
    terminal=null;
    if(more){
      check(!expected&&status.state==='requested'&&!!launch);
      const q=Object.freeze({previous:seal,receipt,...launch});
      const t=await call('observe',q);
      check(t.verified===true&&t.disputed===false&&t.matching===1&&t.previous===seal&&t.receipt===receipt&&
        start?.seal===seal&&t.worker!==launch.pid&&t.worker!==start.pid&&t.worker!==io.pid&&
        t.incarnation!==start.incarnation&&ticks(t.workerCreated)&&BigInt(t.workerCreated)>=BigInt(launch.created)&&
        t.pid===launch.pid&&t.created===launch.created&&positive(t.worker)&&positive(t.parent)&&
        t.worker!==t.parent&&pin(t.seal)&&t.seal!==seal&&pin(t.incarnation));
      check(t.parent===launch.pid||(profile==='opencode-go'&&t.serviceBound===true));
      expected=Object.freeze({...t});
      return;
    }
    const final={binding:hash(plan),receipts:[...receipts]};
    check(call('finish',final)===hash(final));
  }
  return Object.freeze({host,advance});
}

export async function protectedOperator(argv,io,frames){
  try{
    check(argv.length===2&&['check','run'].includes(argv[0])&&
      ['claude-enterprise','opencode-go'].includes(argv[1])&&io.platform==='win32');
    const [mode,profile]=argv;
    const records=nativeFiles(io),name='operator-entry-'+io.pid;
    const record=records.readEvidence(name),seal=hash(record),clock=io.now;
    const windows=Object.create(null);
    let prior=0,elapsed=0;
    const monotonic=io.tick;
    function tick(){
      check(io.tick===monotonic);
      const n=monotonic.call(io);
      check(Number.isSafeInteger(n)&&n>=elapsed);
      elapsed=n;
      return n;
    }
    function now(){
      check(io.now===clock);
      const t=clock();
      check(positive(t)&&t>=prior);
      prior=t;
      return t;
    }
    function valid(issued=1,expires=Infinity,permits=[]){
      check(records.current()&&hash(records.readEvidence(name))===seal);
      for(const window of Object.values(windows)){
        issued=Math.max(issued,window.issued);
        expires=Math.min(expires,window.expires);
      }
      check(record.pid===io.pid&&record.parent===io.parent&&record.profile===profile&&record.mode===mode&&
        record.protected===true&&record.authenticated===true&&record.isolated===true&&record.exclusive===true&&
        pin(record.incarnation)&&pin(record.operator)&&positive(record.issued)&&positive(record.expires)&&
        positive(issued)&&expires>issued);
      if(permits.length){
        const finalTick=tick();
        for(const p of permits){
          check(finalTick>=p.clock.tick&&finalTick-p.clock.firstTick<p.clock.remaining);
          issued=Math.max(issued,p.issued,p.clock.now);
          expires=Math.min(expires,p.expires);
        }
      }
      const t=now();
      check(record.issued<=t&&t<record.expires&&issued<=t&&t<expires);
      return true;
    }
    valid();
    const raw=frames(valid),call=scopedInspections(raw,valid);
    const plan=call('begin',{profile,mode,seal,count:mode==='check'?0:record.count});
    check(hash(plan)===record.plan&&plan.profile===profile&&plan.kind==='contents'&&
      plan.operator===record.operator&&plan.worker!==record.operator&&valid());
    const original=mode==='run'?initialCustody(profile,plan,io,records,raw,valid,now,tick):null;
    check(positive(plan.issued)&&positive(plan.expires));
    windows.plan=Object.freeze({issued:plan.issued,expires:plan.expires});
    const {host,advance}=projection(profile,plan,io,call,original,raw,windows,now);
    const readiness=host.check();
    check(readiness.state==='ready-for-owner-review'&&valid());
    if(mode==='check'){
      // One final sample covers the operator record, plan and the preflight
      // actually validated by host.check(). No second preflight request.
      check(hash(plan)===record.plan&&!!windows.preflight&&valid());
      return readiness;
    }
    check(positive(record.count)&&record.count<=2&&original());
    check((await host.activate()).state==='enrolled'&&valid());
    let status=held;
    for(let i=0;i<record.count;i++){
      const slot=await host.listen();
      check(slot.state==='listening'&&valid());
      status=await slot.outcome;
      check(['requested','skipped','closed'].includes(status.state)&&valid());
      await advance(status,i+1<record.count);
      valid();
    }
    return status;
  }catch{return held;}
}

if(import.meta.main){
  process.exitCode=2;
  if(process.platform==='win32'&&process.execArgv.length===0&&
    !Object.hasOwn(process.env,'NODE_OPTIONS')&&!Object.hasOwn(process.env,'NODE_V8_COVERAGE')&&
    !process.stdin.isTTY&&!process.stdout.isTTY){
    const result=await protectedOperator(process.argv.slice(2),nativePlatform(),valid=>
      operatorFrames((b,o,n)=>readSync(0,b,o,n,null),(b,o,n)=>writeSync(1,b,o,n,null),valid));
    if(result.state!=='held')process.exitCode=0;
  }
}
