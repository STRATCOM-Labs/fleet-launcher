// An existing supervisor must supply a protected, exclusive pair of standard
// streams to both endpoints. No subprocess, service discovery or DLL loader.
import { createHash, randomUUID } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { readSync, writeSync } from 'node:fs';
import { nativePlatform, nativeFiles } from './standalone.mjs';
import { invocationSpec } from './native-pull.mjs';
import { managedWrite, terminalWrite, supervisedInvocation } from './native-host.mjs';
import { openManagedWindowsHost } from './operator-host.mjs';

const held=Object.freeze({state:'held'});
const check=value=>{if(value!==true)throw Error('held');};
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const pin=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x)&&!/^0+$/.test(x);
const positive=x=>Number.isSafeInteger(x)&&x>0;
const maxFrame=8388608;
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
  function send(obj){
    const body=Buffer.from(JSON.stringify(obj));
    check(body.length>0&&body.length<=maxFrame);
    const prefix=Buffer.alloc(4);
    prefix.writeUInt32LE(body.length);
    transfer(write,Buffer.concat([prefix,body]));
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
        (!pending||(!guard&&['ready','preflight','approval','endpoint','worker','installation','peer','console'].includes(action))));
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
          send({id,action:'confirm',payload:ok});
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
function scopedInspections(raw){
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
    try{return raw(action,payload,final);}finally{cache=null;}
  };
}

function projection(profile,plan,io,call){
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
  const authority={
    now:io.now,preflight:()=>call('preflight'),approval:binding=>call('approval',binding),
    reserve:(binding,ticket)=>call('reserve',{binding,ticket}),
    commit:(binding,ticket,receipt)=>call('commit',{binding,ticket,receipt}),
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
      check(call('sign',{key,app,issued,expires},guard)===true);
      return proof;
    },
    Exchange(assertion,guard,cancel){
      check(assertion===proof&&cancel===stop);return call('exchange',null,guard);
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
    installation:()=>call('installation'),refs:()=>call('references'),
    worker:t=>call('worker',t),workerSlot:()=>slot,
    channel(ticket){
      if(active?.seal===ticket.seal)return active;
      const {pid,parent,seal,incarnation,mode}=ticket;
      check(!active&&!terminal);
      if(expected){
        check(mode==='attached'&&seal===expected.seal&&incarnation===expected.incarnation&&
          pid===expected.worker&&parent===expected.parent);
      }
      const registration=call('register',ticket);
      check(registration?.seal===seal&&registration.incarnation===incarnation&&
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
    let prior=0;
    function valid(){
      check(records.current()&&hash(records.readEvidence(name))===seal);
      const t=clock();
      check(io.now===clock&&positive(t)&&t>=prior&&
        record.pid===io.pid&&record.parent===io.parent&&record.profile===profile&&record.mode===mode&&
        record.protected===true&&record.authenticated===true&&record.isolated===true&&record.exclusive===true&&
        pin(record.incarnation)&&pin(record.operator)&&positive(record.issued)&&positive(record.expires)&&
        record.issued<=t&&t<record.expires);
      prior=t;
      return true;
    }
    valid();
    const call=scopedInspections(frames(valid));
    const plan=call('begin',{profile,mode,seal,count:mode==='check'?0:record.count});
    check(hash(plan)===record.plan&&plan.profile===profile&&plan.kind==='contents'&&
      plan.operator===record.operator&&plan.worker!==record.operator&&valid());
    const {host,advance}=projection(profile,plan,io,call);
    const readiness=host.check();
    check(readiness.state==='ready-for-owner-review'&&valid());
    if(mode==='check')return readiness;
    check(positive(record.count)&&record.count<=2);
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
