import { readFileSync } from 'node:fs';
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { operatorFrames, protectedOperator } from './operator-entry.mjs';
import { nativeCommand } from './native-host.mjs';
import { enrollmentFixture } from './enrollment.test.mjs';
import { configured, consolePair, inMemoryPeer, workerHost } from './native-host.test.mjs';

const digest=v=>createHash('sha256').update(JSON.stringify(v)).digest('hex');
function packet(x){
  return rawPacket(JSON.stringify(x));
}
function rawPacket(text){
  const payload=Buffer.from(text);
  const header=Buffer.alloc(4);
  header.writeUInt32LE(payload.length);
  return Buffer.concat([header,payload]);
}
function wire(replies,valid=()=>true){
  let pending=Buffer.concat(replies.map(packet)),sent=Buffer.alloc(0);
  const call=operatorFrames((b,o,n)=>{
    const count=Math.min(3,n,pending.length);
    pending.copy(b,o,0,count);pending=pending.subarray(count);
    return count;
  },(b,o,n)=>{
    const count=Math.min(n,7);
    sent=Buffer.concat([sent,b.subarray(o,o+count)]);
    return count;
  },valid);
  return {call,frames(){
    const out=[];
    while(sent.length){
      const size=sent.readUInt32LE();
      out.push(JSON.parse(sent.subarray(4,size+4)));sent=sent.subarray(size+4);
    }
    return out;
  }};
}
test('protected framing handles split bytes and read-only reentry during final guard',()=>{
  const w=wire([{id:1,state:'guard',value:null},{id:2,state:'ok',value:true},{id:1,state:'ok',value:true}]);
  assert.equal(w.call('output','approved\n',()=>w.call('ready')),true);
  assert.deepEqual(w.frames().map(x=>[x.id,x.action]),[[1,'output'],[2,'ready'],[1,'confirm']]);
});
for(const fault of ['withdrawn','truncated','serial','unguarded','denied','reentrant']){
  test('protected framing retires channel after '+fault,()=>{
    const r={id:fault==='serial'?2:1,state:fault==='unguarded'?'ok':'guard',value:null};
    const w=wire(fault==='truncated'?[]:[r],()=>fault!=='withdrawn');
    assert.throws(()=>w.call('output','only',()=>fault==='reentrant'?w.call('open'):fault!=='denied'));
    assert.throws(()=>w.call('ready'));
    if(fault==='denied')assert.equal(w.frames().at(-1).payload,false);
  });
}


// The simulated peer counts physical frames exactly like the managed loop.
// Only asynchronous fixture replies are completed in memory after framing.
function boundedLink(valid,backend,counts,encodeOpen){
  const guarded=new Set(['sign','exchange','listen','open','skip','output','view','advance','terminal']);
  const delayed=new Map();
  let incoming=Buffer.alloc(0),last=0,pending=null;
  function reply(id,state,value){
    assert.equal(incoming.length,0);
    incoming=packet({id,state,value});
  }
  function handle(q,confirmed){
    const value=backend(q.action,q.payload,confirmed?()=>true:undefined);
    if(value instanceof Promise){
      delayed.set(q.id,value);
      reply(q.id,'ok',{deferred:q.id});
    }else if(q.action==='open'&&encodeOpen){
      assert.equal(incoming.length,0);
      incoming=rawPacket(encodeOpen({id:q.id,state:'ok',value}));
    }else reply(q.id,'ok',value);
  }
  const link=operatorFrames((b,o,n)=>{
    const count=Math.min(n,incoming.length);
    incoming.copy(b,o,0,count);
    incoming=incoming.subarray(count);
    return count;
  },(b,o,n)=>{
    assert.equal(b.readUInt32LE(o),n-4);
    const q=JSON.parse(b.subarray(o+4,o+n));
    if(q.action==='confirm'){
      assert.equal(q.id,pending.id);
      assert.equal(q.payload,true);
      assert.ok(last-q.id<512);
      counts.max=Math.max(counts.max,last-q.id);
      const original=pending;
      pending=null;
      handle(original,true);
    }else{
      assert.equal(q.id,++last);
      counts.total=last;
      assert.ok(last<=1000000);
      if(guarded.has(q.action)){
        assert.equal(pending,null);
        pending=q;
        reply(q.id,'guard',null);
      }else handle(q,false);
    }
    return n;
  },valid);
  return (...args)=>{
    const value=link(...args);
    if(value?.deferred&&delayed.has(value.deferred)){
      const answer=delayed.get(value.deferred);
      delayed.delete(value.deferred);
      return answer;
    }
    return value;
  };
}

async function setup(profile,mode,fault="",attached,initial,follow,encodeOpen){
  let rig=initial??attached??await configured(profile);
  const {p,root}=rig,io=attached?rig.native:rig.io;
  const f=enrollmentFixture(profile,'contents',rig.x.installation);
  inMemoryPeer(rig,io,attached?'attached':'startup',{});
  const grant=JSON.parse(p.lookup(root+'bridge-'+io.pid+'.evidence').data);
  const {endpoint,incarnation,pid,parent,expires}=grant;
  let ticket={mode:grant.mode,seal:digest(grant),endpoint,incarnation,pid,parent,expires};
  const source=Object.create(io);
  Object.defineProperties(source,{pid:{value:pid+100},parent:{value:parent+200},spawn:{value:undefined}});
  const file=root+'operator-entry-'+source.pid+'.evidence';
  const record={pid:source.pid,parent:source.parent,operator:f.plan.operator,incarnation:digest('operator instance'),
    plan:digest(f.plan),profile,mode,count:fault.startsWith("cold")?2:1,issued:99900,expires:125000,isolated:true,exclusive:true,
    protected:true,authenticated:fault!=='unverified'};
  const publish=()=>p.put(file,JSON.stringify(record));
  publish();
  const calls=[],control=[];let approved;
  let reserved=false,opened=false,peer=true,ack,waiting=false;
  const launch={pid:810,created:'638730000000000011',confirmed:true,isolated:true};
  const queue=[Buffer.from(JSON.stringify({open:ticket.seal})+'\n')];
  let receiving=false,polls=0;
  async function feed(){
    for await(const frame of rig.input)queue.push(frame);
    queue.push(Buffer.from('{"finish":true}\n'));
  }
  let total=0,max=0;
  const frames=valid=>(action,value,guard)=>{
    assert.ok(++total<=1000000);
    const original=guard;
    if(guard)guard=()=>{
      const base=total;
      const ok=original();
      max=Math.max(max,total-base);
      assert.ok(max<512);
      return ok;
    };
    if(!['ready','installation','peer','preflight','approval','endpoint'].includes(action))calls.push(action);
    if(!['ready','preflight','approval','installation','peer','endpoint'].includes(action))assert.ok(valid());
    if(action==='view')return f.source.app.view(value,guard);
    if(action==='advance')return f.source.app.commit(value,guard);
    if(action==='output'&&value.includes('"binding')&&fault==='writer')peer=false;
    if(guard)assert.equal(guard(),true);
    switch(action){
      case 'begin':return f.plan;
      case 'preflight':return f.gate;
      case 'approval':return f.auth;
      case 'ready':return true;
      case 'reserve':if(reserved)return false;reserved=true;return true;
      case 'sign':return true;
      case 'references':return {ledger:'one',journal:'two',repository:f.plan.github.repositoryId};
      case 'refs':return true;
      case 'exchange':return f.facts.expires;
      case 'installation':return f.facts;
      case 'commit':return value.receipt;
      case 'endpoint':return ticket;
      case 'register':
        if(fault==='interrupted')throw Error('uncertain');
        return {seal:value.seal,incarnation:fault==='swap'?digest('other'):value.incarnation,
        retained:true,created:value.mode==="startup"?"638730000000000001":"638730000000000021"};
      case 'invocation':
        approved=value;waiting=true;
        assert.equal(value.seal,ticket.seal);
        if(profile==='claude-enterprise')assert.equal(value.argv[1],value.sessionId);
        else assert.equal(value.sessionId,null);
        return fault==='invocation'?digest('other'):digest(value);
      case 'listen':if(fault==='withdrawn'){record.exclusive=false;publish();}return true;
      case 'pending':return true;
      case 'accept':return fault!=='lost';
      case 'peer':case 'console':return peer;
      case 'poll':
        assert.ok(++polls<1024);
        if(attached&&!receiving){receiving=true;void feed();}
        return queue.shift()?.toString('base64')??null;
      case 'output':rig.output.write(value,()=>{});return true;
      case 'control':{
        const data=JSON.parse(value);
        control.push(data);
        if(data.state){
          ack=digest(['peer-end/v1',ticket.seal,data.state,data.challenge]);
          if(fault==='lost-ack')throw Error('held');
          const received=fault==='wrong-ack'?digest('other'):ack;
          queue.push(Buffer.from(JSON.stringify({ack:received})+'\n'));
        }
        return true;
      }
      case 'skip':{
        assert.ok(waiting&&!opened&&value.seal===ticket.seal&&value.invocation===digest(approved));
        waiting=false;
        if(fault==='skip-loss')throw Error('held');
        return fault==='skip-wrong'?digest('other'):digest(['no-launch/v1',value.seal,value.invocation,value.challenge]);
      }
      case 'terminal':
        assert.equal(value.receipt,ack);
        if(fault==='lost-terminal')throw Error('held');
        peer=false;
        return ack;
      case 'finish':
        return fault==='lost-final'?null:digest(value);
      case 'observe':{
        assert.ok(opened);
        assert.equal(value.receipt,ack);
        assert.equal(value.pid,launch.pid);
        const previous=ticket.seal;
        if(follow){
          return follow().then(original=>{
            attached=rig=original;
            peer=true;
            const native=original.native;
            inMemoryPeer(original,native,'attached',{});
            const a=JSON.parse(p.lookup(root+'bridge-'+native.pid+'.evidence').data);
            const {pid,parent,mode,endpoint,incarnation,expires}=a;
            ticket={pid,parent,mode,endpoint,incarnation,expires,seal:digest(a)};
            queue.push(Buffer.from(JSON.stringify({open:ticket.seal})+'\n'));
            return {...value,verified:true,disputed:false,matching:1,seal:ticket.seal,incarnation,
              worker:pid,parent,serviceBound:profile==='opencode-go',workerCreated:'638730000000000021'};
          });
        }
        ticket={...ticket,endpoint:digest('fresh'),seal:digest('observed'),mode:'attached',incarnation:digest('new'),pid:512,parent:launch.pid};
        if(fault==='cold-timeout')throw Error('held');
        if(fault==='cold-swap')ticket.parent++;
        if(fault==='cold-alias'||fault==='cold-alias-ticks'){
          ticket.pid=launch.pid;
          ticket.parent=877;
        }
        if(fault==='cold-incarnation')ticket.incarnation=incarnation;
        return {...value,previous,verified:true,seal:ticket.seal,incarnation:ticket.incarnation,
          disputed:fault==='cold-disputed',matching:fault==='cold-replacement'?2:1,
          serviceBound:fault.startsWith('cold-alias'),worker:ticket.pid,parent:ticket.parent,
          workerCreated:fault==='cold-alias-ticks'?launch.created:'638730000000000021',created:fault==='cold-created'?'1':launch.created};
      }
      case 'worker':return workerHost(io).workerLaunch.attest(value);
      case 'open':
        assert.deepEqual(value.args,approved.argv);
        opened=true;waiting=false;
        if(initial)initial.io.spawn(value.image,value.args,{cwd:value.cwd});
        {
          const seal=ticket.seal,invocation=digest(approved);
          const receipt=digest(['worker-start/v1',seal,invocation,launch.pid,launch.created]);
          const answer={seal,invocation,...launch,receipt};
          if(fault==='launch-seal')answer.seal=digest('other seal');
          if(fault==='launch-invocation')answer.invocation=digest('other invocation');
          if(fault==='launch-ticks')answer.created='638730000000000012';
          if(fault==='launch-pid')answer.pid++;
          if(fault==='launch-extra')answer.ignored=true;
          if(fault==='launch-receipt')delete answer.receipt;
          if(fault==='launch-alias'){
            answer.pid=ticket.pid;
            answer.receipt=digest(['worker-start/v1',seal,invocation,answer.pid,answer.created]);
          }
          return answer;
        }
      case 'dispose':return fault!=='disposal';
      case 'cancel':return true;
      case 'close':return fault!=='close-refused';
      default:throw Error('unexpected action');
    }
  };
  const stats={total:0,max:0};
  const link=follow||encodeOpen?(valid=>boundedLink(valid,frames(valid),stats,encodeOpen)):frames;
  return {run:()=>protectedOperator([mode,profile],source,link),calls,control,waiting:()=>waiting,opened:()=>opened,counts:()=>stats};
}
for(const profile of ['claude-enterprise','opencode-go']){
  test(profile+' protected command checks readiness without enrollment or effects',async()=>{
    const s=await setup(profile,'check');
    assert.equal((await s.run()).state,'ready-for-owner-review');
    assert.ok(s.calls.every(k=>['begin','ready','preflight'].includes(k)));
  });
  for(const fault of ['none','unverified','swap','withdrawn','lost','invocation']){
    test(profile+' protected command supervised startup '+fault,async()=>{
      const s=await setup(profile,'run',fault);
      const result=await s.run();
      assert.equal(result.state,fault==='none'?'requested':'held',s.calls.slice(-15).join(','));
      assert.equal(s.opened(),fault==='none');
      if(fault==='none'){
        assert.equal(s.control.at(-1).state,'requested');
        assert.ok(s.calls.indexOf('listen')<s.calls.indexOf('accept'));
      }
      if(fault==='unverified')assert.equal(s.calls.length,0);
      if(fault==='swap')assert.ok(!s.calls.includes('listen'));
      if(['lost','withdrawn'].includes(fault)){
        assert.equal((await s.run()).state,'held');
        assert.equal(s.calls.filter(x=>x==='register').length,1);
      }
    });
  }
}

for(const profile of ['claude-enterprise','opencode-go']){
  for(const fault of ['none','writer']){
    test(profile+' operator entry attached original output '+fault,async()=>{
      const rig=await consolePair(profile);
      const s=await setup(profile,'run',fault,rig);
      const result=await s.run();
      assert.equal(result.state,fault==='none'?'closed':'held',s.calls.slice(-8).join(','));
      const disclosed=rig.lines.filter(x=>x.result?.content?.length===2);
      assert.equal(disclosed.length,fault==='none'?2:0);
      assert.equal(rig.journal().filter(e=>e.kind==='consume').length,fault==='none'?2:1);
      assert.equal(s.calls.filter(x=>x==='dispose').length,1);
      assert.ok(s.control.every(x=>!Object.hasOwn(x,'jsonrpc')));
    });
  }
}

for(const profile of ['claude-enterprise','opencode-go']){
  for(const fault of ['interrupted','lost-ack','wrong-ack','lost-terminal','lost-final','disposal','cold-timeout','cold-swap','cold-created','cold-alias','cold-alias-ticks','cold-incarnation','cold-disputed','cold-replacement']){
    test(profile+' protected terminal receipt '+fault,async()=>{
      const s=await setup(profile,'run',fault);
      assert.equal((await s.run()).state,'held');
      assert.equal(s.calls.filter(a=>a==='register').length,1);
      assert.equal(s.calls.filter(a=>a==='open').length,fault==='interrupted'?0:1);
      assert.equal(s.calls.filter(a=>a==='finish').length,fault==='lost-final'?1:0);
      assert.equal(s.calls.filter(a=>a==='observe').length,fault.startsWith('cold')?1:0);
      if(fault.startsWith('cold'))assert.equal(s.calls.filter(a=>a==='listen').length,1);
      assert.equal((await s.run()).state,'held');
      assert.equal(s.calls.filter(a=>a==='register').length,1);
    });
  }
}

for(const profile of ['claude-enterprise','opencode-go']){
  test(profile+' operator entry cold launch then observed attachment and two tasks',async t=>{
    let observed,finish,release,entry;
    const available=new Promise(resolve=>{observed=resolve;});
    const fixture=new Promise(resolve=>{release=resolve;});
    const rig=await consolePair(profile,profile==='opencode-go',false,false,async initial=>{
      entry=await setup(profile,'run','cold-ok',null,initial,()=>{
        assert.equal(initial.p.calls.length,1);
        assert.equal(entry.calls.filter(s=>s==='terminal').length,1);
        observed({state:'requested'});
        return fixture;
      });
      finish=entry.run();
      return Promise.race([available,finish]);
    });
    release(rig);
    const result=await finish;
    assert.equal(result.state==='closed'?'closed':entry.calls.slice(-12).join(','),'closed');
    assert.equal(rig.p.calls.length,1);
    assert.equal(rig.journal().filter(e=>e.kind==='consume').length,2);
    assert.equal(entry.calls.filter(s=>s==='terminal').length,2);
    assert.equal(entry.calls.filter(s=>s==='dispose').length,2);
    assert.equal(entry.calls.at(-1),'finish');
    const {total,max}=entry.counts();
    t.diagnostic('bounded '+profile+' '+total+' '+max);
    assert.ok(total<=1000000&&max>0&&max<512);
  });
}

// A reserved launch is never replayed when the original control channel loses
// a terminal challenge, the worker acknowledgement or its confirmation.
for(const profile of ['claude-enterprise','opencode-go']){
  for(const fault of ['ok','missing','wrong']){
    test(profile+' original control client terminal response '+fault,async()=>{
      const rig=await configured(profile),{io}=rig;
      inMemoryPeer(rig,io,'startup',{});
      const grant=JSON.parse(rig.p.lookup(rig.root+'bridge-'+io.pid+'.evidence').data);
      const seal=digest(grant),challenge=digest('single challenge');
      const requested={state:'requested',challenge};
      const ack=digest(['peer-end/v1',seal,'requested',challenge]);
      const sent=[];
      io.connectOperator=async()=>({
        write(data,done){sent.push(JSON.parse(data));done();},
        async *[Symbol.asyncIterator](){
          yield Buffer.from(JSON.stringify({accepted:seal})+'\n');
          yield Buffer.from(JSON.stringify(requested)+'\n');
          if(fault!=='missing')yield Buffer.from(JSON.stringify({confirmed:fault==='ok'?ack:digest('other')})+'\n');
        },
        destroy(){this.destroyed=true;}
      });
      const result=await nativeCommand([profile],io);
      assert.equal(result.state,fault==='ok'?'requested':'held');
      assert.deepEqual(sent,[{open:seal},{ack}]);
    });
  }
}

for(const profile of ['claude-enterprise','opencode-go']){
  for(const mode of ['skip','skip-loss','skip-wrong']){
    test(profile+' original restricted worker completion '+mode,async()=>{
      const rig=await consolePair(profile);
      const {lane,p,x,consent,root}=rig;
      lane.session=p.permit.session;
      rig.setup.operator=consent.operator=digest(x.manifest);
      rig.rig.put();
      p.put(root+profile+'.operator',JSON.stringify(x.manifest));
      p.put(root+profile+'.operator.sha256',rig.setup.operator);
      p.put(root+'alpha-startup.evidence',JSON.stringify(consent));
      const count=p.calls.length;
      const s=await setup(profile,'run',mode,undefined,rig);
      const r=await s.run();
      assert.equal(r.state,mode==='skip'?'skipped':'held',s.calls.slice(-10).join(','));
      assert.equal(s.opened(),false);
      assert.equal(s.waiting(),false);
      assert.equal(p.calls.length,count);
      assert.equal(s.calls.filter(a=>a==='skip').length,1);
      assert.equal(s.calls.filter(a=>a==='terminal').length,mode==='skip'?1:0);
      assert.equal((await s.run()).state,'held');
      assert.equal(s.calls.filter(a=>a==='skip').length,1);
    });
  }
}

for(const profile of ["claude-enterprise","opencode-go"]){
  for(const fault of ['launch-seal','launch-invocation','launch-ticks','launch-pid',
    'launch-receipt','launch-alias','launch-extra','close-refused']){
    test(profile+' managed worker conformance '+fault,async()=>{
      const s=await setup(profile,'run',fault);
      assert.equal((await s.run()).state,'held');
      assert.equal(s.calls.filter(a=>a==='open').length,1);
      assert.equal(s.calls.filter(a=>a==='terminal').length,fault==='close-refused'?1:0);
      assert.equal(s.calls.includes('finish'),false);
      assert.equal((await s.run()).state,'held');
      assert.equal(s.calls.filter(a=>a==='register').length,1);
      assert.equal(s.calls.filter(a=>a==='open').length,1);
    });
  }
}


for(const count of [511,512]){
  test('managed worker conformance nested reads '+count,()=>{
    const nested=Array.from({length:count},(_,i)=>({id:i+2,state:'ok',value:true}));
    const w=wire([{id:1,state:'guard',value:null},...nested,{id:1,state:'ok',value:true}]);
    const send=()=>w.call('view',{},()=>{
      for(let i=0;i<count;i++)assert.equal(w.call('ready'),true);
      return true;
    });
    if(count===511)assert.equal(send(),true);
    else assert.throws(send);
  });
}

for(const body of [
  '{"id":1,"state":"held","state":"ok","value":true}',
  '{"id":1,"state":"ok","value":false,"value":true}',
  '{"id":1,"state":"ok","value":true,"id":1}',
  '\uFEFF{"id":1,"state":"ok","value":true}',
  '{"value":true,"id":1,"state":"ok"}'
]){
  test('managed worker rejects ambiguous response '+digest(body).slice(0,8),()=>{
    let bytes=Buffer.from(body);
    const prefix=Buffer.alloc(4);
    prefix.writeUInt32LE(bytes.length);
    bytes=Buffer.concat([prefix,bytes]);
    const call=operatorFrames((b,o,n)=>{
      const count=bytes.copy(b,o,0,n);
      bytes=bytes.subarray(count);
      return count;
    },(b,o,n)=>n,()=>true);
    assert.throws(()=>call('ready'));
    assert.throws(()=>call('ready'));
  });
}

test('managed worker conformance shared WindowsEntry byte examples',()=>{
  const source=readFileSync(new URL('./WindowsEntry.cs',import.meta.url),'utf8');
  function vector(name){
    const prefix='private const string Wire'+name+' = "';
    const rows=source.split(prefix);
    assert.equal(rows.length,2);
    const hex=rows[1].split('";')[0];
    assert.match(hex,/^(?:[A-F0-9]{2})+$/);
    const b=Buffer.from(hex,'hex');
    assert.equal(b.readUInt32LE(0),b.length-4);
    return b;
  }
  let replies=Buffer.concat(['Guard','Live','Started'].map(vector));
  const outgoing=[];
  const request=operatorFrames((b,o,n)=>{
    const count=Math.min(replies.length,n,11);
    replies.copy(b,o,0,count);
    replies=replies.subarray(count);
    return count;
  },(b,o,n)=>{
    const count=Math.min(13,n);
    outgoing.push(b.subarray(o,o+count));
    return count;
  },()=>true);
  const seal='1'.repeat(64),invocation='2'.repeat(64),pid=810,created='638730000000000011';
  const reply=request('open',{image:'sample',args:[],cwd:'fixture'},()=>request('peer',seal));
  assert.deepEqual(reply,{seal,invocation,pid,created,confirmed:true,isolated:true,
    receipt:digest(['worker-start/v1',seal,invocation,pid,created])});
  assert.equal(replies.length,0);
  assert.deepEqual(Buffer.concat(outgoing),Buffer.concat(['Open','Peer','Confirm'].map(vector)));
});

test('managed worker conformance distinct skip local preserves the receipt field',()=>{
  // Static check only. The Windows build must also compile this method.
  const source=readFileSync(new URL('./WindowsEntry.cs',import.meta.url),'utf8');
  const body=source.split('private static WorkerOutcome RunWorker(')[1]?.split('\n        }')[0];
  assert.ok(body);
  const local=body.match(/\bstring\s+(\w+)\s*=\s*Hash\(Canonical\(new\[\]\{"no-launch\/v1",seal,invocation,challenge\}\)\)/)?.[1];
  const launched=body.match(/\bstring\s+(\w+)\s*=\s*Started\(/)?.[1];
  assert.ok(local&&launched);
  assert.notEqual(local,launched);
  const compact=body.replace(/\s+/g,'');
  assert.ok(compact.includes('Send(slot,new{seal,invocation,state="skipped",receipt='+local+'});'));
  assert.ok(compact.includes('returnnewWorkerOutcome("skipped",null,'+local+');'));
});

for(const profile of ['claude-enterprise','opencode-go']){
  for(const key of ['confirmed','isolated','\\u0063onfirmed','isolat\\u0065d']){
    test(profile+' managed worker duplicate launch field '+key,async()=>{
      let replies=0;
      const encodeOpen=frame=>{
        replies++;
        const field=JSON.parse('"'+key+'"');
        return JSON.stringify(frame).replace('"'+field+'":true','"'+key+'":false,"'+field+'":true');
      };
      const s=await setup(profile,'run','',undefined,undefined,undefined,encodeOpen);
      const result=await s.run();
      assert.equal(replies,1);
      assert.equal(result.state,'held');
      assert.equal(s.control.some(x=>x.state==='requested'),false);
      assert.equal((await s.run()).state,'held');
      assert.equal(s.calls.filter(a=>a==='register').length,1);
      assert.equal(s.calls.filter(a=>a==='open').length,1);
      assert.ok(!s.calls.some(a=>['terminal','observe','finish'].includes(a)));
    });
  }
}
