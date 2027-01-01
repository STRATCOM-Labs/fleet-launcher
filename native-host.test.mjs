import { allocation } from './storage.test.mjs';
// In-memory only. No native client, process, network or filesystem access.
import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { createHash } from 'node:crypto';
import { serveLines } from './native-host.mjs';

const sha=x=>createHash('sha256').update(x).digest('hex');
const digest=x=>sha(JSON.stringify(x));
const profiles=['claude-enterprise','opencode-go'];
function transport(chunks){
  const frames=[],lines=[],trace=[];
  const input=Object.assign(new EventEmitter(),{
    async *[Symbol.asyncIterator](){for(const chunk of chunks)yield Buffer.from(chunk);}
  });
  const output=Object.assign(new EventEmitter(),{
    write(line,callback){lines.push(line);queueMicrotask(()=>{trace.push('flush');callback();});}
  });
  const pull={
    async handle(frame){
      frames.push(frame);trace.push('frame');
      return frame.id===undefined?null:{jsonrpc:'2.0',id:frame.id,result:{}};
    },
    async disconnect(){trace.push('closed');}
  };
  return {input,output,frames,lines,trace,pull,run:()=>serveLines(input,output,pull)};
}
test('fragmented native lines preserve Unicode and finish a reply before another frame',async()=>{
  const text='{"jsonrpc":"2.0","id":1,"method":"☀"}\n{"method":"note"}\n{"id":2}\n';
  const t=transport(Array.from(Buffer.from(text),b=>[b]));
  await t.run();
  assert.equal(t.frames[0].method,'☀');
  assert.deepEqual(t.trace,['frame','flush','frame','frame','flush','closed']);
  assert.deepEqual(t.lines.map(v=>JSON.parse(v).id),[1,2]);
  assert.ok(t.lines.every(v=>v.endsWith('\n')&&v.split('\n').length===2));
});
for(const [kind,bad] of [
  ['duplicate','{"a":1,"a":2}\n'],['nested','{"p":[{"a":0,"\\u0061":1}]}\n'],
  ['truncated','{"id":1}'],['invalid',[0xff,10]],['bom',[239,187,191,123,125,10]],
  ['oversize','{"id":"'+'x'.repeat(65536)+'"}\n'],['empty','\n'],['nonrecord','[]\n']
])test('no disclosure after '+kind+' frame',async()=>{
  const t=transport([bad]);
  assert.equal((await t.run()).state,'held');
  assert.deepEqual(t.trace,['closed']);
  assert.deepEqual(t.lines,[]);
});
test('repeated keys in separate objects are allowed',async()=>{
  const t=transport(['{"items":[{"task":1},{"task":2}],"id":1}\n']);
  await t.run();assert.equal(t.frames.length,1);
});
test('failed write does not advance to the next request',async()=>{
  const t=transport(['{"id":1}\n{"id":2}\n']);
  t.output.write=(line,cb)=>cb(Error('lost'));
  assert.equal((await t.run()).state,'held');
  assert.deepEqual(t.trace,['frame','closed']);
});
test('error replies are terminal',async()=>{
  const t=transport(['{"id":1}\n{"id":2}\n']);
  t.pull.handle=async f=>({id:f.id,error:{code:-32600,message:'invalid'}});
  assert.equal((await t.run()).state,'held');
  assert.equal(t.lines.length,1);
});

import { provision } from './built-in-operator.test.mjs';
import { enrollPull } from './native-host.mjs';

async function ready(profile,change=()=>{}){
  const x=await provision(profile,false);
  const channel=profile===profiles[0]?'claude-stdio':'opencode-stdio';
  Object.assign(x.s.lane,{channel,selector:null});
  x.proof.selector=null;
  x.manifest.lanes[0].standing.channel=channel;
  x.station.policyPin=()=>digest(x.manifest);
  const claim=x.station.claim;
  x.station.claim=async(...args)=>{
    const d=await claim(...args);
    const status=d.status;
    d.status=async q=>({...await status(q),channel});
    // The independently corroborated projection for this synthetic profile.
    d.correlation=async q=>({owner:args[1],session:x.p.permit.session,client:x.p.lane.config,
      operation:q.entry.operation,task:q.entry.task,binding:q.binding,previous:q.previous,stage:q.stage,
      message:digest(['native',q.binding]),authenticated:true,independent:true});
    d.receipt=async q=>{
      const proof={stage:q.stage,binding:q.binding,previous:q.previous,authenticated:true,durable:true,
        independent:true,receipt:digest(['receipt',q]),result:q.stage==='complete'?digest(['result',q.binding]):null};
      x.receipts.set(q.binding+q.stage,digest({query:q,proof}));
      return proof;
    };
    change(d);
    return d;
  };
  const port=await enrollPull(profile,x.station);
  let serial=0;
  const ask=(action,body={})=>port.exchange({action,owner:port.owner,serial:++serial,...body});
  return {x,port,ask};
}
for(const profile of profiles){
  test(profile+' original authenticated stdio consumer consumes once per pull and refills',async()=>{
    const {x,ask,port}=await ready(profile);
    for(let i=0;i<2;i++){
      assert.equal((await ask('check')).session,port.session);
      const {task,delivery}=await ask('pull');
      assert.equal(sha(task.content),x.register.assignments[i].entry.task);
      const {operation}=delivery.entry,{binding}=delivery;
      let previous=delivery.entry.receipt;
      for(const stage of ['pickup','complete']){
        const result=null;
        const {proof}=await ask('observe',{stage,operation,binding,previous,result});
        const r=await ask('reconcile',{operation});
        assert.equal(r.entry.stage,stage);
        assert.equal(r.entry.receipt,proof.receipt);
        previous=proof.receipt;
      }
    }
    assert.equal((await ask('pull')).state,'empty');
    await ask('disconnect');
    assert.equal(x.s.transfers.length,0);
    assert.equal(x.s.history.filter(e=>e.stage==='complete').length,2);
  });
  for(const mode of ['concurrent','duplicate','late','wrong','withdraw','lost','missing']){
    test(profile+' pull holds '+mode,async()=>{
      const {x,ask}=await ready(profile,d=>{if(mode==='missing')d.observation=()=>null;});
      if(mode==='concurrent'){
        const results=await Promise.allSettled([ask('pull'),ask('pull')]);
        assert.equal(results.filter(r=>r.status==='fulfilled').length,0);
        return;
      }
      if(mode==='lost'){
        x.s.branches.get(x.s.lane.refId).loseReply=true;
        await assert.rejects(ask('pull'));
        await assert.rejects(ask('pull'));
        assert.equal(x.s.history.filter(e=>e.stage==='claimed').length,1);
        return;
      }
      const {delivery}=await ask('pull');
      const {binding,entry:{operation,receipt:previous}}=delivery;
      if(mode==='withdraw')x.controller.abort();
      if(mode==='late')await ask('disconnect');
      if(mode==='duplicate')await assert.rejects(ask('pull'));
      else await assert.rejects(ask('observe',{stage:'pickup',operation,binding,
        previous:mode==='wrong'?sha('different'):previous,result:null}));
      await assert.rejects(ask('pull'));
      assert.equal(x.s.history.at(-1).stage,'intent');
      assert.equal(x.s.transfers.length,0);
    });
  }
}

import { sampleRoute,sampleTool } from './native-observation.test.mjs';
import { invocationSpec } from './native-pull.mjs';
import { bootstrapNative } from './native-host.mjs';
import { fixture } from './standalone.test.mjs';

function localRig(profile){
  const p=fixture(profile),{io}=p;
  const root=p.state.slice(0,-5);
  io.node='C:\\Example\\node.exe';
  io.pid=81;
  io.parent=p.permit.parent;
  p.put(io.node,'synthetic node');
  const entry=io.packageDir+'\\native-host.mjs';
  const members={};
  for(const name of ['native-host','native-observation','native-pull','standalone','operator-authority','built-in-operator',
    'authority','claim-ledger','delivery','storage','github-app']){
    p.put(io.packageDir+'\\'+name+'.mjs','synthetic '+name);
    members[name+'.mjs']=sha('synthetic '+name);
  }
  const sessionId=profile===profiles[0]?'1ff49ce8-a58b-4d15-9eb3-8e974fc88444':null;
  const spec=invocationSpec(profile,{sessionId,command:[io.node,entry]});
  const role=p.lane.role,level=p.lane.level,lane=p.lane.lane;
  const channel=profile===profiles[0]?'claude-stdio':'opencode-stdio';
  const {boot,console:consolePin}=p.permit;
  const setup={version:1,profile,lane,channel,role,level,policy:p.permit.policy,boot,console:consolePin,
    operation:p.permit.operation,config:p.lane.config,issued:99900,expires:108000,
    authorized:true,authenticated:true,protected:true,legacyFenced:true,exclusive:true,
    included:true,quota:true,fallback:false,paused:false,capacity:true,reviewed:true,
    nativeEvidence:true,independent:true,scope:sha('approved scope'),operator:sha('roster'),
    node:sha('synthetic node'),members,server:digest(spec.server),prompt:sha(spec.prompt)};
  const put=()=>{
    p.put(root+'native.json',JSON.stringify(setup));p.put(root+'native.sha256',digest(setup));
  };
  put();
  return {p,io,setup,put,run:()=>bootstrapNative([profile],io)};
}
for(const profile of profiles){
  for(const key of ['profile','channel','node','prompt','server','approval','legacy','missing']){
    test(profile+' refuses native startup without exact '+key,async()=>{
      const x=localRig(profile);
      if(key==='approval')x.setup.authorized=false;
      else if(key==='legacy')x.setup.legacyFenced=false;
      else if(key!=='missing')x.setup[key]=sha('other');
      x.put();
      assert.equal((await x.run()).state,'held');
      assert.equal(x.p.calls.length,0);
    });
  }
}

import { nativeCommand, openNativeOperator } from './native-host.mjs';
// The simulated operator is outside the native and worker IO objects.
const operators=new WeakMap();
function workerHost(io){
  const host={workerLaunch:{
    attest:target=>({...target,operator:sha('operator'),worker:sha('worker'),incarnation:sha('worker boundary'),
      authenticated:true,exclusive:true,isolated:true,restricted:true,inherited:false,issued:99900,expires:108000}),
    open(image,args,options,guard){assert.equal(guard(),true);return io.spawn(image,args,options);}
  }};
  return host;
}
const startup=(profile,io)=>openNativeOperator(profile,operators.get(io),workerHost(io)).startup(io);
async function configured(profile){
  const rig=localRig(profile),{p,io,setup}=rig;
  const x=await provision(profile,false);
  operators.set(io,{githubApp:x.installation.app});
  const a=x.manifest.lanes[0];
  const lane=a.lane,standing=a.standing;
  const root=p.state.slice(0,-5);
  Object.assign(lane,{role:p.lane.role,policy:p.permit.policy,channel:setup.channel,selector:null,session:null});
  Object.assign(standing,{role:p.lane.role,policy:p.permit.policy,channel:setup.channel});
  for(const entry of [...x.s.history,...x.register.assignments.map(x=>x.entry)])entry.role=p.lane.role;
  const space=allocation(x.s.history,lane.approval);
  for(const [name,value] of space.nodes)p.files.set(name,{data:null,ino:value.ino,dev:value.dev,nlink:1n});
  p.fs.statfsSync=space.source.fs.statfsSync;
  p.put(root+'storage.evidence',JSON.stringify(space.plan));
  p.put(root+'storage-proof.evidence',JSON.stringify(space.source.proof()));
  setup.issued=standing.issued;setup.operator=digest(x.manifest);
  rig.put();
  p.put(root+profile+'.operator',JSON.stringify(x.manifest));
  p.put(root+profile+'.operator.sha256',setup.operator);
  const consent={profile,approval:lane.approval,channel:setup.channel,operator:setup.operator,
    nativeConfig:setup.config,server:setup.server,prompt:setup.prompt,executable:setup.node,
    authorized:true,automatic:true,authenticated:true,parent:io.parent,expires:setup.expires};
  p.put(root+'alpha-startup.evidence',JSON.stringify(consent));
  return {x,rig,root,io,p,setup,lane,consent};
}
for(const profile of profiles){
  test(profile+' actual native command requires verified inputs, opens once and refuses ambiguous restart',async()=>{
    const {io,p}=await configured(profile);
    assert.equal((await startup(profile,io)).state,'requested');
    assert.equal(p.calls.length,1);
    const {args,options}=p.calls[0];
    assert.equal(options.shell,false);
    assert.equal(options.stdio,'inherit');
    if(profile==='claude-enterprise'){
      assert.equal(args[0],'--session-id');
      assert.match(args[1],/^[a-f0-9-]{36}$/);
      assert.equal(args[3],'--mcp-config');
    }else assert.deepEqual(args,[]);
    assert.equal((await startup(profile,io)).state,'held');
    assert.equal(p.calls.length,1);
    p.present();
    assert.equal((await startup(profile,io)).state,'skipped');
    assert.equal(p.calls.length,1);
  });
}

async function consolePair(profile,shared=false,multi=false,issuer=false,command=null){
  const rig=multi?await rosterPair(profile):await configured(profile),{p,x,root,io,lane,setup}=rig;
  const automatic=issuer==='capture'||issuer==='capture-first'||issuer==='acquire';
  if(automatic){
    setup.capture=issuer==='acquire'?'native-v2':'native-v1';
    if(multi){rig.group.lanes[1].capture=setup.capture;rig.refresh();}else rig.rig.put();
  }
  assert.equal((await (command?command(rig):startup(profile,io))).state,'requested');
  p.present();
  const ticket=JSON.parse(p.lookup(p.state+'\\alpha.native').data);
  const native={...io,parent:shared?877:p.permit.pid,pid:841,interactive:()=>false};
  const nativeId=profile===profiles[0]?p.calls[0].args[1]:'session-example';
  const spec=invocationSpec(profile,{sessionId:profile===profiles[0]?nativeId:null,
    command:[io.node,io.packageDir+'\\native-host.mjs']});
  const {route,user}=sampleRoute(profile,ticket.registration,p.permit,native.parent,nativeId,spec.prompt);
  const acquiredGo=issuer==='acquire' && profile==='opencode-go';
  const model={id:'approved',providerID:'included'};
  if(acquiredGo){
    route.origin.modelPin=digest(model);
    route.origin.locationPin=digest({workspace:'example'});
  }
  const lease={worker:native.pid,route:digest(route),first:digest(user),version:1,operator:setup.operator,approval:lane.approval,channel:setup.channel,
    registration:ticket.registration,session:p.permit.session,receipt:p.permit.receipt,parent:native.parent,
    created:p.permit.created,boot:p.permit.boot,console:p.permit.console,custody:sha('custody'),
    source:profile===profiles[0]?'claude-session':'opencode-session',exclusive:true,priorClear:true,
    legacyFenced:true,authenticated:true,historyVerified:true,approved:true,reviewed:true,supported:true,
    included:true,fallback:false,quota:true,capacity:true,paused:false,clear:true,goActive:0,predecessor:null,
    expires:setup.expires,github:x.installation.policy,
    limits:{limit:3000,writes:200,points:4000,floor:10}};
  const put=(key,o)=>p.put(root+key+'.evidence',JSON.stringify(o));
  const sourceIO={...io,parent:901,pid:902,interactive:()=>false};
  const source={policy:digest(setup),operator:setup.operator,approval:lane.approval,worker:native.pid,
    parent:native.parent,pid:sourceIO.pid,issuer:sourceIO.parent,incarnation:sha('external issuer'),
    authenticated:true,independent:true,exclusive:true,authorized:true,registration:ticket.registration,
    session:route.session,receipt:route.receipt,instance:route.instance,service:route.service,origin:route.origin,
    nativeId,issued:setup.issued,expires:setup.expires};
  async function project(stage,data){
    put('issuer-'+sourceIO.pid,{...source,stage,data});
    const result=await nativeCommand(['project',profile],sourceIO);
    assert.equal(result.state,'projected');
  }
  async function hook(event,parent=native.parent){
    const stdin={isTTY:false,async *[Symbol.asyncIterator](){
      const bytes=Buffer.from(JSON.stringify({...event,extra:'discard-me'})+'\n');
      yield bytes.subarray(0,7);yield bytes.subarray(7);
    }};
    return nativeCommand(['hook','claude-enterprise'],{...native,parent,pid:955},stdin);
  }
  if(issuer){
    const inputs=Object.fromEntries(Object.entries(lease).slice(Object.keys(lease).indexOf('custody')));
    delete inputs.source;
    if(automatic){
      const go=profile==='opencode-go';
      put('alpha-host',{operator:setup.operator,approval:lane.approval,worker:native.pid,parent:native.parent,
        instance:route.instance,service:route.service,registration:ticket.registration,
        session:p.permit.session,receipt:p.permit.receipt,console:p.permit.console,
        authenticated:true,independent:true,attached:true,original:true,
        ...(acquiredGo?{projectID:route.origin.projectID,locationPin:route.origin.locationPin,first:digest(user)}:{}),
        nativeId,agent:go?route.origin.agent:null,modelPin:go?route.origin.modelPin:null,
        pending:issuer==='capture-first',lease:inputs});
      if(issuer!=='acquire')put('alpha-session',go?{id:nativeId,projectID:'project',locationPin:sha('location')}:
        {hook_event_name:'SessionStart',session_id:nativeId});
      if(go&&issuer!=='capture-first'&&issuer!=='acquire')put('alpha-user',user);
    }else await project('enroll',{lease:inputs,user:issuer==='initial'?null:user});
  }else{
    put('alpha-lease',lease);put('alpha-route',route);put('alpha-first',user);
  }
  let link,sibling;
  if(multi){
    link={policy:digest(rig.group),parent:native.parent,pid:native.pid,lane:lane.lane,
      route:digest(route),authenticated:true};
    put('worker-841',link);
    sibling={...route,nativeId:profile===profiles[0]?p.calls[1].args[1]:'sibling',
      session:sha('sibling session'),registration:sha('other registration'),
      console:rig.second.console,receipt:sha('other receipt'),instance:sha('other instance')};
    if(automatic){
      const other=JSON.parse(p.lookup(root+'alpha-host.evidence').data);
      const above=JSON.parse(p.lookup(root+'beta.permit').data);
      Object.assign(above,{state:'present',attached:true,pid:811,created:sibling.created,
        receipt:sibling.receipt,session:sibling.session});
      p.put(root+'beta.permit',JSON.stringify(above));
      sibling.client=811;sibling.parent=811;
      if(profile===profiles[0])sibling.registration=digest(['enroll/v1',sibling.boot,above.operation,sibling.nativeId]);
      put('beta-host',{...other,approval:rig.second.approval,worker:842,parent:sibling.parent,
        instance:sibling.instance,registration:sibling.registration,session:sibling.session,
        receipt:sibling.receipt,console:sibling.console,nativeId:sibling.nativeId,
        lease:{...other.lease,custody:sha('sibling custody')}});
      const otherFirst=JSON.parse(p.lookup(root+'alpha-session.evidence').data);
      put('beta-session',profile===profiles[0]?{...otherFirst,session_id:sibling.nativeId}:{...otherFirst,id:sibling.nativeId});
      if(user)put('beta-user',user);
    }
    put('beta-route',sibling);
    put('beta-lease',{...lease,worker:842,route:digest(sibling),session:sibling.session,console:sibling.console,
      registration:sibling.registration,receipt:sibling.receipt,approval:rig.second.approval,custody:sha('sibling custody')});
    put('worker-842',{...link,route:digest(sibling),lane:'beta',pid:842});
  }
  const quota={custody:lease.custody,approval:lane.approval,scope:setup.scope,external:true,
    included:true,paced:true,remaining:4800,resetAt:109000,expires:setup.expires};
  put('alpha-quota',quota);

  let t=100000;
  native.now=()=>t;native.tick=()=>t-99000;native.uptime=()=>(t-p.permit.bootStart)/1000;
  const lines=[],input=new EventEmitter(),output=new EventEmitter();
  let ready;
  function flushed(){return new Promise(resolve=>{ready=resolve;});}
  output.write=(line,cb)=>{
    lines.push(JSON.parse(line));cb();
    if(ready){const resolve=ready;ready=null;setImmediate(resolve);}
  };
  let i=0;
  const frame=(method,params)=>Buffer.from(JSON.stringify({jsonrpc:'2.0',id:++i,method,params})+'\n');
  const tool=(name,args={})=>frame('tools/call',{name,arguments:args});
  const journal=()=>x.s.branches.get(lane.journalRefId).body.events;
  function observe(blocks,n){
    const event=sampleTool(route,blocks,'call-'+n);
    if(acquiredGo)event.assistant.model=model;
    fixture.changeNative?.(event);
    const {binding}=JSON.parse(blocks[1].text);
    if(automatic){
      fixture.observed=profile===profiles[0]?event:event.assistant;
      if(issuer!=='acquire')put('tool-'+binding,fixture.observed);
    }
    else if(issuer)fixture.observation=event;else put('native-'+binding,event);
    return digest(['native-message/v1',profile,nativeId,...(profile===profiles[0]?
      ['call-'+n]:['original','reply-call-'+n,'call-'+n])]);
  }
  const fixture={...rig,hook,project,link,sibling,route,user,observe,flushed,native,lease,lines,journal,put,input,output,quota,
    run:()=>openNativeOperator(profile,operators.get(io)).attached(native,input,output)};
  native.waitAsync=(word,index,value,ms)=>{
    t+=ms;
    fixture.wait?.(word);
    return {async:true,value:Promise.resolve(word[0]?'ok':'timed-out')};
  };
  input[Symbol.asyncIterator]=async function*(){
    yield frame('initialize',{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'example',version:'1'}});
    yield Buffer.from('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');
    for(let n=0;n<2;n++){
      const before=flushed();
      yield tool('fleet_pull');
      await before;
      const blocks=lines.at(-1)?.result?.content;
      if(blocks?.length!==2)return;
      const {operation,binding}=JSON.parse(blocks[1].text);
      const consume=journal().find(e=>e.kind==='consume'&&e.data.binding===binding);
      const task=sha(blocks[0].text),message=observe(blocks,n);
      if(issuer==='acquire' && profile===profiles[0])await hook(fixture.observed);
      if(task!==consume.data.entry.task)throw Error('wrong task');
      for(const stage of ['pickup','complete']){
        const previous=x.s.history.at(-1).receipt;
        const result=stage==='pickup'?null:sha('independent result '+n);
        const event={operator:setup.operator,approval:lane.approval,owner:consume.owner,
          session:p.permit.session,client:lane.config,operation,task,binding,previous,stage,
          message,authenticated:true,independent:true,durable:true,
          receipt:digest([operation,stage]),result};
        fixture.event?.(event);
        if(automatic){
          const facts={sessionID:nativeId,toolID:'call-'+n,initial:user?.id??null,service:route.service,
            observation:digest(fixture.observed),owner:consume.owner,operation,task,binding,
            stage,previous,durable:true,independent:true,authenticated:true,receipt:event.receipt,result};
          if(acquiredGo)facts.messageID=fixture.observed.id;
          fixture.outcome?.(facts);
          if(!fixture.defer?.(facts))put('outcome-'+stage+'-'+binding,facts);
        }else if(issuer){
          await project(stage,{native:fixture.observation,source:{operation,binding,owner:consume.owner,
            task,previous,receipt:event.receipt,durable:true,result}});
        }else put(stage+'-'+binding,event);
        const next=flushed();
        yield tool(stage==='pickup'?'fleet_pickup':'fleet_complete',{operation,binding});
        await next;
      }
    }
  };
  return fixture;
}
for(const profile of profiles){
  for(const empty of [false,true])test(profile+' command lifecycle two tasks from one pull loop, initially empty='+empty,async()=>{
    const f=await consolePair(profile);
    let waited=0;
    if(empty){
      const history=f.x.s.history.splice(0),table=f.x.register.assignments.splice(0);
      f.wait=()=>{
        waited++;
        f.x.s.history.push(...history);
        f.x.register.assignments.push(...table);
        const b=f.x.s.branches.get(f.lane.refId);
        b.body.revision++;b.head=digest(b.body).slice(0,40);
      };
    }
    const result=await f.run();
    assert.equal(result.state,'closed',JSON.stringify([f.lines.length,f.journal().map(e=>e.kind)]));
    assert.equal(waited,empty?1:0);
    assert.equal(f.lines.length,7);
    assert.equal(f.journal().filter(e=>e.kind==='consume').length,2);
    const complete=f.journal().filter(e=>e.kind==='record'&&e.data.query.stage==='complete');
    assert.deepEqual(complete.map(e=>e.data.proof.result),[sha('independent result 0'),sha('independent result 1')]);
    assert.equal(f.p.calls.length,1);
    assert.equal((await f.run()).state,'held');
    assert.equal(f.journal().filter(e=>e.kind==='consume').length,2);
  });
  for(const mode of ['session','boot','quota','lost','receipt','withdraw','cancel']){
    test(profile+' command lifecycle holds '+mode,async()=>{
      const f=await consolePair(profile);
      if(mode==='session'||mode==='boot'){f.lease[mode]=sha('replacement');f.put('alpha-lease',f.lease);}
      if(mode==='quota'){f.quota.remaining=0;f.put('alpha-quota',f.quota);}
      if(mode==='lost')f.x.s.branches.get(f.lane.refId).loseReply=true;
      if(mode==='receipt')f.event=e=>{e.previous=sha('other');};
      if(mode==='withdraw')f.event=()=>{f.lease.clear=false;f.put('alpha-lease',f.lease);};
      if(mode==='cancel'){
        f.x.s.history.length=0;f.x.register.assignments.length=0;
        f.wait=()=>f.input.emit('close');
      }
      assert.equal((await f.run()).state,'held');
      assert.ok(f.journal().filter(e=>e.kind==='consume').length<=1);
      assert.equal(f.journal().filter(e=>e.kind==='record').length,0);
    });
  }
}

for(const profile of profiles){
  test(profile+' pending pull permits distinct read-only ping while waiting',async()=>{
    const f=await consolePair(profile);
    const history=f.x.s.history.splice(0),table=f.x.register.assignments.splice(0);
    let wake,refresh;
    const pending=new Promise(resolve=>{wake=resolve;});
    f.native.waitAsync=()=>{
      wake();return {async:true,value:new Promise(resolve=>{refresh=resolve;})};
    };
    f.native.tick=()=>refresh?1250:1000;
    f.native.now=()=>refresh?100250:100000;
    f.input[Symbol.asyncIterator]=async function*(){
      yield Buffer.from('{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"example","version":"1"}}}\n');
      yield Buffer.from('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');
      yield Buffer.from('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fleet_pull"}}\n');
      await pending;
      yield Buffer.from('{"jsonrpc":"2.0","id":2,"method":"ping"}\n');
      assert.equal(f.lines.at(-1).id,2);
      assert.equal(f.journal().some(e=>e.kind==='consume'),false);
      f.x.s.history.push(...history);
      f.x.register.assignments.push(...table);
      const b=f.x.s.branches.get(f.lane.refId);
      b.body.revision++;b.head=digest(b.body).slice(0,40);
      refresh('timed-out');
      await f.flushed();
    };
    const r=await f.run();
    assert.equal(r.state,'closed',JSON.stringify([f.lines.length,[f.lines.map(l=>[l.id,!!l.error]),f.journal().map(e=>e.kind)]]));
    assert.deepEqual(f.lines.map(l=>l.id),[0,2,1]);
    assert.ok(f.lines.every(l=>l.result));
    assert.equal(f.journal().filter(e=>e.kind==='consume').length,1);
  });
}

import { nativePort } from './native-host.mjs';
for(const profile of profiles){
  test(profile+' proof boundary returns the exact immutable persisted result without a mutable port',async()=>{
    const f=await consolePair(profile);
    const {port}=await nativePort(f.native,operators.get(f.io));
    let serial=0;
    const ask=(action,args={})=>port.exchange({action,serial:++serial,owner:port.owner,...args});
    const {delivery,task}=await ask('pull');
    const {entry,binding}=delivery;
    const message=f.observe([{type:'text',text:task.content},{type:'text',text:JSON.stringify({operation:entry.operation,binding})}],0);
    let previous=entry.receipt;
    for(const stage of ['pickup','complete']){
      const record={operator:f.setup.operator,approval:port.approval,owner:port.owner,session:port.session,
        client:f.lane.config,operation:entry.operation,task:entry.task,binding,previous,stage,
        message,authenticated:true,independent:true,durable:true,
        receipt:digest([binding,stage]),result:stage==='complete'?sha('retained'):null};
      f.put(stage+'-'+binding,record);
      const pair=await ask('observe',{stage,operation:entry.operation,binding,previous,result:null});
      const retained=f.journal().find(e=>e.kind==='record'&&e.data.query.stage===stage).data;
      assert.deepEqual(pair.proof,retained.proof);
      assert.equal(Object.isFrozen(pair),true);
      assert.equal(Object.isFrozen(pair.proof),true);
      assert.equal(Object.isFrozen(port),true);
      const substitute={...pair.proof,result:sha('conflicting result')};
      assert.equal(Reflect.set(pair.proof,'result',substitute.result),false);
      assert.equal(Reflect.set(pair,'proof',substitute),false);
      assert.equal(Reflect.set(port,'exchange',async()=>({...pair,proof:substitute})),false);
      assert.equal(pair.proof.result,record.result);
      previous=pair.proof.receipt;
    }
    assert.equal(f.journal().filter(e=>e.kind==='consume').length,1);
    await ask('disconnect');
  });
  test(profile+' proof boundary rechecks external result after durable write, before refill',async()=>{
    const f=await consolePair(profile);
    let original,substituted=false;
    f.event=e=>{if(e.stage==='complete')original={...e};};
    const send=f.x.installation.transport.send;
    f.x.installation.transport.send=async(...args)=>{
      const result=await send(...args);
      const tail=f.journal().at(-1);
      if(!substituted && original && tail?.kind==='commit'&&tail.data.entry.stage==='complete'){
        substituted=true;
        f.put('complete-'+original.binding,{...original,result:sha('replacement')});
      }
      return result;
    };
    const out=await f.run();
    assert.equal(substituted,true);
    assert.equal(f.journal().filter(e=>e.kind==='consume').length,1);
    assert.equal(out.state,'held');
  });
}

for(const profile of profiles){
  for(const mode of profile==='opencode-go'?['revoked','parent','quota','busy','storage','valid','sdk-agent','sdk-model','sdk-created','sdk-stable']:['revoked','parent','quota','busy','storage','valid']){
    test(profile+' delayed disclosure revalidates the original lane after a ping flush '+mode,async()=>{
      const sdk=mode.startsWith('sdk-');
      const f=sdk?(await exactGo('ok')).f:await consolePair(profile);
      const history=f.x.s.history.splice(0),table=f.x.register.assignments.splice(0);
      let wake,refresh,done,afterFlush=false,observed=false;
      if(sdk)f.sessionInfo=info=>{
        if(afterFlush){
          observed=true;
          if(mode==='sdk-agent')info.agent='other';
          if(mode==='sdk-model')info.model={id:'other',providerID:'included'};
          if(mode==='sdk-created')info.time.created++;
        }
        return info;
      };
      const pending=new Promise(resolve=>{wake=resolve;});
      const flushed=new Promise(resolve=>{done=resolve;});
      f.native.waitAsync=()=>{
        wake();
        return {async:true,value:new Promise(resolve=>{refresh=resolve;})};
      };
      f.native.tick=()=>refresh?1250:1000;
      f.native.now=()=>refresh?100250:100000;
      f.input[Symbol.asyncIterator]=async function*(){
        yield Buffer.from('{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"example","version":"1"}}}\n');
        yield Buffer.from('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');
        yield Buffer.from('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fleet_pull"}}\n');
        await pending;
        yield Buffer.from('{"jsonrpc":"2.0","id":2,"method":"ping"}\n');
        await flushed;
      };
      const write=f.output.write;
      f.output.write=(line,cb)=>{
        const id=JSON.parse(line).id;
        if(id===1)setImmediate(done);
        if(id!==2)return write(line,cb);
        f.x.s.history.push(...history);
        f.x.register.assignments.push(...table);
        const b=f.x.s.branches.get(f.lane.refId);
        b.body.revision++;b.head=digest(b.body).slice(0,40);
        refresh('timed-out');
        setImmediate(()=>{
          afterFlush=true;
          if(mode==='revoked'){f.lease.clear=false;f.put('alpha-lease',f.lease);}
          if(mode==='storage')f.p.files.delete(f.root+'storage-proof.evidence');
          if(mode==='parent')f.native.parent++;
          if(mode==='quota'){f.quota.included=false;f.put('alpha-quota',f.quota);}
          if(mode==='busy'){f.p.permit.idle=false;f.p.writePermit();}
          write(line,cb);
        });
      };
      await f.run();
      assert.equal(f.journal().filter(e=>e.kind==='consume').length,1);
      assert.deepEqual(f.lines.map(l=>l.id),mode==='valid'||mode==='sdk-stable'?[0,2,1]:[0,2]);
      if(sdk){
        assert.ok(observed);
        assert.equal(f.x.s.history.at(-1).stage,'intent');
        const retained=digest(f.journal());
        const count=f.lines.filter(l=>l.result?.content?.length===2).length;
        afterFlush=false;
        assert.equal((await f.run()).state,'held');
        assert.equal(digest(f.journal()),retained);
        assert.equal(f.lines.filter(l=>l.result?.content?.length===2).length,count);
      }
    });
  }
  test(profile+' changed message during evidence capture blocks pickup',async()=>{
    const f=await consolePair(profile);
    const original=f.p.fs.closeSync;
    let key,count=0;
    f.event=e=>{if(e.stage==='pickup')key=f.root+'pickup-'+e.binding+'.evidence';};
    f.p.fs.closeSync=fd=>{
      const node=f.p.handles.get(fd);original(fd);
      if(key && f.p.lookup(key)===node && ++count===1){
        const row=JSON.parse(node.data);
        node.data=Buffer.from(JSON.stringify({...row,message:sha('changed')}));
      }
    };
    assert.equal((await f.run()).state,'held');
    assert.ok(count>0);
    assert.equal(f.journal().filter(e=>e.kind==='consume').length,1);
    assert.equal(f.journal().filter(e=>e.kind==='record').length,0);
  });
}

for(const profile of profiles){
  test(profile+' changed message during next pull withholds the next reservation and claim',async()=>{
    const f=await consolePair(profile);
    let original,changed=false;
    f.event=e=>{if(e.stage==='complete'&&!original)original={...e};};
    const send=f.x.installation.transport.send;
    f.x.installation.transport.send=async(...args)=>{
      const result=await send(...args);
      if(!changed && original && f.lines.length===4){
        changed=true;
        f.put('complete-'+original.binding,{...original,result:sha('post-terminal substitution')});
      }
      return result;
    };
    assert.equal((await f.run()).state,'held');
    assert.equal(changed,true);
    assert.equal(f.x.s.history.filter(e=>e.stage==='claimed').length,1);
    assert.equal(f.journal().filter(e=>e.kind==='reserve'&&e.data.entry.stage==='claimed').length,1);
    assert.equal(f.journal().filter(e=>e.kind==='consume').length,1);
  });
}

import { createNativePull } from './native-pull.mjs';
for(const profile of profiles){
  test(profile+' proof boundary catches a changed result after parent verification',async()=>{
    const f=await consolePair(profile);
    const {port,authorizeWrite}=await nativePort(f.native,operators.get(f.io));
    let changed=false;
    const pull=createNativePull(profile,{...port,async exchange(q){
      const pair=await port.exchange(q);
      if(q.action!=='observe'||q.stage!=='complete')return pair;
      changed=true;
      return Object.freeze({...pair,proof:Object.freeze({...pair.proof,result:sha('post-verification replacement')})});
    }});
    const result=await serveLines(f.input,f.output,pull,authorizeWrite);
    assert.equal(changed,true);
    assert.equal(result.state,'held');
    assert.equal(f.lines.filter(x=>x.result?.content?.length===2).length,1);
    assert.equal(f.journal().filter(x=>x.kind==='consume').length,1);
    assert.equal(f.x.s.history.filter(x=>x.stage==='claimed').length,1);
  });
}

for(const profile of profiles){
  test(profile+' native event changed after enrollment stops before pickup',async()=>{
    const f=await consolePair(profile);
    f.changeNative=e=>{if(e.assistant)e.assistant.content[0].state.content[0].text='wrong';else e.session_id='wrong';};
    assert.equal((await f.run()).state,'held');
    assert.equal(f.journal().filter(x=>x.kind==='record').length,0);
    assert.equal(f.journal().filter(x=>x.kind==='consume').length,1);
  });
  test(profile+' native event route drift prevents claim',async()=>{
    const f=await consolePair(profile);
    f.put('alpha-route',{...f.route,instance:sha('substitute')});
    assert.equal((await f.run()).state,'held');
    assert.equal(f.journal().length,0);
  });
}
test('OpenCode service parent requires independent enrollment and exact initial user message',async()=>{
  const f=await consolePair(profiles[1],true);
  assert.equal((await f.run()).state,'closed');
  assert.equal(f.journal().filter(x=>x.kind==='consume').length,2);
  const bad=await consolePair(profiles[1],true);
  bad.user.text='substitute';bad.lease.first=digest(bad.user);
  bad.put('alpha-first',bad.user);bad.put('alpha-lease',bad.lease);
  assert.equal((await bad.run()).state,'held');
  assert.equal(bad.journal().length,0);
});

async function rosterPair(profile){
  const f=await configured(profile),{p,x,root,io,setup,lane,consent}=f;
  const unit=p.put(root+'work\\beta');
  const beta={...p.lane,lane:'beta',operation:sha('second'),workspaceId:unit.dev+':'+unit.ino};
  p.roster.lanes.push(beta);
  p.pin();
  const second={...lane,lane:'beta',console:sha('second-console'),fds:[3,4,5],approval:sha('other grant'),
    refId:'SeparateLedger',journalRefId:'SeparateJournal',queue:sha('other queue')};
  const otherConsent={...consent,approval:second.approval};
  const extra={...setup,lane:'beta',console:second.console,operation:beta.operation};
  const first=x.manifest.lanes[0];
  const standing={...first.standing,lane:'beta',queue:second.queue};
  x.manifest.lanes.push({lane:second,standing});
  const group={version:2,capacity:2,budget:2*lane.budget,lanes:[setup,extra]};
  const refresh=()=>{
    for(const row of x.manifest.lanes){
      row.lane.policy=row.standing.policy=p.permit.policy;
      row.standing.capacity=2;
    }
    for(const a of group.lanes){a.policy=p.permit.policy;a.operator=digest(x.manifest);}
    consent.operator=otherConsent.operator=setup.operator;
    p.put(root+'beta.permit',JSON.stringify({...p.permit,console:extra.console,operation:beta.operation,native:p.nativeFor(beta)}));
    p.put(root+'native.json',JSON.stringify(group));p.put(root+'native.sha256',digest(group));
    p.put(root+'alpha-startup.evidence',JSON.stringify(consent));
    p.put(root+'beta-startup.evidence',JSON.stringify(otherConsent));
    p.put(root+profile+'.operator',JSON.stringify(x.manifest));
    p.put(root+profile+'.operator.sha256',setup.operator);
    p.put(root+'group.evidence',JSON.stringify({policy:digest(group),operator:setup.operator,
      authorized:true,partitioned:true,paused:false,expires:setup.expires}));
  };
  refresh();
  io.consoleReady=fds=>fds.join(',')==='3,4,5';
  const launch=io.spawn;
  io.spawn=(...args)=>{const child=launch(...args);child.pid+=p.calls.length-1;return child;};
  return {...f,refresh,group,second,otherConsent};
}
for(const profile of profiles){
  for(const kind of ['valid','capacity','overlap','console','ref','withdrawn','budget','consent','stream']){
    test(profile+' multiplex '+kind,async()=>{
      const f=await rosterPair(profile);
      if(kind==='overlap')f.second.fds[1]=0;
      if(kind==='capacity')f.group.capacity=1;
      if(kind==='budget')f.group.budget--;
      if(kind==='ref')f.second.refId=f.lane.journalRefId;
      if(kind==='console')f.second.console=f.lane.console;
      if(kind==='consent')f.otherConsent.authorized=false;
      if(kind==='stream')f.io.consoleReady=()=>false;
      f.refresh();
      if(kind==='withdrawn'){
        const open=f.io.spawn;
        f.io.spawn=(...args)=>{const child=open(...args);f.p.put(f.root+'group.evidence','{}');return child;};
      }
      const result=await startup(profile,f.io);
      assert.equal(result.state,kind==='valid'?'requested':'held');
      assert.equal(f.p.calls.length,kind==='valid'?2:kind==='withdrawn'?1:0);
      if(kind==='valid'){
        assert.equal(f.p.calls[0].options.stdio,'inherit');
        assert.deepEqual(f.p.calls[1].options.stdio,[3,4,5]);
        assert.equal((await startup(profile,f.io)).state,'held');
        assert.equal(f.p.calls.length,2);
      }
    });
  }
}

for(const mode of ['capture-existing','capture-first','confirmed','missing','lost','substitution','existing','withdrawn','quota','busy','uncorrelated','wrong-service','remote','wrong-endpoint','late','handoff','withdraw-late','unverified','unavailable','revoked','redirect','missing-auth']){
  test('OpenCode instruction gate '+mode,async()=>{
    const accepts=['confirmed','late','handoff','capture-first'].includes(mode);
    const f=await consolePair('opencode-go',true,false,mode==='capture-first'||mode==='capture-existing'?'capture-first':accepts?'initial':false);
    let ping,waited=0;
    const init=new Promise(resolve=>{ping=resolve;});
    if(mode==='handoff'){
      const frames=f.input[Symbol.asyncIterator];
      f.input[Symbol.asyncIterator]=async function*(){
        let n=0;
        for await(const frame of frames()){
          yield frame;
          if(++n===2)yield Buffer.from('{"jsonrpc":"2.0","id":97,"method":"ping"}\n');
        }
      };
      const write=f.output.write;
      f.output.write=(line,cb)=>{
        write(line,cb);
        if(JSON.parse(line).id===97)ping();
      };
    }
    const wait=f.native.waitAsync;
    if(mode==='late'||mode==='withdraw-late')f.native.waitAsync=(...args)=>{
      const result=wait(...args);
      return {async:true,value:result.value.then(async state=>{
        assert.equal(f.journal().length,0);
        if(++waited===2){
          if(mode==='late')await f.project('initial',{user:f.user});
          else f.put('alpha-lease',{...f.lease,clear:false});
        }
        return state;
      })};
    };
    f.lease.first=null;
    if(!accepts&&mode!=='capture-existing')f.put('alpha-lease',f.lease);
    if(mode==='capture-existing')f.put('alpha-user',f.user);
    const pin={operator:f.setup.operator,approval:f.lane.approval,registration:f.lease.registration,
      custody:f.lease.custody,session:f.lease.session,route:f.lease.route,service:f.route.service,
      instruction:f.setup.prompt,original:true,authorized:true,included:true,empty:true,expires:f.lease.expires};
    f.put('alpha-instruction',pin);
    if(!['existing','capture-existing'].includes(mode)&&!accepts)f.put('alpha-first',null);
    if(mode==='quota'){f.quota.included=false;f.put('alpha-quota',f.quota);}
    if(mode==='busy'){f.p.permit.idle=false;f.p.writePermit();}
    let calls=0;
    const url='http://127.0.0.1:39101';
    const sdk={client:sha('approved client'),service:sha('approved service'),package:sha('approved package'),
      endpoint:sha(url),route:f.lease.route,incarnation:f.route.service,
      registration:f.lease.registration,approval:f.lane.approval,authorized:true,authenticated:true,
      closureVerified:true,localOnly:true,retries:false,redirect:false,expires:f.lease.expires};
    if(mode==='wrong-service')sdk.incarnation=sha('other');
    if(mode==='unverified')sdk.closureVerified=false;
    if(mode==='redirect')sdk.redirect=true;
    if(mode==='missing-auth')sdk.authenticated=false;
    f.put('alpha-sdk',sdk);
    const client={session:{prompt:async body=>{
      calls++;
      assert.deepEqual(body,{sessionID:f.route.nativeId,text:f.user.text});
      if(mode==='lost')throw Error('uncertain');
      if(mode==='withdrawn')f.put('alpha-instruction',{...pin,authorized:false});
      if(['late','withdraw-late','missing'].includes(mode))return;
      if(mode==='handoff'){assert.equal(f.lines[0]?.id,1);await init;}
      if(mode==='capture-first'){f.put('alpha-user',f.user);return;}
      if(accepts){await f.project('initial',{user:f.user});return;}
      f.put('alpha-confirmed',{route:mode==='uncorrelated'?sha('other'):pin.route,
        reservation:digest(pin),authenticated:true,original:true,user:mode==='substitution'?
          {...f.user,text:'other'}:f.user});
    }}};
    let constructed=0;
    const endpoint={url:mode==='remote'?'https://example.invalid':mode==='wrong-endpoint'?url+'0':url};
    if(mode!=='unavailable')f.native.sdk=async pins=>{
      assert.equal(pins.client,sdk.client);
      const opaque=Object.freeze({});
      return {Service:{
        async discover(){if(mode==='revoked')f.put('alpha-sdk',{});return endpoint;},
        headers(e){assert.equal(e,endpoint);return opaque;}
      },OpenCode:{make(o){
        constructed++;
        assert.equal(o.baseUrl,url);
        assert.equal(o.headers,opaque);
        return client;
      }}};
    };
    const out=await f.run();
    assert.equal(out.state,accepts?'closed':'held');
    if(mode==='late')assert.equal(waited,2);
    assert.equal(f.journal().filter(x=>x.kind==='consume').length,accepts?2:0);
    assert.equal(calls,['capture-first','confirmed','late','withdraw-late','handoff','lost','missing','withdrawn','substitution','uncorrelated'].includes(mode)?1:0);
    assert.equal(constructed,calls);
    assert.equal((await f.run()).state,'held');
    assert.equal(calls,['capture-first','confirmed','late','withdraw-late','handoff','lost','missing','withdrawn','substitution','uncorrelated'].includes(mode)?1:0);
  });
}

for(const profile of profiles){
  for(const mode of ['ok','duplicate','cross','withdrawn','worker']){
    test(profile+' multiworker '+mode,async()=>{
      const f=await consolePair(profile,false,true);
      if(mode==='duplicate'){
        f.sibling.nativeId=f.route.nativeId;
        f.put('beta-route',f.sibling);
      }
      if(mode==='cross')f.put('worker-841',{...f.link,lane:'beta'});
      if(mode==='worker')f.put('worker-841',{...f.link,route:sha('stale')});
      if(mode==='withdrawn')f.event=()=>f.put('group',{});
      const result=await f.run();
      assert.equal(result.state,mode==='ok'?'closed':'held');
      assert.equal(f.journal().filter(x=>x.kind==='consume').length,mode==='ok'?2:mode==='withdrawn'?1:0);
      assert.equal(f.journal().filter(x=>x.kind==='record'&&x.data.query.stage==='complete').length,mode==='ok'?2:0);
    });
  }
}

for(const profile of profiles){
  for(const kind of ['evidence','session','authority','quota']){
    test(profile+' pending handoff rejects changed '+kind+' after final proof exchange',async()=>{
      const f=await consolePair(profile);
      const {port,authorizeWrite}=await nativePort(f.native,operators.get(f.io));
      const pull=createNativePull(profile,port);
      let changed=false,terminal;
      f.event=e=>{if(e.stage==='complete')terminal={...e};};
      const barrier={disconnect:pull.disconnect,async handle(frame){
        const result=await pull.handle(frame);
        if(frame.params?.name==='fleet_complete'&&!changed){
          assert.equal(JSON.parse(result.result.content[0].text).state,'complete');
          changed=true;
          if(kind==='evidence')f.put('complete-'+terminal.binding,{...terminal,result:sha('too late')});
          if(kind==='session')f.put('alpha-route',{...f.route,instance:sha('another')});
          if(kind==='authority')f.put('alpha-lease',{...f.lease,clear:false});
          if(kind==='quota')f.put('alpha-quota',{...f.quota,included:false});
        }
        return result;
      }};
      const out=await serveLines(f.input,f.output,barrier,authorizeWrite);
      assert.equal(changed,true);
      assert.equal(out.state,'held');
      assert.deepEqual(f.lines.map(l=>l.id),[1,2,3]);
      const records=f.journal().filter(x=>x.kind==='record'&&x.data.query.stage==='complete');
      assert.equal(records.length,1);
      assert.equal(records[0].data.proof.result,terminal.result);
      assert.equal(f.journal().filter(x=>x.kind==='consume').length,1);
      assert.equal(f.x.s.history.filter(x=>x.stage==='claimed').length,1);
    });
  }
}

for(const profile of profiles){
  for(const kind of ['cold','present','missing','same-ref','bad-repository','extra','matching']){
    test(profile+' original lane preflight '+kind,async()=>{
      const f=await configured(profile),{p,x,root,io,lane,setup,consent}=f;
      if(kind==='present'||kind==='matching'){
        assert.equal((await startup(profile,io)).state,'requested');
        p.present();
      }
      if(kind==='cold'||kind==='present')lane.session=sha('other session');
      if(kind==='matching')lane.session=p.permit.session;
      if(kind==='missing')delete lane.session;
      if(kind==='same-ref')lane.journalRefId=lane.refId;
      if(kind==='bad-repository')lane.repositoryId=lane.journalRefId;
      if(kind==='extra')lane.implicit=true;
      setup.operator=consent.operator=digest(x.manifest);
      f.rig.put();
      p.put(root+profile+'.operator',JSON.stringify(x.manifest));
      p.put(root+profile+'.operator.sha256',setup.operator);
      p.put(root+'alpha-startup.evidence',JSON.stringify(consent));
      const count=p.calls.length,before=p.journal.length;
      assert.equal((await startup(profile,io)).state,kind==='matching'?'skipped':'held');
      assert.equal(p.calls.length,count);
      assert.equal(p.journal.length,before);
    });
  }
}

for(const profile of profiles){
  for(const kind of ['valid','untrusted','ambiguous','service','session','issuer','route','tool','proof','extra']){
    test(profile+' protected issuer '+kind,async()=>{
      const f=await configured(profile),{p,root,lane,setup}=f;
      assert.equal((await startup(profile,f.io)).state,'requested');
      p.present();
      const worker=819,go=profile===profiles[1],parent=go?511:p.permit.pid;
      const io={...f.io,pid:954,parent:965,interactive:()=>false};
      const registration=JSON.parse(p.lookup(p.state+'\\alpha.native').data).registration;
      const nativeId=go?'original-session':p.calls[0].args[1];
      const spec=invocationSpec(profile,{sessionId:go?null:nativeId,command:[io.node,io.packageDir+'\\native-host.mjs']});
      const {user,route}=sampleRoute(profile,registration,p.permit,parent,nativeId,spec.prompt);
      const put=(n,v)=>p.put(root+n+'.evidence',JSON.stringify(v));
      const get=n=>JSON.parse(p.lookup(root+n+'.evidence').data);
      const lease={custody:sha('custody'),exclusive:true,priorClear:true,legacyFenced:true,authenticated:true,
        historyVerified:true,approved:true,reviewed:true,supported:true,included:true,fallback:false,quota:true,
        capacity:true,paused:false,clear:true,goActive:0,predecessor:null,expires:setup.expires,
        github:f.x.installation.policy,
        limits:{limit:3000,writes:200,points:4000,floor:10}};
      const grant={policy:digest(setup),operator:setup.operator,approval:lane.approval,worker,parent,
        pid:io.pid,issuer:io.parent,incarnation:sha('independent issuer'),authenticated:true,independent:true,
        exclusive:true,authorized:true,registration,session:route.session,receipt:route.receipt,
        instance:route.instance,service:route.service,origin:route.origin,nativeId,
        issued:setup.issued,expires:setup.expires};
      if(kind==='untrusted')grant.authenticated=false;
      if(kind==='ambiguous')grant.exclusive=false;
      if(kind==='service')grant.service=go?null:sha('foreign');
      if(kind==='session')grant.session=sha('another');
      if(kind==='issuer')grant.issuer=worker;
      if(kind==='route')grant.registration=sha('other');
      const issue=async(stage,data)=>{
        const source={...grant,stage,data};
        put('issuer-'+io.pid,source);
        return (await nativeCommand(['project',profile],io)).state;
      };
      const enrolled=await issue('enroll',{lease,user});
      if(!['valid','tool','proof','extra'].includes(kind)){
        assert.equal(enrolled,'held');
        assert.throws(()=>get('alpha-lease'));
        return;
      }
      assert.equal(enrolled,'projected');
      assert.deepEqual(get('alpha-route'),route);
      assert.equal(get('alpha-lease').route,digest(route));
      assert.equal(await issue('enroll',{lease,user}),'held');
      const ticket={operation:sha('operation'),binding:sha('binding')};
      const task=JSON.stringify({version:1,capability:'review',repository:42,issue:1,
        revision:sha('approved revision').slice(0,40),scope:setup.scope});
      const blocks=[{type:'text',text:task},{type:'text',text:JSON.stringify(ticket)}];
      const native=sampleTool(route,blocks,'tool1');
      if(kind==='tool')blocks[0].text='wrong';
      if(kind==='extra')native.unrelated='discard';
      const source={...ticket,owner:sha('owner'),task:sha(task),previous:sha('intent'),
        receipt:sha('pickup'),durable:true,result:null};
      if(kind==='proof')source.durable=false;
      const captured=await issue('pickup',{native,source});
      assert.equal(captured,kind==='valid'?'projected':'held');
      if(kind!=='valid')return;
      const prior=get('pickup-'+ticket.binding);
      assert.equal(prior.result,null);
      const complete={...source,previous:source.receipt,receipt:sha('complete'),result:sha('retained result')};
      assert.equal(await issue('complete',{native,source:{...complete,result:null}}),'held');
      assert.equal(await issue('complete',{native,source:complete}),'projected');
      assert.equal(get('complete-'+ticket.binding).result,complete.result);
      assert.equal(await issue('complete',{native,source:complete}),'held');
      assert.equal(p.calls.length,1);
    });
  }
}

for(const profile of profiles){
  test(profile+' protected issuer through original worker and immediate refill',async()=>{
    const f=await consolePair(profile,profile==='opencode-go',false,true);
    assert.equal((await f.run()).state,'closed');
    assert.equal(f.journal().filter(x=>x.kind==='consume').length,2);
    assert.equal(f.journal().filter(x=>x.kind==='record'&&x.data.query.stage==='complete').length,2);
  });
}

for(const profile of profiles){
  for(const kind of ['before','check','issuer']){
    test(profile+' worker incarnation '+kind,async()=>{
      const f=await consolePair(profile,false,false,true);
      if(kind==='before')f.native.pid++;
      if(kind==='issuer')f.put('alpha-lease',{...f.lease,worker:f.native.pid+1});
      if(kind==='check'){
        const request=f.x.installation.transport.send;
        f.x.installation.transport.send=async(...args)=>{f.native.pid++;return request(...args);};
      }
      assert.equal((await f.run()).state,'held');
      assert.equal(f.x.s.history.filter(x=>x.stage==='claimed').length,0);
      assert.equal(f.journal().filter(x=>x.kind==='consume').length,0);
    });
  }
}

for(const profile of profiles){
  for(const kind of ['stagger','timeout','revoked','midway','changed','duplicate']){
    test(profile+' multiworker peer '+kind,async()=>{
      const f=await consolePair(profile,false,true);
      const key=f.root+'beta-lease.evidence';
      const original=JSON.parse(f.p.lookup(key).data);
      let waits=0;
      if(kind==='stagger'||kind==='timeout'||kind==='changed'){
        const rec=f.p.lookup(f.root+'beta-route.evidence');
        f.p.files.delete(f.root+'beta-route.evidence');
        f.p.files.delete(key);
        f.wait=()=>{
          waits++;
          assert.equal(f.journal().length,0);
          if(waits===1 && kind!=='timeout')f.p.files.set(f.root+'beta-route.evidence',rec);
          if(waits===2 && kind!=='timeout'){
            if(kind==='changed')f.put('beta-route',{...f.sibling,client:991});
            f.put('beta-lease',original);
          }
        };
      }
      if(kind==='revoked')f.put('beta-lease',{...original,approved:false});
      if(kind==='duplicate')f.put('beta-lease',{...original,worker:841});
      if(kind==='midway')f.event=()=>f.put('beta-lease',{...original,clear:false});
      assert.equal((await f.run()).state,kind==='stagger'?'closed':'held');
      assert.equal(f.journal().filter(x=>x.kind==='consume').length,kind==='stagger'?2:kind==='midway'?1:0);
      assert.equal(f.journal().filter(x=>x.kind==='record').length,kind==='stagger'?4:0);
      if(kind==='stagger')assert.equal(waits,2);
      if(kind==='timeout')assert.equal(waits,8);
    });
  }
}

for(const profile of profiles){
  for(const kind of ['ok','withdraw','worker','wrong-session','tool','result','source','mismatched-event','mismatched-origin']){
    test(profile+' automatic capture '+kind,async()=>{
      const f=await consolePair(profile,profile==='opencode-go',false,'capture');
      const host=JSON.parse(f.p.lookup(f.root+'alpha-host.evidence').data);
      if(kind==='worker')f.native.pid++;
      if(kind==='wrong-session')f.put('alpha-host',{...host,nativeId:'wrong'});
      if(kind==='source')f.put('alpha-host',{...host,independent:false});
      f.outcome=e=>{
        if(kind==='tool')e.toolID='other';
        if(kind==='mismatched-event')e.observation=sha('changed');
        if(kind==='mismatched-origin')e.initial='not-original';
        if(kind==='result'&&e.stage==='complete')e.result=null;
        if(kind==='withdraw')f.put('alpha-host',{...host,original:false});
      };
      const out=await f.run();
      assert.equal(out.state,kind==='ok'?'closed':'held');
      const consumed=f.journal().filter(x=>x.kind==='consume').length;
      assert.equal(consumed,kind==='ok'?2:['worker','wrong-session','source'].includes(kind)?0:1);
      const complete=f.journal().filter(x=>x.kind==='record'&&x.data.query.stage==='complete');
      assert.equal(complete.length,kind==='ok'?2:0);
      assert.ok(![...f.p.files.keys()].some(n=>/issuer-|alpha-(?:lease|route|first)\.evidence/.test(n)));
    });
  }
}

for(const profile of profiles){
  for(const multi of [false,true]){
    for(const mode of ['absent','timeout','substituted','withdrawn']){
      test(profile+' original enrollment window '+multi+' '+mode,async()=>{
        const f=await consolePair(profile,false,multi);
        const permit=f.root+'alpha.permit',link=f.root+(multi?'worker-841':'alpha-lease')+'.evidence';
        const permitData=f.p.lookup(permit),linkData=f.p.lookup(link);
        f.p.files.delete(permit);
        if(mode==='absent')f.p.files.delete(link);
        let count=0;
        f.wait=()=>{
          assert.equal(f.journal().length,0);
          count++;
          if(mode==='absent'&&count===1)f.p.files.set(link,linkData);
          if(mode==='withdrawn'&&count===1)f.p.files.delete(link);
          if(mode==='substituted'&&count===1){
            const prior=JSON.parse(linkData.data);
            if(multi)prior.route=sha('changed');else prior.custody=sha('changed');
            f.p.put(link,JSON.stringify(prior));
          }
          if(mode!=='timeout'&&count===2)f.p.files.set(permit,permitData);
        };
        const status=await f.run();
        assert.equal(status.state,mode==='absent'?'closed':'held');
        assert.equal(f.journal().filter(x=>x.kind==='consume').length,mode==='absent'?2:0);
        if(mode==='absent')assert.equal(count,2);
        if(mode==='timeout')assert.equal(count,8);
      });
    }
  }
  for(const slot of [0,1]){
    test(profile+' mixed capture roster rejected before reservation '+slot,async()=>{
      const f=await rosterPair(profile);
      f.group.lanes[slot].capture='native-v1';f.refresh();
      const before=f.p.journal.length;
      assert.equal((await startup(profile,f.io)).state,'held');
      assert.equal(f.p.calls.length,0);
      assert.equal(f.p.journal.length,before);
    });
  }
}

for(const kind of ['ok','other-session','wrong-parent','wrong-tool','failed','other-task','repeated']){
  test('Claude hook acquisition '+kind,async()=>{
    const f=await consolePair('claude-enterprise',false,false,'acquire');
    const event={hook_event_name:'SessionStart',session_id:kind==='other-session'?'wrong':f.route.nativeId};
    const result=await f.hook(event,kind==='wrong-parent'?882:f.native.parent);
    if(['other-session','wrong-parent'].includes(kind)){
      assert.equal(result.state,'held');
      assert.throws(()=>f.p.lookup(f.root+'alpha-session.evidence'));
      return;
    }
    assert.equal(result.state,'observed');
    const seen=f.p.lookup(f.root+'alpha-session.evidence').data.toString();
    assert.deepEqual(JSON.parse(seen),event);
    if(kind==='repeated'){
      assert.equal((await f.hook(event)).state,'held');
      assert.equal(f.p.lookup(f.root+'alpha-session.evidence').data.toString(),seen);
      return;
    }
    f.changeNative=e=>{
      if(kind==='wrong-tool')e.tool_name='mcp__fleet__fleet_complete';
      if(kind==='failed')e.tool_response.isError=true;
      if(kind==='other-task')e.tool_response.content[0].text='wrong';
    };
    assert.equal((await f.run()).state,kind==='ok'?'closed':'held');
    assert.equal(f.journal().filter(x=>x.kind==='record'&&x.data.query.stage==='complete').length,kind==='ok'?2:0);
    const outputs=[...f.p.files].filter(([name])=>name.startsWith(f.root+'tool-'));
    assert.equal(outputs.length,kind==='ok'?2:0);
    assert.ok(outputs.every(([,v])=>!v.data.toString().includes('discard-me')));
  });
}

async function exactGo(kind){
  const f=await consolePair('opencode-go',true,false,'acquire');
  const {nativeId,service,registration}=f.route;
  const url='http://127.0.0.1:39101',reads=[];
  const cfg={client:sha('approved client'),service:sha('approved service'),package:sha('approved package'),
    endpoint:sha(url),route:digest(f.route),incarnation:service,registration,approval:f.lane.approval,
    authorized:true,authenticated:true,closureVerified:true,localOnly:true,retries:false,redirect:false,expires:f.lease.expires};
  f.put('alpha-sdk',cfg);
  const announce=()=>f.put('alpha-message',{sessionID:nativeId,messageID:f.user.id,service,registration,
    authenticated:true,original:true});
  if(kind==='queued'){
    const h=JSON.parse(f.p.lookup(f.root+'alpha-host.evidence').data);
    h.pending=true;h.first=null;f.put('alpha-host',h);
    f.put('alpha-instruction',{operator:f.setup.operator,approval:f.lane.approval,registration,
      custody:f.lease.custody,session:f.lease.session,route:f.lease.route,service,instruction:f.setup.prompt,
      original:true,authorized:true,included:true,empty:true,expires:f.lease.expires});
    f.wait=()=>{assert.equal(f.journal().length,0);announce();};
  }else announce();
  if(kind==='bad-source')f.outcome=e=>{e.service=sha('other');};
  if(kind==='wrong-operation')f.outcome=e=>{e.operation=sha('other');};
  const session={
    async prompt(q){
      assert.equal(kind,'queued');
      assert.deepEqual(q,{sessionID:nativeId,text:f.user.text});
      reads.push('prompt');
    },
    async get(q){
      reads.push('session');
      assert.deepEqual(q,{sessionID:nativeId});
      const info={id:kind==='wrong-session'?'other':nativeId,projectID:'project',
        location:{workspace:kind==='location'?'wrong':'example'},time:{created:1,updated:5}};
      return f.sessionInfo?f.sessionInfo(info):info;
    },
    message:{async get(q){
      const {messageID}=q;
      assert.deepEqual(q,{sessionID:nativeId,messageID});
      reads.push(messageID);
      if(messageID===f.user.id){
        const user={...f.user,time:{created:1}};
        if(kind==='scalar')user.time=1;
        if(kind==='instruction')user.text='wrong';
        return user;
      }
      const a=structuredClone(f.observed);
      assert.equal(a.id,messageID);
      a.time={created:a.time};
      a.content[0].time={created:a.content[0].time,completed:8};
      if(kind==='wrong-message')a.id='other';
      if(kind==='wrong-model')a.model.id='other';
      if(kind==='failed')a.error={};
      if(kind==='unrelated')a.content.push({type:'text',text:'not needed'});
      return a;
    }}
  };
  if(kind!=='missing-sdk')f.native.sdk=async()=>({Service:{discover:async()=>({url}),headers:()=>Object.freeze({})},
    OpenCode:{make:()=>({session})}});
  return {f,reads};
}
for(const kind of ['ok','wrong-session','location','instruction','scalar','wrong-message','wrong-model','failed',
  'unrelated','missing-sdk','bad-source','wrong-operation']){
  test('OpenCode exact read '+kind,async()=>{
    const {f,reads}=await exactGo(kind);
    const out=await f.run();
    assert.equal(out.state,kind==='ok'?'closed':'held');
    const completed=f.journal().filter(x=>x.kind==='record'&&x.data.query.stage==='complete');
    assert.equal(completed.length,kind==='ok'?2:0);
    if(kind==='ok'){
      assert.ok(reads.includes('original')&&reads.includes('reply-call-0')&&reads.includes('reply-call-1'));
      assert.ok(![...f.p.files.keys()].some(n=>/issuer-|alpha-(?:session|lease|user|route|first)\.evidence|tool-/.test(n)));
    }
    if(['wrong-session','location','instruction','scalar','missing-sdk'].includes(kind))
      assert.equal(f.journal().length,0);
    if(['bad-source','wrong-operation'].includes(kind))assert.ok(!reads.includes('reply-call-0'));
  });
}
for(const profile of profiles){
  for(const multi of [true,false]){
    test(profile+' original incarnation replaced at initialization multi='+multi,async()=>{
      const f=await consolePair(profile,false,multi);
      const write=f.output.write;
      f.output.write=(line,cb)=>{
        if(JSON.parse(line).id===1){
          f.route.instance=sha('new worker');
          f.lease.route=digest(f.route);
          f.put('alpha-route',f.route);f.put('alpha-lease',f.lease);
          if(multi)f.put('worker-841',{...f.link,route:f.lease.route});
        }
        return write(line,cb);
      };
      assert.equal((await f.run()).state,'held');
      assert.equal(f.journal().length,0);
    });
  }
}

for(const profile of profiles){
  for(const multi of [false,true]){
    for(const mode of ['steady','replaced']){
      test(profile+' observation retained across wait '+multi+' '+mode,async()=>{
        const f=await consolePair(profile,false,multi,'capture');
        let delayed=false,waited=false;
        f.defer=facts=>{
          if(delayed||facts.stage!=='pickup')return false;
          delayed=true;
          f.wait=()=>{
            waited=true;
            const key='tool-'+facts.binding;
            const value=structuredClone(f.observed);
            if(mode==='replaced'){
              if(profile===profiles[0])value.tool_use_id='replacement';
              else value.content[0].id='replacement';
              facts.toolID='replacement';facts.observation=digest(value);f.put(key,value);
            }
            f.put('outcome-pickup-'+facts.binding,facts);
          };
          return true;
        };
        const out=await f.run();
        assert.equal(waited,true);
        assert.equal(out.state,mode==='steady'?'closed':'held');
        assert.equal(f.journal().filter(x=>x.kind==='consume').length,mode==='steady'?2:1);
        assert.equal(f.journal().filter(x=>x.kind==='record').length,mode==='steady'?4:0);
      });
    }
  }
}

test('OpenCode exact read queued instruction and independently observed delayed ID',async()=>{
  const {f,reads}=await exactGo('queued');
  assert.equal((await f.run()).state,'closed');
  assert.equal(f.journal().filter(x=>x.kind==='record'&&x.data.query.stage==='complete').length,2);
  assert.equal((await f.run()).state,'held');
  assert.equal(reads.filter(x=>x==='prompt').length,1);
});

// A session read is independent of the later assistant message. A matching
// assistant cannot repair a conflicting session or a replaced incarnation.
for(const kind of ['agent','model','provider','variant','malformed','null','missing-pin',
  'before-claim','created','refill-agent','refill-model','match','omitted']){
  test('OpenCode SessionInfo identity '+kind,async()=>{
    const initial=!['before-claim','created','refill-agent','refill-model','match','omitted'].includes(kind);
    const {f,reads}=await exactGo(initial?'queued':'ok');
    const accepted=kind==='match'||kind==='omitted';
    const refill=kind==='created'||kind.startsWith('refill-');
    const expected=accepted?2:refill?1:0;
    if(kind==='missing-pin'){
      const h=JSON.parse(f.p.lookup(f.root+'alpha-host.evidence').data);
      delete h.modelPin;
      f.put('alpha-host',h);
    }
    let acknowledged=false;
    const write=f.output.write;
    f.output.write=(line,cb)=>{
      const blocks=JSON.parse(line).result?.content;
      if(blocks?.length===1 && JSON.parse(blocks[0].text).state==='complete')acknowledged=true;
      return write(line,cb);
    };
    f.sessionInfo=info=>{
      if(kind==='omitted'||kind==='missing-pin')return info;
      info.agent=f.route.origin.agent;
      info.model={providerID:'included',id:'approved'};
      if(kind==='agent'||kind==='refill-agent'&&acknowledged)info.agent='other';
      if(kind==='model'||kind==='refill-model'&&acknowledged)info.model.id='other';
      if(kind==='provider')info.model.providerID='other';
      if(kind==='variant')info.model.variant='other';
      if(kind==='malformed')info.model={id:'approved'};
      if(kind==='null')info.agent=null;
      if(kind==='created'&&acknowledged||kind==='before-claim'&&reads.includes(f.user.id))info.time.created++;
      info.time.updated+=reads.length;
      return info;
    };
    const result=await f.run();
    assert.equal(reads.includes('prompt'),false);
    assert.equal(f.x.s.history.filter(e=>e.stage==='claimed').length,expected);
    assert.equal(f.journal().filter(e=>e.kind==='consume').length,expected);
    assert.equal(f.journal().filter(e=>e.kind==='record'&&e.data.query.stage==='complete').length,expected);
    assert.equal(result.state,accepted?'closed':'held');
    if(refill)assert.ok(acknowledged);
    const tasks=f.lines.filter(r=>r.result?.content?.length===2);
    assert.equal(tasks.length,expected);
    for(const [i,r] of tasks.entries()){
      const {task,scope}=f.x.register.assignments[i].entry;
      assert.equal(sha(r.result.content[0].text),task);
      assert.equal(scope,f.setup.scope);
    }
  });
}

for(const field of ['route','first','user','message']){
  for(const mode of ['late','timeout','withdrawn','contradiction']){
    test('OpenCode first evidence '+field+' '+mode,async()=>{
      const pair=field==='message'?await exactGo('ok'):null;
      const f=pair?.f??await consolePair('opencode-go',true,false,field==='user'?'capture':false);
      const key=f.root+'alpha-'+field+'.evidence';
      const rec=f.p.lookup(key);
      const principal=f.root+(field==='route'||field==='first'?'alpha-lease':'alpha-host')+'.evidence';
      const original=f.p.lookup(principal);
      if(mode==='contradiction'){
        const data=JSON.parse(rec.data);
        if(field==='route')data.authenticated=false;
        else if(field==='message')data.original=false;
        else data.text='wrong';
        f.put('alpha-'+field,data);
      }else f.p.files.delete(key);
      let waits=0;
      const requests=f.p.calls.length, reservations=f.p.journal.length;
      f.wait=()=>{
        waits++;
        assert.equal(f.p.calls.length,requests);
        assert.equal(f.p.journal.length,reservations);
        assert.equal(f.journal().length,0);
        if(mode==='late'&&waits===2)f.p.files.set(key,rec);
        if(mode==='withdrawn'&&waits===1)f.p.files.delete(principal);
        if(mode==='withdrawn'&&waits===2){f.p.files.set(principal,original);f.p.files.set(key,rec);}
      };
      const result=await f.run();
      assert.equal(waits,{late:2,timeout:8,withdrawn:1,contradiction:0}[mode]);
      assert.equal(result.state,mode==='late'?'closed':'held');
      assert.equal(f.x.s.history.filter(e=>e.stage==='claimed').length,mode==='late'?2:0);
      assert.equal(f.journal().filter(e=>e.kind==='consume').length,mode==='late'?2:0);
      assert.equal(f.p.calls.length,requests);
      if(pair)assert.ok(!pair.reads.includes('prompt'));
    });
  }
}

for(const field of ['route','user','message']){
  test('OpenCode delayed readiness after MCP initialization '+field,async()=>{
    const pair=field==='message'?await exactGo('ok'):null;
    const f=pair?.f??await consolePair('opencode-go',true,true,field==='user'?'capture':false);
    const key=f.root+'alpha-'+field+'.evidence',rec=f.p.lookup(key);
    f.p.files.delete(key);
    let waited=0;
    f.wait=()=>{
      waited++;
      if(f.lines[0]?.id===1)f.p.files.set(key,rec);
    };
    assert.equal((await f.run()).state,'closed');
    assert.equal(waited,1);
    assert.equal(f.journal().filter(e=>e.kind==='consume').length,2);
    if(pair)assert.ok(!pair.reads.includes('prompt'));
  });
}
for(const change of ['withdraw','replace','conflict']){
  test('OpenCode delayed readiness competing facts '+change,async()=>{
    const {f,reads}=await exactGo('ok');
    const permit=f.root+'alpha.permit',bytes=f.p.lookup(permit);
    const ref=f.root+'alpha-message.evidence';
    const value=JSON.parse(f.p.lookup(ref).data);
    if(change==='conflict'){
      f.p.files.delete(ref);
      f.p.permit.session=sha('wrong session');f.p.writePermit();
    }else f.p.files.delete(permit);
    let waits=0;
    f.wait=()=>{
      waits++;
      if(change==='withdraw')f.p.files.delete(ref);
      else f.put('alpha-message',{...value,messageID:'replacement'});
      if(change!=='conflict')f.p.files.set(permit,bytes);
    };
    assert.equal((await f.run()).state,'held');
    assert.equal(waits,change==='conflict'?0:1);
    assert.equal(f.journal().length,0);
    assert.equal(reads.length,0);
  });
}

for(const stage of ['pickup','complete']){
  test('OpenCode final session check before '+stage+' acknowledgment',async()=>{
    const {f}=await exactGo('ok');
    const {port,authorizeWrite}=await nativePort(f.native,operators.get(f.io));
    const pull=createNativePull('opencode-go',port);
    let changed=false;
    const barrier={disconnect:pull.disconnect,async handle(frame){
      const reply=await pull.handle(frame);
      if(!changed && frame.params?.name==='fleet_'+stage){
        assert.equal(JSON.parse(reply.result.content[0].text).state,stage);
        changed=true;
        f.sessionInfo=info=>({...info,agent:'other'});
      }
      return reply;
    }};
    const result=await serveLines(f.input,f.output,barrier,authorizeWrite);
    assert.ok(changed);
    assert.deepEqual(f.lines.map(l=>l.id),stage==='pickup'?[1,2]:[1,2,3]);
    assert.equal(result.state,'held');
    assert.equal(f.journal().filter(e=>e.kind==='consume').length,1);
    assert.equal(f.journal().filter(e=>e.kind==='record'&&e.data.query.stage===stage).length,1);
  });
}
test('OpenCode final session check after instruction reservation',async()=>{
  const {f,reads}=await exactGo('queued');
  const before=f.p.journal.length;
  f.sessionInfo=info=>{
    if(f.p.journal.length>before)info.time.created++;
    return info;
  };
  assert.equal((await f.run()).state,'held');
  assert.equal(f.p.journal.length,before+1);
  assert.equal(reads.includes('prompt'),false);
  assert.equal(f.journal().length,0);
  f.sessionInfo=null;
  assert.equal((await f.run()).state,'held');
  assert.equal(reads.includes('prompt'),false);
  assert.equal(f.p.journal.length,before+1);
});

for(const profile of profiles){
  for(const mode of ['missing','low','reserved','withdrawn']){
    test(profile+' storage native preclaim and guarded writes '+mode,async()=>{
      const f=await consolePair(profile);
      const key=f.root+'storage.evidence';
      if(mode==='missing')f.p.files.delete(key);
      if(mode==='low')f.p.fs.statfsSync=()=>({bsize:1n,bavail:1n});
      const send=f.x.installation.transport.send;
      f.x.installation.transport.send=async(...args)=>{
        const value=await send(...args);
        if(mode==='reserved'&&f.journal().at(-1)?.kind==='reserve')f.p.files.delete(key);
        if(mode==='withdrawn'&&f.journal().at(-1)?.kind==='attach')f.p.files.delete(key);
        return value;
      };
      assert.equal((await f.run()).state,'held');
      assert.ok(f.x.s.history.every(e=>e.stage==='ready'));
      assert.equal(f.journal().filter(e=>e.kind==='consume').length,0);
      assert.equal(f.journal().filter(e=>e.kind==='reserve').length,mode==='reserved'?1:0);
      if(mode==='reserved'){
        const before=digest(f.journal());
        assert.equal((await f.run()).state,'held');
        assert.equal(digest(f.journal()),before);
      }
    });
  }
}

import { cli as fleetCLI } from './fleet.mjs';
import { merge as inventory } from './storage.test.mjs';
for(const profile of profiles){
  test(profile+' storage command returns only the authenticated non-mutating plan',async()=>{
    const f=await configured(profile),prior=f.p.journal.length;
    const data=inventory();
    const proof={profile,policy:digest(f.setup),snapshot:digest(data),issued:99000,expires:109000,
      repository:data.repository,branch:data.target,tip:data.tip,accepted:true};
    f.p.put(f.root+'reclaim.evidence',JSON.stringify(data));
    f.p.put(f.root+'reclaim-proof.evidence',JSON.stringify(proof));
    const contents=()=>digest([...f.p.files].map(([n,b])=>[n,b.data]));
    const before=contents();
    const report=await fleetCLI(['reclaim',profile],f.io);
    assert.equal(report.state,'plan');
    assert.equal(report.bytes,80);
    assert.equal(contents(),before);
    f.p.put(f.root+'reclaim-proof.evidence',JSON.stringify({...proof,branch:'refs/heads/other'}));
    assert.equal((await fleetCLI(['reclaim',profile],f.io)).state,'held');
    assert.equal((await fleetCLI(['reclaim',profile,'--apply'],f.io)).state,'held');
    assert.equal(f.p.calls.length,0);
    assert.equal(f.p.journal.length,prior);
  });
}

for(const profile of profiles){
  for(const phase of ['claimed','intent','consume','record','terminal-record']){
    test(profile+' storage native loss at '+phase,async()=>{
      const f=await consolePair(profile),key=f.root+'storage-proof.evidence';
      const send=f.x.installation.transport.send;
      let lost=false;
      f.x.installation.transport.send=async(...args)=>{
        const value=await send(...args);
        const last=f.journal().at(-1);
        if(f.x.s.history.at(-1)?.stage===phase || last?.kind===phase ||
          (phase==='terminal-record'&&last?.kind==='record'&&last.data.query.stage==='complete')){
          lost=true;
          f.p.files.delete(key);
        }
        return value;
      };
      assert.equal((await f.run()).state,'held');
      assert.ok(lost);
      // Receipt reconciliation survives loss. Without a positive pickup
      // acknowledgment the worker never supplies terminal evidence.
      const stage=({consume:'intent',record:'pickup','terminal-record':'complete'})[phase]??phase;
      assert.equal(f.x.s.history.at(-1).stage,stage);
      if(phase==='record'||phase==='terminal-record'){
        const proofs=f.journal().filter(e=>e.kind==='record').map(e=>e.data.query.stage);
        assert.deepEqual(proofs,phase==='record'?['pickup']:['pickup','complete']);
        assert.equal(f.lines.length,phase==='record'?2:3);
        assert.equal(f.journal().filter(e=>e.kind==='consume').length,1);
      }
      const retained=digest(f.journal());
      assert.equal((await f.run()).state,'held');
      assert.equal(digest(f.journal()),retained);
      assert.equal(f.x.s.history.filter(e=>e.stage==='claimed').length,1);
      assert.equal(f.lines.filter(l=>l.result?.content?.length===2).length,['record','terminal-record'].includes(phase)?1:0);
    });
  }
}

for(const profile of profiles){
  for(const phase of ['absent','ambient','scope','substitute','expired','withdrawn','lost','after-consume']){
    test(profile+' App native '+phase,async()=>{
      const f=await consolePair(profile),{facts,app,calls,transport}=f.x.installation;
      let fallback=0;
      if(phase==='absent')operators.delete(f.io);
      if(phase==='ambient')f.native.graphql=()=>{fallback++;throw Error();};
      if(phase==='scope')facts.repositoryCount=2;
      if(phase==='substitute')f.put('alpha-lease',{...f.lease,github:{...f.lease.github,installationId:77}});
      const commit=app.commit;
      app.commit=(body,guard)=>{
        if(phase==='expired'&&body.branch.id===f.lane.refId)facts.expires=f.native.now();
        return commit(body,guard);
      };
      const send=transport.send;
      let lost=false;
      transport.send=async(...args)=>{
        const reply=await send(...args);
        if(f.x.s.history.at(-1).stage==='claimed'){
          if(phase==='withdrawn')facts.active=false;
          if(phase==='lost'&&!lost){lost=true;throw Error('uncertain');}
        }
        if(phase==='after-consume'&&f.journal().at(-1)?.kind==='consume')facts.active=false;
        return reply;
      };
      assert.equal((await f.run()).state,'held');
      assert.equal(fallback,0);
      assert.equal(f.lines.filter(r=>r.result?.content?.length===2).length,0);
      if(['absent','ambient','scope','substitute'].includes(phase))assert.deepEqual(calls,[]);
      const end=f.x.s.history.at(-1).stage;
      assert.equal(end,phase==='after-consume'?'intent':['lost','withdrawn'].includes(phase)?'claimed':'ready');
      if(phase==='lost'){
        const before=digest([f.journal(),f.x.s.history]);
        assert.equal((await f.run()).state,'held');
        assert.equal(digest([f.journal(),f.x.s.history]),before);
        assert.equal(calls.filter(v=>v===f.lane.refId).length,1);
      }
    });
  }
  test(profile+' App unavailable before native opening',async()=>{
    const f=await configured(profile);
    operators.delete(f.io);
    assert.equal((await startup(profile,f.io)).state,'held');
    assert.equal(f.p.calls.length,0);
  });
}

for(const profile of profiles){
  test(profile+' App substitution while initializing cannot reach admission',async()=>{
    const f=await consolePair(profile),write=f.output.write;
    f.output.write=(line,cb)=>{
      if(JSON.parse(line).id===1)operators.get(f.io).githubApp={...operators.get(f.io).githubApp};
      return write(line,cb);
    };
    assert.equal((await f.run()).state,'held');
    assert.deepEqual(f.x.installation.calls,[]);
    assert.equal(f.journal().length,0);
  });
}

for(const profile of profiles){
  test(profile+' App operator-only bootstrap and attachment keep the capability outside worker IO',async()=>{
    const f=await consolePair(profile);
    assert.equal('githubApp' in f.io,false);
    assert.equal('githubApp' in f.native,false);
    assert.equal('graphql' in f.native,false);
    assert.equal(f.p.calls.length,1);
    assert.equal((await f.run()).state,'closed');
    assert.equal(f.x.s.history.filter(e=>e.stage==='complete').length,2);
    assert.equal(f.journal().filter(e=>e.kind==='consume').length,2);
    assert.equal(/githubApp|installationId|GraphQL|AuthorityView/i.test(JSON.stringify([f.lines,f.p.calls])),false);
  });
  test(profile+' App bare invocation and worker-supplied capability refuse before startup',async()=>{
    const f=await configured(profile);
    assert.equal((await nativeCommand([profile],f.io)).state,'held');
    f.io.githubApp=f.x.installation.app;
    assert.equal((await nativeCommand([profile],f.io)).state,'held');
    assert.equal((await startup(profile,f.io)).state,'held');
    assert.equal(f.p.calls.length,0);
    assert.deepEqual(f.x.installation.calls,[]);
  });
}

for(const profile of profiles){
  for(const phase of ['view','journal','ledger']){
    for(const mode of ['remove','replace','clock','ambient']){
      test(profile+' final App guard '+phase+' '+mode,async()=>{
        const f=await consolePair(profile),owner=operators.get(f.io);
        const {app,calls}=f.x.installation;
        const key=phase==='view'?'view':'commit',send=app[key];
        let submissions=0,changed=false;
        app[key]=function(value,guard){
          const selected=phase==='view'||value.branch.id===(phase==='ledger'?f.lane.refId:f.lane.journalRefId);
          if(selected){
            changed=true;
            if(mode==='remove')delete owner.githubApp;
            if(mode==='replace')owner.githubApp={...app};
            if(mode==='clock'){const original=f.native.now;f.native.now=()=>original();}
            if(mode==='ambient')f.native.graphql=()=>assert.fail();
          }
          return send(value,()=>{const ok=guard();if(selected)submissions++;return ok;});
        };
        assert.equal((await f.run()).state,'held');
        assert.equal(changed,true);
        assert.equal(submissions,0);
        assert.equal(calls.filter(k=>k===(phase==='view'?'view':phase==='ledger'?f.lane.refId:f.lane.journalRefId)).length,0);
        assert.ok(f.x.s.history.every(e=>e.stage==='ready'));
        assert.equal(f.lines.filter(r=>r.result?.content?.length===2).length,0);
      });
    }
  }
}

for(const profile of profiles){
  for(const phase of ['view','journal','ledger']){
    for(const mode of ['lease','operator','quota','debit','attachment','session','instruction']){
      test(profile+' final enclosing guard '+phase+' '+mode,async()=>{
        const f=await consolePair(profile),{app,calls}=f.x.installation;
        const key=phase==='view'?'view':'commit',send=app[key];
        let before=null;
        app[key]=function(value,guard){
          const selected=phase==='view'||value.branch.id===(phase==='ledger'?f.lane.refId:f.lane.journalRefId);
          if(selected){
            before=calls.length;
            if(mode==='lease'){f.lease.clear=false;f.put('alpha-lease',f.lease);}
            if(mode==='operator')f.p.put(f.root+profile+'.operator.sha256',sha('revoked'));
            if(mode==='quota'){f.quota.included=false;f.put('alpha-quota',f.quota);}
            if(mode==='attachment'){f.p.permit.attached=false;f.p.writePermit();}
            if(mode==='session'){f.p.permit.session=sha('other session');f.p.writePermit();}
            if(mode==='instruction')f.p.files.delete(f.root+'alpha-first.evidence');
            if(mode==='debit'){f.quota.remaining=1;f.put('alpha-quota',f.quota);}
          }
          return send(value,guard);
        };
        assert.equal((await f.run()).state,'held');
        assert.notEqual(before,null);
        assert.equal(calls.length,before);
        assert.ok(f.x.s.history.every(e=>e.stage==='ready'));
        assert.equal(f.lines.filter(r=>r.result?.content?.length===2).length,0);
      });
    }
  }
}

import { Duplex, PassThrough } from 'node:stream';
import { enrollmentFixture } from './enrollment.test.mjs';

function inMemoryPeer(rig,io,mode,enrolled,modeChange=''){
  const {root,p,setup}=rig;
  const grant={profile:setup.profile,mode,policy:sha(p.lookup(root+'native.json').data),
    operator:setup.operator,pid:io.pid,parent:io.parent,incarnation:sha('peer '+mode),endpoint:sha('endpoint '+mode),
    authenticated:true,protected:true,exclusive:true,isolated:true,issued:setup.issued,expires:setup.expires};
  const publish=()=>p.put(root+'bridge-'+io.pid+'.evidence',JSON.stringify(grant));
  publish();
  let completed,connections=0;
  io.connectOperator=async name=>{
    connections++;
    assert.equal(name,'\\\\.\\pipe\\fleet-operator-'+grant.endpoint);
    const a=new PassThrough(),b=new PassThrough();
    const client=Duplex.from({readable:a,writable:b}),server=Duplex.from({readable:b,writable:a});
    for(const s of [client,server])s.on('error',()=>{});
    const output=mode==='attached'?rig.output:null;
    if(output)output.writable=true;
    const peer={mode,io,output,attest:(channel,seal,writer)=>channel===server&&seal===digest(grant)&&
      writer===output&&modeChange!=='unverified'};
    const write=server.write.bind(server);
    server.write=(data,...rest)=>{
      if(Object.hasOwn(JSON.parse(data),'jsonrpc'))rig.relayed=true;
      return write(data,...rest);
    };
    if(modeChange==='replacement'){grant.incarnation=sha('other incarnation');publish();}
    completed=enrolled.serve(server,peer);
    return client;
  };
  return {result:()=>completed,count:()=>connections};
}
for(const profile of profiles){
  test(profile+' enrolled native command starts and attaches over the original peer for two tasks',async()=>{
    let enrolled,source;
    const rig=await consolePair(profile,false,false,false,async rig=>{
      source=enrollmentFixture(profile,'contents',rig.x.installation);
      Object.assign(source.host,workerHost(rig.io));
      enrolled=source.open();
      assert.equal((await enrolled.activate()).state,'enrolled');
      const connection=inMemoryPeer(rig,rig.io,'startup',enrolled);
      const result=await nativeCommand([profile],rig.io);
      assert.equal((await connection.result())?.state,'requested');
      assert.equal(connection.count(),1);
      return result;
    });
    const connection=inMemoryPeer(rig,rig.native,'attached',enrolled);
    const worker=await nativeCommand([],rig.native,rig.input,rig.output);
    assert.equal((await connection.result())?.state,'closed');
    assert.equal(worker.state,'closed');
    assert.equal(rig.relayed,undefined);
    assert.equal(connection.count(),1);
    assert.equal(rig.p.calls.length,1);
    assert.equal(rig.journal().filter(e=>e.kind==='consume').length,2);
    assert.equal(rig.journal().filter(e=>e.kind==='record'&&e.data.query.stage==='complete').length,2);
    assert.equal(source.counters.exchange,1);
    for(const io of [rig.io,rig.native])assert.ok(!('githubApp' in io||'graphql' in io||'signer' in io));
  });
  for(const mode of ['unverified','replacement','withdrawn','worker','absent']){
    test(profile+' enrolled native command refuses '+mode+' before startup',async()=>{
      const rig=await configured(profile),f=enrollmentFixture(profile,'contents',rig.x.installation);
      Object.assign(f.host,workerHost(rig.io));
      const e=f.open();
      assert.equal((await e.activate()).state,'enrolled');
      if(mode==='withdrawn')f.auth.current=false;
      if(mode==='worker')f.gate.actor=f.gate.worker;
      if(mode!=='absent')inMemoryPeer(rig,rig.io,'startup',e,mode);
      assert.equal((await nativeCommand([profile],rig.io)).state,'held');
      assert.equal(rig.p.calls.length,0);
      assert.equal(rig.x.installation.calls.length,0);
    });
  }
}

for(const profile of profiles){
  for(const path of ['direct','pipe']){
    for(const mode of ['missing','ordinary','withdrawn','changed','same-user','final','lost']){
      test(profile+' worker launch preflight '+path+' '+mode,async()=>{
        const rig=await configured(profile),{p,io}=rig;
        const f=enrollmentFixture(profile,'contents',rig.x.installation);
        const host=workerHost(io),worker=host.workerLaunch,verify=worker.attest;
        let allowed=true;
        worker.attest=target=>{
          const fact=verify(target);
          if(mode==='same-user')fact.worker=fact.operator;
          if(!allowed)fact.authenticated=false;
          return fact;
        };
        if(mode==='ordinary')worker.open=io.spawn;
        if(mode==='missing')delete host.workerLaunch;
        if(mode==='final'||mode==='lost'){
          const start=worker.open;
          worker.open=(image,args,options,guard)=>{
            if(mode==='final')allowed=false;
            const result=start(image,args,options,guard);
            if(mode==='lost')throw Error('uncertain');
            return result;
          };
        }
        Object.assign(f.host,host);
        const enrolled=f.open();
        assert.equal((await enrolled.activate()).state,'enrolled');
        const launcher=openNativeOperator(profile,operators.get(io),host);
        const connection=path==='pipe'?inMemoryPeer(rig,io,'startup',enrolled):null;
        if(mode==='changed')host.workerLaunch=f.host.workerLaunch={...worker};
        if(mode==='withdrawn')allowed=false;
        const initial=[...p.files.keys()];
        const result=path==='pipe'?await nativeCommand([profile],io):await launcher.startup(io);
        assert.equal(result.state,'held');
        if(connection)assert.equal((await connection.result()).state,'held');
        assert.equal(p.calls.length,mode==='lost'?1:0);
        if(['lost','final'].includes(mode)){
          assert.ok(p.files.size>initial.length);
          assert.equal((await launcher.startup(io)).state,'held');
          assert.equal(p.calls.length,mode==='lost'?1:0);
        }else assert.deepEqual([...p.files.keys()],initial);
        assert.equal(rig.x.installation.calls.length,0);
      });
    }
  }
}

for(const profile of profiles){
  for(const stage of ['pull','pickup','complete']){
    for(const mode of ['preserve','storage','lease','attachment','issuer']){
      test(profile+' original output after drain '+stage+' '+mode,async()=>{
        const f=await consolePair(profile);
        const source=enrollmentFixture(profile,'contents',f.x.installation);
        const enrolled=source.open();
        assert.equal((await enrolled.activate()).state,'enrolled');
        const connection=inMemoryPeer(f,f.native,'attached',enrolled);
        const prior={pull:1,pickup:2,complete:3}[stage];
        let delayed=false,consumed;
        Object.defineProperty(f.output,'writableNeedDrain',{get(){
          if(delayed||f.lines.length!==prior)return false;
          delayed=true;
          consumed=f.journal().filter(e=>e.kind==='consume').length;
          queueMicrotask(()=>{
            if(mode==='storage')f.p.files.delete(f.root+'storage-proof.evidence');
            if(mode==='lease'){f.lease.clear=false;f.put('alpha-lease',f.lease);}
            if(mode==='attachment'){f.p.permit.attached=false;f.p.writePermit();}
            if(mode==='issuer')source.auth.current=false;
            f.output.emit('drain');
          });
          return true;
        }});
        const worker=await nativeCommand([],f.native,f.input,f.output);
        const end=await connection.result();
        assert.ok(delayed);
        assert.equal(consumed,1);
        assert.equal(f.relayed,undefined);
        const success=mode==='preserve';
        assert.equal(worker.state,success?'closed':'held');
        assert.equal(end.state,worker.state);
        assert.equal(f.lines.length,success?7:prior);
        assert.equal(f.journal().filter(e=>e.kind==='consume').length,success?2:1);
        assert.equal(f.journal().filter(e=>e.kind==='record'&&e.data.query.stage==='complete').length,
          success?2:stage==='complete'?1:0);
        assert.equal(f.p.calls.length,1);
      });
    }
  }
}

for(const profile of profiles){
  for(const path of ['direct','pipe']){
    for(const mode of ['consent','registration','replacement','console','fence']){
      test(profile+' final worker authority '+path+' '+mode,async()=>{
        const rig=await configured(profile),{p,root,io,consent}=rig;
        const host=workerHost(io),open=host.workerLaunch.open;
        let reached=0;
        host.workerLaunch.open=(image,args,options,guard)=>{
          reached++;
          if(mode==='consent')p.put(root+'alpha-startup.evidence',JSON.stringify({...consent,authorized:false}));
          if(mode==='registration')p.files.delete(p.state+'\\alpha.native');
          if(mode==='replacement')p.put(p.state+'\\alpha.native',p.lookup(p.state+'\\alpha.native').data);
          if(mode==='console'){p.permit.visible=false;p.writePermit();}
          if(mode==='fence')p.files.delete(p.state+'\\alpha.claim');
          return open(image,args,options,guard);
        };
        const f=enrollmentFixture(profile,'contents',rig.x.installation);
        Object.assign(f.host,host);
        const e=f.open();
        assert.equal((await e.activate()).state,'enrolled');
        const launcher=openNativeOperator(profile,operators.get(io),host);
        const connection=path==='pipe'?inMemoryPeer(rig,io,'startup',e):null;
        const result=await (connection?nativeCommand([profile],io):launcher.startup(io));
        assert.equal(reached,1);
        assert.equal(p.calls.length,0);
        assert.equal(result.state,'held');
        if(connection)assert.equal((await connection.result()).state,'held');
        assert.ok(p.files.has(p.state+'\\operation-'+p.permit.operation));
        assert.ok(p.files.has(p.state+'\\console-'+p.permit.console));
        assert.equal((await launcher.startup(io)).state,'held');
        assert.equal(p.calls.length,0);
        assert.equal(reached,1);
      });
    }
  }
  for(const [stage,prior] of [['pull',1],['pickup',2],['complete',3]]){
    test(profile+' direct output pin during delayed '+stage,async()=>{
      const f=await consolePair(profile);
      let changed=false,substituted=0;
      Object.defineProperty(f.output,'writableNeedDrain',{get(){
        if(changed||f.lines.length!==prior)return false;
        changed=true;
        queueMicrotask(()=>{
          const write=f.output.write;
          f.output.write=(line,cb)=>{substituted++;return write(line,cb);};
          f.output.emit('drain');
        });
        return true;
      }});
      const result=await f.run();
      assert.equal(changed,true);
      assert.equal(substituted,0);
      assert.equal(f.lines.length,prior);
      assert.equal(result.state,'held');
      assert.equal(f.journal().filter(e=>e.kind==='consume').length,1);
      assert.equal(f.journal().filter(e=>e.kind==='record'&&e.data.query.stage==='complete').length,
        stage==='complete'?1:0);
    });
  }
}

for(const profile of profiles){
  for(const path of ['direct','pipe']){
    for(const mode of ['wall','monotonic','withdrawn','consent','live']){
      test(profile+' final common instant '+path+' '+mode,async()=>{
        const rig=await configured(profile),{p,root,io,consent}=rig;
        let armed=false,seen=false,wall=100000,tick=1000,clear=true;
        io.now=()=>wall;io.tick=()=>tick;
        const host=workerHost(io),launch=host.workerLaunch,open=launch.open,attest=launch.attest;
        launch.attest=t=>({...attest(t),expires:100010,authenticated:clear});
        launch.open=(image,args,options,guard)=>{
          armed=true;
          return open(image,args,options,guard);
        };
        const read=p.fs.openSync;
        p.fs.openSync=function(name,modeRead){
          if(armed&&!seen&&name.endsWith('.exe')&&name!==io.node&&modeRead==='r'){
            seen=true;
            if(mode==='wall')wall=100010;
            if(mode==='monotonic')tick=1010;
            if(mode==='withdrawn')clear=false;
            if(mode==='consent')p.put(root+'alpha-startup.evidence',JSON.stringify({...consent,authorized:false}));
            if(mode==='live'){wall=100009;tick=1009;}
          }
          return read.call(this,name,modeRead);
        };
        const f=enrollmentFixture(profile,'contents',rig.x.installation);
        Object.assign(f.host,host);
        const e=f.open();
        assert.equal((await e.activate()).state,'enrolled');
        const launcher=openNativeOperator(profile,operators.get(io),host);
        const connection=path==='pipe'?inMemoryPeer(rig,io,'startup',e):null;
        const result=await (connection?nativeCommand([profile],io):launcher.startup(io));
        assert.ok(seen);
        const live=mode==='live';
        assert.equal(p.calls.length,live?1:0);
        assert.equal(result.state,live?'requested':'held');
        if(connection)assert.equal((await connection.result()).state,result.state);
        for(const suffix of ['alpha.native','alpha.claim','operation-'+p.permit.operation,'console-'+p.permit.console])
          assert.ok(p.files.has(p.state+'\\'+suffix));
        if(live)assert.equal(JSON.parse(p.lookup(p.state+'\\alpha.started').data).before,100009);
        assert.equal((await launcher.startup(io)).state,'held');
        assert.equal(p.calls.length,live?1:0);
      });
    }
  }
}

for(const profile of profiles){
  for(const path of ['direct','pipe']){
    for(const mode of ['replace','withdraw','uncertain']){
      test(profile+' original writer pending completion '+path+' '+mode,async()=>{
        const f=await consolePair(profile),write=f.output.write,source=enrollmentFixture(profile,'contents',f.x.installation);
        let replaced=0,changed=false;
        f.output.write=(line,cb)=>{
          if(JSON.parse(line).id!==4)return write(line,cb);
          write(line,()=>{
            changed=true;
            if(mode==='replace')f.output.write=(value,done)=>{replaced++;return write(value,done);};
            if(mode==='withdraw')f.output.writable=false;
            cb(mode==='uncertain'?Error('lost confirmation'):undefined);
          });
        };
        let result;
        if(path==='direct')result=await f.run();
        else{
          const enrolled=source.open();
          assert.equal((await enrolled.activate()).state,'enrolled');
          const c=inMemoryPeer(f,f.native,'attached',enrolled);
          result=await nativeCommand([],f.native,f.input,f.output);
          assert.equal((await c.result()).state,'held');
        }
        assert.equal(changed,true);
        assert.equal(replaced,0);
        const journal=f.journal();
        assert.equal(journal.filter(e=>e.kind==='consume').length,1);
        assert.equal(journal.filter(e=>e.kind==='record'&&e.data.query.stage==='complete').length,1);
        assert.equal(f.x.s.history.filter(e=>e.stage==='claimed').length,1);
        assert.equal(f.lines.length,4);
        assert.equal(result.state,'held');
        const prior=digest(journal);
        f.output.write=write;f.output.writable=true;
        assert.equal((await f.run()).state,'held');
        assert.equal(digest(f.journal()),prior);
        assert.equal(f.p.calls.length,1);
      });
    }
  }
}

export { configured, consolePair, inMemoryPeer, workerHost };
