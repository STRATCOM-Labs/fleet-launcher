import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { openWindowsHost } from './operator-host.mjs';
import { enrollmentFixture } from './enrollment.test.mjs';
import { configured, consolePair, inMemoryPeer, workerHost } from './native-host.test.mjs';
import { nativeCommand } from './native-host.mjs';

const digest=v=>createHash('sha256').update(JSON.stringify(v)).digest('hex');
const profiles=['claude-enterprise','opencode-go'];
function station(profile,rig){
  const f=enrollmentFixture(profile,'contents',rig.x.installation);
  const worker=workerHost(rig.io).workerLaunch;
  let expected,connection,live=true,ready=true,connected;
  const calls=[];let cancels=0,edge=false,passed=false;let change='',reservations=0;
  const external={...f.host,now:()=>{
    if(!edge)return f.host.now();
    const t=passed?expected.expires:expected.expires-1;
    passed=true;
    return t;
  },endpoint:()=>{if(change==='guard-edge-now'||change==='ready-edge-now'||change==='return-edge-now'){edge=true;passed=false;}reservations++;if(change==='during-reservation')f.auth.current=false;return expected;}};
  const windows={
    ready:(name,caller,user)=>ready&&name===profile&&caller===f.plan.operator&&user===f.plan.worker,
    pending(){if(change==='return-edge')change='return-edge-now';return change!=='gone';},
    cancel(){cancels++;connected=undefined;},
    signAssertion:f.host.signer.signAssertion,exchange:f.host.exchange,
    worker:worker.attest,openWorker:worker.open,
    async listenOnce(ticket,guard,ready){
      if(change==='before-listen')f.auth.current=false;
      if(change==='guard-edge')change='guard-edge-now';
      assert.ok(guard());calls.push(ticket);
      if(change==='ready-edge')change='ready-edge-now';
      if(change!=='no-ready')ready?.();
      assert.equal(ticket.seal,expected.seal);
      if(change==='failed')throw Error('held');
      if(change==='after-ready')f.auth.current=false;
      if(change==='replace-ready')expected={...expected,incarnation:digest('replacement')};
      if(connected)await connected;
      return connection;
    },
    verifyPeer:(c,id,seal)=>live&&connection===c&&id===digest(expected)&&expected.seal===seal
  };
  const host=openWindowsHost(profile,f.plan,external,windows);
  function connect(fixture,io,mode){
    return inMemoryPeer(fixture,io,mode,{async serve(socket,peer){
      const grant=JSON.parse(rig.p.lookup(rig.root+'bridge-'+io.pid+'.evidence').data);
      const {endpoint,incarnation,pid,parent,expires}=grant;
      expected={mode,seal:digest(grant),endpoint,incarnation,pid,parent,expires};
      connection={socket,io,output:peer.output};
      try{return await host.accept();}
      finally{if(!socket.writableEnded)socket.end();}
    }});
  }
  async function listen(){
    const {io}=rig;
    let accept;
    connected=new Promise(resolve=>{accept=resolve;});
    const wrapper=inMemoryPeer(rig,io,'startup',{async serve(socket,peer){
      connection={socket,io,output:peer.output};
      accept();
      try{return await opening.outcome;}
      finally{if(!socket.writableEnded)socket.end();}
    }});
    const grant=JSON.parse(rig.p.lookup(rig.root+'bridge-'+io.pid+'.evidence').data);
    const {mode,endpoint,incarnation,pid,parent,expires}=grant;
    expected={mode,seal:digest(grant),endpoint,incarnation,pid,parent,expires};
    const opening=await host.listen();
    return {wrapper,opening};
  }
  return {cancels:()=>cancels,host,windows,external,f,connect,listen,calls,change:v=>change=v,reservations:()=>reservations,deny:()=>live=false,disable:()=>ready=false};
}
for(const profile of profiles){
  test(profile+' protected Windows host command through original output and immediate refill',async()=>{
    let stationInstance;
    const rig=await consolePair(profile,false,false,false,async rig=>{
      const s=stationInstance=station(profile,rig);
      assert.equal(s.host.check().state,'ready-for-owner-review');
      assert.equal(s.f.counters.sign,0);
      assert.equal((await s.host.activate()).state,'enrolled');
      const c=s.connect(rig,rig.io,'startup');
      const r=await nativeCommand([profile],rig.io);
      assert.equal((await c.result()).state,'requested');
      return r;
    });
    const s=stationInstance,c=s.connect(rig,rig.native,'attached');
    const r=await nativeCommand([],rig.native,rig.input,rig.output);
    assert.equal(r.state,'closed');
    assert.equal((await c.result()).state,'closed');
    assert.deepEqual(s.calls.map(v=>v.mode),['startup','attached']);
    assert.equal(rig.relayed,undefined);
    assert.equal(rig.journal().filter(e=>e.kind==='consume').length,2);
    assert.equal(rig.journal().filter(e=>e.kind==='record'&&e.data.query.stage==='complete').length,2);
    assert.equal((await s.host.accept()).state,'held');
    assert.equal(s.calls.length,2);
    assert.equal(s.f.counters.exchange,1);
    assert.equal(s.f.counters.sign,1);
  });
  for(const mode of ['unready','operator','peer','expired','changed','withdrawn','revoked']){
    test(profile+' protected Windows host rejects '+mode,async()=>{
      const rig=await configured(profile),s=station(profile,rig);
      if(mode==='unready')s.disable();
      if(mode==='operator')s.f.gate.actor=s.f.plan.worker;
      const r=await s.host.activate();
      if(['operator','unready'].includes(mode)){
        assert.equal(r.state,'held');
        assert.equal(s.f.counters.sign+s.f.counters.exchange,0);
        return;
      }
      assert.equal(r.state,'enrolled');
      if(mode==='peer')s.deny();
      if(mode==='expired')s.f.time(rig.setup.expires);
      if(mode==='changed')s.windows.openWorker=()=>assert.fail();
      if(mode==='withdrawn')s.f.auth.current=false;
      if(mode==='revoked')assert.equal((await s.host.revoke()).state,'revoked');
      const c=s.connect(rig,rig.io,'startup');
      assert.equal((await nativeCommand([profile],rig.io)).state,'held');
      assert.equal((await c.result()).state,'held');
      assert.equal(rig.p.calls.length,0);
      assert.equal(rig.x.installation.calls.length,0);
    });
  }
}

// No platform calls. These objects model the managed ABI inside the
// approved operator. The package still runs the actual authority and MCP.
import { openManagedWindowsHost } from './operator-host.mjs';
function managedStation(profile,rig,mode){
  let disposals=0;
  const f=enrollmentFixture(profile,'contents',rig.x.installation);
  const external={...f.host,endpoint:()=>ticket};
  const worker=workerHost(rig.io).workerLaunch;
  let ticket,channel,socket,bound=false,verified=true,revoked=false;
  const slot={Open:(image,args,cwd,guard)=>worker.open(image,args,{cwd,shell:false,windowsHide:false,
    detached:false,stdio:'inherit',env:{__proto__:null}},guard)};
  const operator={
    SignAssertion:f.host.signer.signAssertion,
    Exchange(assertion,guard){
      assert.ok(assertion.opaque&&guard());return f.facts.expires;
    },
    BindRefs(a,b){assert.equal(a,rig.lane.refId);assert.equal(b,rig.lane.journalRefId);bound=true;},
    View(q,guard){assert.ok(bound);return f.source.app.view(q,guard);},
    Commit(q,guard){assert.ok(bound);return f.source.app.commit(q,guard);},
    Issue:()=>assert.fail(),
    ListenOnce(endpoint,pid,created,guard,stop,ready){
      assert.ok(guard()&&endpoint===ticket.endpoint&&pid===ticket.pid&&created===channel.created);
      assert.ok(ready());return socket;
    },
    VerifyPeer:(pipe,pid,created)=>verified&&pipe===socket&&pid===ticket.pid&&created===channel.created,
    OriginalOutput(writer,current){assert.ok(current(writer));return writer;},
    Withdraw(){revoked=true;}
  };
  const managed={operator,pending:()=>true,cancel(){},dispose(pipe){assert.equal(pipe,socket);disposals++;pipe.end();},stop:{},ready:()=>!revoked,installation:()=>f.facts,channel:()=>channel,
    worker:worker.attest,workerSlot:()=>slot,console:x=>x,stream:x=>{if(mode==="projection")throw Error("held");return x;},child:x=>x,
    refs:()=>({ledger:rig.lane.refId,journal:rig.lane.journalRefId,repository:rig.lane.repositoryId})};
  const host=openManagedWindowsHost(profile,f.plan,external,managed);
  function connect(fixture,io,mode){
    return inMemoryPeer(fixture,io,mode,{async serve(server,peer){
      const grant=JSON.parse(rig.p.lookup(rig.root+'bridge-'+io.pid+'.evidence').data);
      const {endpoint,incarnation,pid,parent,expires}=grant,seal=digest(grant);
      ticket={mode,seal,endpoint,incarnation,pid,parent,expires};
      socket=server;
      channel={io,process:pid,writer:peer.output,seal,incarnation,created:1234};
      try{return await host.accept();}
      finally{if(!socket.writableEnded)socket.end();}
    }});
  }
  return {disposals:()=>disposals,host,connect,deny:()=>verified=false,withdrawn:()=>revoked};
}
for(const profile of profiles){
  test(profile+' managed Windows mapping runs two tasks on original peer',async()=>{
    let s;
    const rig=await consolePair(profile,false,false,false,async rig=>{
      s=managedStation(profile,rig);
      assert.equal(s.host.check().state,'ready-for-owner-review');
      assert.equal((await s.host.activate()).state,'enrolled');
      const c=s.connect(rig,rig.io,'startup');
      const result=await nativeCommand([profile],rig.io);
      assert.equal((await c.result()).state,'requested');
      return result;
    });
    const connection=s.connect(rig,rig.native,'attached');
    const result=await nativeCommand([],rig.native,rig.input,rig.output);
    assert.equal(result.state,'closed');
    assert.equal((await connection.result()).state,'closed');
    assert.equal(rig.journal().filter(e=>e.kind==='consume').length,2);
    assert.equal(rig.journal().filter(e=>e.kind==='record'&&e.data.query.stage==='complete').length,2);
    assert.equal(rig.relayed,undefined);
    assert.equal((await s.host.revoke()).state,'revoked');
    assert.ok(s.withdrawn());
  });
  test(profile+' managed Windows mapping refuses unverifiable pipe client',async()=>{
    const rig=await configured(profile),s=managedStation(profile,rig);
    assert.equal((await s.host.activate()).state,'enrolled');
    s.deny();
    const c=s.connect(rig,rig.io,'startup');
    assert.equal((await nativeCommand([profile],rig.io)).state,'held');
    assert.equal((await c.result()).state,'held');
    assert.equal(rig.p.calls.length,0);
  });
}
import { issueFixture } from './operator-issues.test.mjs';

for(const profile of profiles){
  for(const mode of ['revoked','replacement','expired','before-listen','during-reservation','no-ready','valid']){
    test(profile+' listener lease before reservation and physical listen '+mode,async()=>{
      const rig=await configured(profile),s=station(profile,rig);
      const {host,f}=s;
      assert.equal((await host.activate()).state,'enrolled');
      if(mode==='revoked')f.auth.current=false;
      if(mode==='replacement')f.auth.ticket=digest('other');
      if(mode==='expired')f.time(f.auth.expires);
      if(mode==='during-reservation')s.change('during-reservation');
      if(mode==='before-listen')s.change('before-listen');
      if(mode==='no-ready')s.change('no-ready');
      const c=s.connect(rig,rig.io,'startup');
      const result=await nativeCommand([profile],rig.io);
      assert.equal((await c.result()).state,mode==='valid'?'requested':'held');
      assert.equal(result.state,mode==='valid'?'requested':'held');
      if(['revoked','replacement','expired'].includes(mode))assert.equal(s.reservations(),0);
      if(!['no-ready','valid'].includes(mode))assert.equal(s.calls.length,0);
      assert.equal(rig.p.calls.length,mode==='valid'?1:0);
    });
  }
  for(const mode of ['valid','read-repo','read-url','read-number','read-node','comment-repo','comment-issue','comment-url','comment-id','comment-host','replaced-repo','lost']){
    test(profile+' managed issue reply binds original repository and issue '+mode,async()=>{
      const f=await issueFixture(profile),{inspect,create,read,comment,...local}=f.access;
      const source={policy:f.policy.github,facts:f.facts,app:{inspect,create,read,comment}};
      const e=enrollmentFixture(profile,'issues',source);
      const {repositoryNumber:number,repositoryId:node}=source.policy;
      const repository={number,node,fullName:'Example/Project'};
      const url='https://api.github.com/repos/Example/Project',wrong='https://api.github.com/repos/Example/Other';
      const calls=[];
      const deny=()=>assert.fail();
      const operator={
        SignAssertion:e.host.signer.signAssertion,
        Exchange(a,guard){assert.ok(guard());return f.facts.expires;},
        Repository:()=>({...repository}),
        BindRefs:deny,View:deny,Commit:deny,ListenOnce:deny,VerifyPeer:deny,OriginalOutput:deny,Withdraw:deny,
        Issue(method,data,guard){
          assert.ok(guard());calls.push(method);
          if(method==='read'){
            const row={number:8,id:35,node_id:f.issue.id,title:f.submit.title,body:f.submit.body,
              url:url+'/issues/8',repository_url:url};
            if(mode==='read-repo')row.repository_url=wrong;
            if(mode==='read-url')row.url=wrong+'/issues/8';
            if(mode==='read-number')row.number=9;
            if(mode==='read-node')row.node_id='IssueDifferent';
            if(mode==='replaced-repo')repository.fullName='Example/Other';
            return row;
          }
          assert.equal(method,'comment');
          const row={node_id:'CommentExample',id:71,body:data.body,issue_url:url+'/issues/8',url:url+'/issues/comments/71'};
          if(mode==='comment-repo')row.issue_url=wrong+'/issues/8';
          if(mode==='comment-host')row.issue_url='https://example.invalid/repos/Example/Project/issues/8';
          if(mode==='comment-issue')row.issue_url=url+'/issues/80';
          if(mode==='comment-url')row.url=wrong+'/issues/comments/71';
          if(mode==='comment-id')row.id=72;
          if(mode==='lost')throw Error('uncertain');
          return row;
        }
      };
      const station={operator,stop:{},ready:()=>true,installation:inspect,
        channel:deny,worker:deny,workerSlot:deny,console:deny,stream:deny,child:deny,refs:deny};
      const h=openManagedWindowsHost(profile,e.plan,{...e.host,endpoint:deny},station);
      assert.equal((await h.activate()).state,'enrolled');
      f.x.station.issues=local;
      const desk=await h.issues(f.x.station);
      assert.equal((await desk.correct(f.correct)).state,mode==='valid'?'commented':'held');
      assert.equal(f.records.length,mode==='valid'?1:0);
      const count=calls.length;
      assert.equal(count,mode.startsWith('read-')||mode==='replaced-repo'?1:2);
      assert.equal((await desk.correct(f.correct)).state,'held');
      assert.equal(calls.length,count);
    });
  }
}

for(const profile of profiles){
  test(profile+' listener ready before worker connects, then await outcome',async()=>{
    const rig=await configured(profile),s=station(profile,rig);
    assert.equal((await s.host.activate()).state,'enrolled');
    const {opening,wrapper}=await s.listen();
    assert.equal(opening.state,'listening');
    assert.equal(wrapper.count(),0);
    assert.equal(rig.p.calls.length,0);
    assert.equal(s.calls.length,1);
    assert.equal((await nativeCommand([profile],rig.io)).state,'requested');
    assert.equal((await opening.outcome).state,'requested');
    assert.equal((await wrapper.result()).state,'requested');
    assert.equal(rig.p.calls.length,1);
  });
}

for(const profile of profiles){
  for(const mode of ['after-ready','replace-ready']){
    test(profile+' listener rechecks current ticket after readiness '+mode,async()=>{
      const rig=await configured(profile),s=station(profile,rig);
      assert.equal((await s.host.activate()).state,'enrolled');
      s.change(mode);
      const {opening}=await s.listen();
      assert.equal(opening.state,'held');
      assert.equal(s.cancels(),1);
      assert.equal((await s.host.listen()).state,'held');
      assert.equal(s.calls.length,1);
      assert.equal(rig.p.calls.length,0);
    });
  }
  for(const mode of ['projection','peer']){
    test(profile+' managed Windows mapping releases acquired pipe on failed '+mode,async()=>{
      const rig=await configured(profile),s=managedStation(profile,rig,mode);
      assert.equal((await s.host.activate()).state,'enrolled');
      if(mode==='peer')s.deny();
      const c=s.connect(rig,rig.io,'startup');
      assert.equal((await nativeCommand([profile],rig.io)).state,'held');
      assert.equal((await c.result()).state,'held');
      assert.equal(s.disposals(),1);
      assert.equal((await s.host.listen()).state,'held');
      assert.equal(rig.p.calls.length,0);
    });
  }
}

for(const profile of profiles){
  for(const mode of ['guard-edge','ready-edge','return-edge','failed','gone']){
    test(profile+' listener final instant and pending status '+mode,async()=>{
      const rig=await configured(profile),s=station(profile,rig);
      assert.equal((await s.host.activate()).state,'enrolled');
      s.change(mode);
      const {opening}=await s.listen();
      assert.equal(opening.state,'held');
      assert.equal((await s.host.listen()).state,'held');
      assert.equal(s.cancels(),1);
      assert.equal(s.calls.length,mode==='guard-edge'?0:1);
      assert.equal(rig.p.calls.length,0);
    });
  }
}
