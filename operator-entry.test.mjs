import { readFileSync } from 'node:fs';
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { operatorFrames, protectedOperator } from './operator-entry.mjs';
import { nativeCommand } from './native-host.mjs';
import { readiness } from './enrollment.mjs';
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
function boundedLink(valid,backend,counts,encodeOpen,challenge){
  const guarded=new Set(['reserve','commit','sign','exchange','listen','open','skip','output','view','advance','terminal']);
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
      if(q.payload===false){counts.refused=pending.action;pending=null;return n;}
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
      if(guarded.has(q.action)||(q.action==='register'&&q.payload.ticket)){
        if(q.action==='register')challenge('registration-arrival');
        assert.equal(pending,null);
        pending=q;
        challenge(q.action);
        reply(q.id,'guard',null);
      }else{
        if(q.action==='register')challenge('registration-arrival');
        handle(q,false);
      }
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

async function setup(profile,mode,fault="",attached,initial,follow,encodeOpen,viaWire=false){
  let rig=initial??attached??await configured(profile);
  const {p,root}=rig,io=attached?rig.native:rig.io;
  const f=enrollmentFixture(profile,'contents',rig.x.installation);
  const mismatch=fault.startsWith('identity-')?fault.slice(9):'';
  const lane=rig.x.manifest.lanes[0].lane;
  const refs={ledger:lane.refId,journal:lane.journalRefId,repository:lane.repositoryId};
  const substitute=(obj,key)=>{
    const value=obj[key];
    obj[key]=typeof value==='number'?value+1:key==='repositoryId'?'OtherLedgerExample':digest('other');
  };
  if(['installationId','appId','repositoryId','repositoryNumber','incarnation'].includes(mismatch)){
    // The operator plan and its approval agree with the simulated installation
    // but contradict the independently approved roster.
    f.plan.github={...f.plan.github};
    substitute(f.plan.github,mismatch);
    f.facts[mismatch]=f.plan.github[mismatch];
    f.pin();
  }
  if(['ledger','journal','repository'].includes(mismatch))refs[mismatch]+='Other';
  if(['lane','scope','profile','extra','extraLane','missingSession'].includes(mismatch)){
    const row=rig.x.manifest.lanes[0];
    if(mismatch==='lane')row.lane.repositoryId='OtherLedgerExample';
    if(mismatch==='scope')row.standing.scope=digest('other scope');
    if(mismatch==='profile')rig.x.manifest.profile=profile==='opencode-go'?'claude-enterprise':'opencode-go';
    if(mismatch==='extra')rig.x.manifest.extra=true;
    if(mismatch==='extraLane')row.lane.unapproved='different';
    if(mismatch==='missingSession')delete row.lane.session;
    rig.setup.operator=digest(rig.x.manifest);
    rig.rig.put();
    p.put(root+profile+'.operator',JSON.stringify(rig.x.manifest));
    p.put(root+profile+'.operator.sha256',rig.setup.operator);
  }
  const boundary=fault.startsWith('boundary-')?fault.split('-').slice(1):[];
  const [stage,change]=boundary;
  const edge=stage==='reserve'?100001:101001;
  if(change==='preflight'||change==='late')f.gate.expires=edge;
  if(change==='approval')f.auth.expires=edge;
  if(change==='installation')f.facts.expires=edge;
  if(change==='assertion')f.gate.expires=101999;
  if(change==='prior'||change==='renew'){
    const {plan}=f;
    plan.revision=2;plan.action='renew';
    plan.previous={owner:plan.owner,operator:plan.operator,worker:plan.worker,
      receipt:digest('prior receipt'),revision:1,expires:edge,key:plan.key,
      incarnation:digest('prior lease'),binding:digest('prior decision'),
      installationId:plan.github.installationId,appId:plan.github.appId,
      repositoryId:plan.github.repositoryId,repositoryNumber:plan.github.repositoryNumber,
      kind:plan.kind,profile};
    f.pin();
  }
  if(fault.startsWith('window-')){
    f.plan.issued=fault==='window-future'?100001:100000;
    f.plan.expires=fault==='window-expiry'?100000:100001;
    if(fault==='window-expiry')f.plan.issued=99999;
  }
  if(fault==='service-actor')f.gate.actor=f.gate.worker;
  if(fault==='service-owner')f.gate.owner=f.gate.operator;
  if(fault==='service-principal')f.gate.operator=f.gate.worker;
  if(fault==='service-worker')f.gate.worker=f.gate.operator;
  if(fault==='service-no-isolation')f.gate.isolated=false;
  inMemoryPeer(rig,io,attached?'attached':'startup',{});
  const grant=JSON.parse(p.lookup(root+'bridge-'+io.pid+'.evidence').data);
  if(fault.startsWith('initial-')&&fault.endsWith('-expiry')){
    grant.expires=100005;
    p.put(root+'bridge-'+io.pid+'.evidence',JSON.stringify(grant));
  }
  const {endpoint,incarnation,pid,parent,expires}=grant;
  let ticket={mode:grant.mode,seal:digest(grant),endpoint,incarnation,pid,parent,expires};
  const source=Object.create(io);
  const scenario=fault.match(/^(cold-)?reg-(\w+)$/)?.[2];
  const target=()=>scenario&&(!fault.startsWith('cold-')||ticket.mode==='attached');
  let registration,retained=0,stopped=false,arrived=false;
  function evidence(){
    const items=(rig.group?.lanes??[rig.setup]).map(a=>p.lookup(root+a.lane+'.permit').data);
    const permits=digest(items.map(bytes=>createHash('sha256').update(bytes).digest('hex')));
    const rows=items.map(bytes=>JSON.parse(bytes));
    return {seal:ticket.seal,permits,issued:Math.max(...rows.map(p=>p.issued)),
      expires:Math.min(...rows.map(p=>p.expires))};
  }
  function arrive(){
    if(!target())return;
    arrived=true;
    if(scenario==='edge')sample=100001;
    if(scenario==='withdraw')invalidatePermit(rig,'alpha','exclusive');
    if(scenario==='sibling')invalidatePermit(rig,'beta','exclusive');
    if(scenario==='cancel')stopped=true;
  }
  let samples=0;
  if(fault.startsWith('observe-')){
    f.gate.expires=100001;
    const edge=Number(fault.split('-')[2]);
    Object.defineProperty(source,'now',{value:()=>++samples>=edge?100001:100000});
  }
  let armed=false,afterApproval=false,changed=false,enforced=false;
  const revoked=new AbortController();
  const originalSeal=ticket.seal;
  function replace(){
    if(changed)return;
    changed=true;
    if(change==='clockRoster')p.put(root+profile+'.operator.sha256',digest('withdrawn'));
    if(change==='clockBridge')p.put(root+'bridge-'+pid+'.evidence',JSON.stringify({...grant,exclusive:false}));
    if(change==='readEndpoint')ticket={...ticket,incarnation:digest('replacement')};
    if(change==='readGate')f.gate.approved=false;
    if(change==='restore'){
      const same=p.lookup(root+profile+'.operator.sha256').data;
      const saved=Buffer.from(same);
      same.fill(0);
      revoked.abort();
      saved.copy(same);
      return;
    }
    revoked.abort();
  }
  let lastBridge=false;
  if(['clockRoster','clockBridge'].includes(change)){
    const open=p.fs.openSync;
    p.fs.openSync=function(name,...args){
      if(armed&&afterApproval&&name===root+'bridge-'+pid+'.evidence')lastBridge=true;
      return open.call(this,name,...args);
    };
  }
  let sample=100000;
  if(scenario||boundary.length||fault.startsWith('window-')||fault.startsWith('initial-'))
    Object.defineProperty(source,'now',{value:()=>{
      if(lastBridge)replace();
      return sample;
    }});
  let elapsed=0;
  if(change?.startsWith('elapsed'))Object.defineProperty(source,'tick',{value:()=>io.tick()+elapsed});
  let lastRead=false;
  function disturb(where){
    if(where==='registration-arrival')arrive();
    if(where===stage){
      armed=true;
      if(change==='restore')replace();
      if(change==='refs')refs.journal+='Other';
      if(change==='changedRoster'){
        const altered=structuredClone(rig.x.manifest);
        substitute(altered.github,'installationId');
        p.put(root+profile+'.operator',JSON.stringify(altered));
        p.put(root+profile+'.operator.sha256',digest(altered));
      }
      if(change==='bytes')p.put(root+profile+'.operator','{}');
      if(change==='roster')p.put(root+profile+'.operator.sha256',digest('withdrawn'));
      if(change==='extra'){
        grant.extra=true;
        p.put(root+'bridge-'+pid+'.evidence',JSON.stringify(grant));
        ticket={...ticket,seal:digest(grant)};
      }
      if(change==='withdrawn')f.auth.current=false;
      if(change?.startsWith('withdrawn')&&change!=='withdrawn')
        p.files.delete(root+change.slice(9)+'-lease.evidence');
      if(change==='gate')f.gate.approved=false;
      if(change==='late')lastRead=true;
      if(change?.startsWith('permit')&&!change.endsWith('edge')){
        const lane=change.startsWith('permitalpha')?'alpha':'beta';
        invalidatePermit(rig,lane,change.slice(6+lane.length));
      }
      if(change==='member')p.put(io.packageDir+'\\native-host.mjs','different');
      if(change==='consent')p.put(root+'alpha-startup.evidence',JSON.stringify({...rig.consent,authorized:false}));
      if(change==='group'){
        const file=root+'group.evidence';
        p.put(file,JSON.stringify({...JSON.parse(p.lookup(file).data),paused:true}));
      }
      if(change==='prior')sample=edge;
      if(change==='assertion')sample=101000;
      if(['preflight','approval','installation'].includes(change))sample=edge;
    }
    if(fault==='initial-'+where+'-pid')ticket={...ticket,pid:ticket.pid+10};
    if(fault==='initial-'+where+'-incarnation')ticket={...ticket,incarnation:digest('replacement')};
    if(fault==='initial-'+where+'-expiry')sample=grant.expires;
    if(fault==='initial-'+where+'-withdrawal')
      p.put(root+'bridge-'+pid+'.evidence',JSON.stringify({...grant,exclusive:false}));
  }
  disturb('entry');
  const effects=[];
  Object.defineProperties(source,{pid:{value:pid+100},parent:{value:parent+200},spawn:{value:undefined}});
  const file=root+'operator-entry-'+source.pid+'.evidence';
  const record={pid:source.pid,parent:source.parent,operator:f.plan.operator,incarnation:digest('operator instance'),
    plan:digest(f.plan),profile,mode,count:fault.startsWith("cold")?2:1,issued:99900,expires:125000,isolated:true,exclusive:true,
    protected:true,authenticated:fault!=='unverified'};
  const publish=()=>p.put(file,JSON.stringify(record));
  publish();
  const calls=[],control=[],terminalReceipts=[];let approved;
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
    if(!viaWire&&action==='register')arrive();
    if(!viaWire&&guard)disturb(action);
    if(guard)assert.equal(guard(),true);
    if(action==='register'&&value.ticket){
      assert.ok(guard);
      assert.deepEqual(value.registration,registration);
      value=value.ticket;
      if(target()&&scenario==='late')sample=100001;
      if(target()&&scenario==='transit')stopped=true;
      for(let part=0;part<3;part++){
        if(target()&&scenario==='partial'&&part===1)sample=100001;
        if(stopped||sample>=registration.expires||sample<registration.issued)throw Error('held');
        retained++;
      }
    }
    if(['reserve','sign','exchange','commit','register','open'].includes(action)){
      // A one-way supervisor cancellation defeats even a positive
      // confirmation that was already in transit at withdrawal.
      if(action===stage&&change==='inTransit'){changed=true;revoked.abort();}
      if(enforced&&revoked.signal.aborted)throw Error('held');
      effects.push(action);
    }
    switch(action){
      case 'begin':return f.plan;
      case 'preflight':
        if(fault==='window-late')sample=100001;
        return f.gate;
      case 'approval':
        if(armed){
          afterApproval=true;
          if(['readEndpoint','readGate'].includes(change))replace();
        }
        return f.auth;
      case 'custody':
        if(armed&&change?.startsWith('elapsed'))elapsed=1;
        if(armed&&change?.startsWith('permit')&&change.endsWith('edge'))sample=100001;
        if(mismatch==='unavailable')return false;
        if(mismatch==='foreign')return digest({...value,roster:digest('replacement')});
        enforced=true;
        return !revoked.signal.aborted&&value.binding===record.plan&&value.roster===grant.operator&&
          value.policy===grant.policy&&value.seal===originalSeal&&
          value.refs.filter(r=>r.ledger===refs.ledger&&r.journal===refs.journal&&
            r.repository===refs.repository).length===1?digest(value):false;
      case 'ready':return true;
      case 'reserve':if(reserved)return false;reserved=true;return true;
      case 'sign':return true;
      case 'references':return {...refs};
      case 'refs':return true;
      case 'exchange':return f.facts.expires;
      case 'installation':return f.facts;
      case 'commit':return value.receipt;
      case 'endpoint':if(lastRead)sample=edge;return ticket;
      case 'registration':
        if(target()&&scenario==='absent')throw Error('held');
        if(!registration||registration.seal!==ticket.seal)registration=evidence();
        if(stopped)throw Error('held');
        if(target()&&scenario==='other')return {...registration,permits:digest('other')};
        if(target()&&scenario==='substitution'&&arrived)return {...registration,seal:digest('other')};
        return {...registration};
      case 'register':
        if(target())throw Error('uncertain');
        if(fault==='cold-guard'&&ticket.mode==='attached')throw Error('uncertain');
        if(fault==='interrupted'||change?.startsWith('permit')||change?.startsWith('elapsed')||change?.startsWith('withdrawn'))throw Error('uncertain');
        return {seal:value.seal,registration:digest(registration??null),incarnation:fault==='swap'?digest('other'):value.incarnation,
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
        assert.equal(value.seal,ticket.seal);
        assert.ok(!terminalReceipts.includes(ack));
        terminalReceipts.push(ack);
        if(fault==='lost-terminal')throw Error('held');
        peer=false;
        return ack;
      case 'finish':
        assert.equal(terminalReceipts.length,record.count);
        assert.deepEqual(value.receipts,terminalReceipts);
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
      case 'dispose':disturb('disposed');return fault!=='disposal';
      case 'cancel':return true;
      case 'close':return fault!=='close-refused';
      default:throw Error('unexpected action');
    }
  };
  const stats={total:0,max:0};
  const link=viaWire||(follow&&!scenario&&fault!=='cold-direct')||encodeOpen||fault.startsWith('observe-wire-')?
    (valid=>boundedLink(valid,frames(valid),stats,encodeOpen,viaWire?disturb:()=>{})):frames;
  return {retained:()=>retained,run:()=>protectedOperator([mode,profile],source,link),calls,control,effects,changed:()=>changed,samples:()=>samples,waiting:()=>waiting,opened:()=>opened,counts:()=>link===frames?{total,max}:stats};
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

// Match the exact delivered pair to the two independent receipts for each
// operation. A second disclosure alone would not demonstrate second pickup.
function verifyAttempts(rig){
  const events=rig.journal();
  const pulls=rig.lines.filter(r=>r.result?.content?.length===2);
  assert.equal(pulls.length,2);
  const receipts=new Set(),operations=new Set(),bindings=new Set();
  let end=-1;
  for(const [index,pull] of pulls.entries()){
    const [content,reference]=pull.result.content;
    const {operation,binding}=JSON.parse(reference.text);
    assert.ok(!operations.has(operation)&&!bindings.has(binding));
    operations.add(operation);
    bindings.add(binding);
    const task=createHash('sha256').update(content.text).digest('hex');
    const rows=events.filter(e=>e.data?.entry?.operation===operation);
    assert.ok(events.indexOf(rows[0])>end);
    assert.deepEqual(rows.map(e=>e.kind),['reserve','commit','reserve','commit','consume',
      'record','reserve','commit','record','reserve','commit']);
    const consume=rows[4];
    assert.equal(consume.data.binding,binding);
    assert.equal(consume.session,rig.p.permit.session);
    assert.equal(consume.data.entry.task,task);
    assert.deepEqual(consume.data.entry,rows[3].data.entry);
    for(const row of rows){
      assert.equal(row.session,consume.session);
      assert.equal(row.owner,consume.owner);
      assert.equal(row.data.entry.task,task);
    }
    for(const [pos,stage] of [[5,'pickup'],[8,'complete']]){
      const {query,proof}=rows[pos].data;
      const previous=rows[pos-1].data.entry;
      assert.deepEqual(query.entry,previous);
      assert.equal(query.previous,previous.receipt);
      assert.equal(query.stage,stage);
      assert.equal(query.binding,binding);
      const result=stage==='pickup'?null:createHash('sha256').update('independent result '+index).digest('hex');
      assert.deepEqual(proof,{stage,binding,previous:previous.receipt,authenticated:true,
        durable:true,independent:true,receipt:digest([operation,stage]),result});
      assert.ok(!receipts.has(proof.receipt));
      receipts.add(proof.receipt);
      for(const row of rows.slice(pos+1,pos+3))
        assert.deepEqual(row.data.entry,{...previous,stage,receipt:proof.receipt});
    }
    end=events.indexOf(rows.at(-1));
  }
  assert.equal(receipts.size,4);
}

for(const profile of ['claude-enterprise','opencode-go']){
  for(const fault of ['none','writer','wire']){
    test(profile+' operator entry attached original output '+fault,async()=>{
      const rig=await consolePair(profile);
      const s=await setup(profile,'run',fault,rig,null,null,null,fault==='wire');
      const result=await s.run();
      assert.equal(result.state,fault!=='writer'?'closed':'held',s.calls.slice(-8).join(','));
      const disclosed=rig.lines.filter(x=>x.result?.content?.length===2);
      assert.equal(disclosed.length,fault!=='writer'?2:0);
      if(fault!=='writer')verifyAttempts(rig);
      assert.equal(rig.journal().filter(e=>e.kind==='consume').length,fault!=='writer'?2:1);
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
  for(const path of ['direct','wire'])test(profile+' operator entry cold launch then observed attachment and two tasks '+path,async t=>{
    let observed,finish,release,entry;
    const available=new Promise(resolve=>{observed=resolve;});
    const fixture=new Promise(resolve=>{release=resolve;});
    const rig=await consolePair(profile,profile==='opencode-go',false,false,async initial=>{
      entry=await setup(profile,'run',path==='direct'?'cold-direct':'cold-ok',null,initial,()=>{
        assert.equal(initial.p.calls.length,1);
        assert.equal(entry.calls.filter(s=>s==='terminal').length,1);
        observed({state:'requested'});
        return fixture;
      },null,path==='wire');
      finish=entry.run();
      return Promise.race([available,finish]);
    });
    release(rig);
    const result=await finish;
    assert.equal(result.state==='closed'?'closed':entry.calls.slice(-12).join(','),'closed');
    assert.equal(rig.p.calls.length,1);
    verifyAttempts(rig);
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

// Structural contract only. CheckServiceExamples runs in the separate managed
// test build. Node must never acquire a Windows identity or a signing handle.
test('service custody guards the managed entry and every worker session',()=>{
  const text=readFileSync(new URL('./WindowsEntry.cs',import.meta.url),'utf8');
  const op=readFileSync(new URL('./WindowsOperator.cs',import.meta.url),'utf8');
  const signer=readFileSync(new URL('./WindowsSigner.cs',import.meta.url),'utf8');
  const start=text.slice(text.indexOf('internal static bool Start('),text.indexOf('private string invocation,'));
  assert.ok(start.includes('CheckServiceBinding(b,custody)'));
  assert.ok(start.indexOf('CheckServiceBinding(b,custody)')<start.indexOf('new WindowsSigner('));
  assert.match(start,/ServiceCurrent\(custody\)/);
  assert.match(start,/b with \{Current=Current\}/);
  assert.match(text,/WindowsIdentity\.GetCurrent\(true\)/);
  assert.ok(text.includes('@"NT SERVICE\\"'));
  assert.match(text,/CheckServiceExamples\(\)/);
  assert.ok(text.includes('p.PlanDigest==Hash(Canonical(b.Plan))'));
  assert.ok(text.includes('p.NodeCreated==custody.NodeCreated'));
  assert.ok(text.includes('p.NodeId==custody.Node.Id'));
  assert.ok(text.includes('p.Sid==custody.Principal.Value'));
  assert.ok(text.includes('custody.Principal.Equals(account.User)'));
  assert.ok(text.includes('p.OwnerSid==custody.Owner.Value && p.WorkerSid==custody.Worker.Value'));
  assert.ok(text.includes('p.Issued<=now && now<p.Expires'));
  assert.ok(text.includes('WindowsWorker.DemandWorker(policy.Worker,policy.Principal,'));
  assert.ok(text.includes('policy.Session,policy.Current)'));
  assert.match(text,/Lane\.Original\.SessionId|e\.Original\.SessionId/);
  assert.ok(text.includes('observed.Client.SessionId'));
  assert.ok(op.includes('process.SessionId!=session'));
  assert.ok(op.includes('!IsTokenRestricted(caller.AccessToken)'));
  assert.ok(signer.includes('key.ExportPolicy == CngExportPolicies.None'));
  assert.doesNotMatch(text+op+signer,/LogonUser|CreateService|SetServiceStatus|CngKey\.(?:Create|Import)\(/);
});
for(const profile of ['claude-enterprise','opencode-go']){
  for(const fault of ['owner','worker','actor','isolated','ownerImportOnly','workerDenied','machineScoped','signOnly']){
    test(profile+' service preflight rejects '+fault+' without enrollment',async()=>{
      const f=enrollmentFixture(profile);
      f.gate[fault]=fault==='actor'?f.gate.worker:['owner','worker'].includes(fault)?f.gate.operator:false;
      assert.deepEqual(readiness(profile,f.host),{state:'held'});
      assert.ok(Object.values(f.counters).every(n=>n===0));
    });
  }
}

for(const profile of ['claude-enterprise','opencode-go']){
  for(const mode of ['check','run']){
    for(const fault of ['service-actor','service-owner','service-principal','service-worker','service-no-isolation']){
      test(profile+' service operator entry '+mode+' refuses '+fault,async()=>{
        const s=await setup(profile,mode,fault);
        assert.equal((await s.run()).state,'held');
        assert.equal(s.opened(),false);
        assert.ok(!s.calls.some(a=>['reserve','register','listen','sign','exchange','open','terminal'].includes(a)));
      });
    }
  }
}

for(const profile of ['claude-enterprise','opencode-go']){
  for(const fault of ['future','expiry','late','current']){
    test(profile+' service plan window '+fault+' before readiness',async()=>{
      const s=await setup(profile,'check','window-'+fault);
      assert.equal((await s.run()).state,fault==='current'?'ready-for-owner-review':'held');
      assert.ok(s.calls.every(k=>['begin','ready','preflight'].includes(k)));
      assert.equal(s.opened(),false);
    });
  }
}
test('service plan window precedes the managed check return',()=>{
  const text=readFileSync(new URL('./WindowsEntry.cs',import.meta.url),'utf8');
  const live=text.split('private void Live()')[1].split('private void CheckLane()')[0];
  const check=live.indexOf('if (b.Mode == "check") return;');
  assert.ok(check>0&&live.slice(0,check).includes('CheckPlanWindow(b.Plan,now)'));
  assert.ok(text.includes('CheckPlanWindow(b.Plan,Now())'));
  assert.ok(text.includes('entry.Live();')&&text.includes('CheckWindowExamples('));
});
test('service invocation acknowledgment requires the original decision and session before launch',()=>{
  const text=readFileSync(new URL('./WindowsEntry.cs',import.meta.url),'utf8');
  const server=text.split('if(action=="invocation")')[1].split('if(action=="listen")')[0];
  const worker=text.split('internal static WorkerOutcome StartWorker(')[1].split('private static WorkerOutcome RunWorker')[0];
  assert.ok(server.includes('CheckWorkerAck(')&&server.indexOf('CheckWorkerAck(')<server.indexOf('return invocation;'));
  assert.ok(text.includes('p.OriginalDecision==OriginalDecision(b.Initial)'));
  assert.ok(worker.includes('policy.ServiceBinding')&&worker.includes('policy.Session'));
  assert.ok(worker.includes('CheckWorkerDecision(')&&worker.indexOf('CheckWorkerDecision(')<worker.indexOf('Send(slot,'));
  assert.ok(text.includes('CheckWorkerExamples('));
  assert.ok(worker.includes('ack=WorkerAck(policy.ServiceBinding,decision)'));
  assert.ok(text.includes('Text(row,"ack")==WorkerAck(service,decision)'));
  assert.ok(text.includes('Text(reply,"decision")==decision'));
  assert.ok(text.includes('Text(challenge,"decision")==workerDecision'));
  assert.ok(server.includes('CheckWorkerAck(receipt,seal,invocation,session,binding,decision)'));
});

test('restricted identity and session precede the first worker read',()=>{
  const text=readFileSync(new URL('./WindowsEntry.cs',import.meta.url),'utf8');
  const op=readFileSync(new URL('./WindowsOperator.cs',import.meta.url),'utf8');
  const start=text.split('internal static WorkerOutcome StartWorker(')[1].split('private static WorkerOutcome RunWorker')[0];
  const required=start.indexOf('WindowsWorker.DemandWorker(');
  assert.ok(required>=0&&required<start.indexOf('Read(slot)'));
  assert.ok(start.includes('ReadInvocation(Demand,()=>Read(slot))'));
  assert.ok(text.includes('CheckFirstReadExamples('));
  assert.ok(op.includes('CheckIdentity(impersonating!=null'));
  assert.ok(op.includes('worker.Equals(caller.User)'));
  assert.ok(op.includes('!IsTokenRestricted(caller.AccessToken)'));
  assert.ok(op.includes('CheckSession(session)'));
});

for(const profile of ['claude-enterprise','opencode-go']){
  const steps=['reserve','sign','exchange','commit'];
  for(const phase of ['entry',...steps]){
    for(const fault of ['withdrawal','pid','incarnation','expiry']){
      test(profile+' original endpoint '+phase+' '+fault,async()=>{
        const s=await setup(profile,'run','initial-'+phase+'-'+fault);
        const result=await s.run();
        assert.equal(result.state,'held');
        assert.equal(s.opened(),false);
        assert.deepEqual(s.effects,steps.slice(0,phase==='entry'?0:steps.indexOf(phase)));
        assert.ok(!s.calls.includes('listen')&&!s.calls.includes('terminal'));
      });
    }
  }
  test(profile+' original endpoint retired after terminal disposal',async()=>{
    const s=await setup(profile,'run','initial-disposed-pid');
    assert.equal((await s.run()).state,'requested');
    assert.equal(s.calls.filter(x=>x==='terminal').length,1);
    assert.equal(s.calls.filter(x=>x==='dispose').length,1);
    assert.equal(s.calls.at(-1),'finish');
  });
}
test('original endpoint managed custody before enrollment and through terminal',()=>{
  const text=readFileSync(new URL('./WindowsEntry.cs',import.meta.url),'utf8');
  const live=text.split('private void Live()')[1].split('private void CheckLane()')[0];
  assert.ok(live.includes('NeedsLane(')&&live.includes('CheckLane()'));
  assert.ok(text.includes('CheckLaneExamples('));
  assert.ok(text.includes('Require(!reserved && Confirm(id))'));
  assert.ok(text.includes('Require(installation!=null && !committed && Confirm(id))'));
});

for(const profile of ['claude-enterprise','opencode-go']){
  for(const path of ['direct','wire']){
    for(const offset of [1,0]){
      test(profile+' final preflight equality '+path+' offset '+offset,async()=>{
        const baseline=await setup(profile,'check','observe-'+path+'-Infinity');
        assert.equal((await baseline.run()).state,'ready-for-owner-review');
        const edge=baseline.samples()-offset;
        assert.ok(edge>0);
        const s=await setup(profile,'check','observe-'+path+'-'+edge);
        assert.equal((await s.run()).state,'held');
        assert.ok(s.samples()>=edge);
        assert.deepEqual(s.effects,[]);
        assert.equal(s.opened(),false);
      });
    }
  }
}

for(const profile of ['claude-enterprise','opencode-go']){
  const phases=['reserve','sign','exchange','commit'];
  for(const phase of phases){
    test(profile+' original endpoint wire withdrawal at '+phase,async()=>{
      const s=await setup(profile,'run','initial-'+phase+'-withdrawal',null,null,null,null,true);
      assert.equal((await s.run()).state,'held');
      assert.equal(s.counts().refused,phase);
      assert.deepEqual(s.effects,phases.slice(0,phases.indexOf(phase)));
      assert.equal(s.opened(),false);
    });
  }
}

for(const profile of ['claude-enterprise','opencode-go']){
  for(const path of ['direct','wire']){
    const stages=['reserve','sign','exchange','commit'];
    for(const phase of ['entry',...stages]){
      const cases=['bytes','roster','extra'];
      if(phase!=='entry')cases.push('preflight','late','approval','withdrawn','gate');
      if(phase!=='entry')cases.push('prior');
      if(phase==='commit')cases.push('installation');
      if(phase==='sign'||phase==='exchange')cases.push('assertion');
      for(const fault of cases){
        test(profile+' enrollment boundary '+path+' '+phase+' '+fault,async()=>{
          const s=await setup(profile,'run','boundary-'+phase+'-'+fault,null,null,null,null,path==='wire');
          const result=await s.run();
          assert.deepEqual(s.effects,stages.slice(0,phase==='entry'?0:stages.indexOf(phase)));
          assert.equal(result.state,'held');
          assert.equal(s.opened(),false);
          assert.ok(!s.calls.includes('listen')&&!s.calls.includes('terminal'));
          for(const step of stages)assert.ok(s.calls.filter(x=>x===step).length<=1);
        });
      }
    }
  }
}

for(const profile of ['claude-enterprise','opencode-go']){
  for(const path of ['direct','wire']){
    test(profile+' enrollment boundary '+path+' valid renewal',async()=>{
      const s=await setup(profile,'run','boundary-commit-renew',null,null,null,null,path==='wire');
      assert.equal((await s.run()).state,'requested');
      assert.deepEqual(s.effects,['reserve','sign','exchange','commit','register','open']);
    });
    for(const phase of ['listen','open']){
      test(profile+' enrollment boundary '+path+' '+phase+' roster',async()=>{
        const s=await setup(profile,'run','boundary-'+phase+'-roster',null,null,null,null,path==='wire');
        assert.equal((await s.run()).state,'held');
        assert.equal(s.opened(),false);
        assert.deepEqual(s.effects,['reserve','sign','exchange','commit','register']);
        assert.ok(!s.calls.includes('terminal'));
      });
    }
  }
}

for(const action of ['reserve','sign','exchange','commit']){
  test('enrollment boundary short confirmation holds once for '+action,()=>{
    const reply=packet({id:1,state:'guard',value:null});
    let offset=0,writes=0,checked=false;
    const call=operatorFrames((b,o,n)=>{
      const count=reply.copy(b,o,offset,offset+n);offset+=count;return count;
    },(b,o,n)=>{
      writes++;
      if(writes===1)return n;
      assert.equal(checked,true);
      assert.deepEqual(JSON.parse(b.subarray(o+4,o+n)),{id:1,action:'confirm',payload:true});
      return n-1;
    },()=>true);
    assert.throws(()=>call(action,null,()=>{checked=true;return true;}));
    assert.equal(writes,2);
    assert.throws(()=>call(action,null,()=>true));
    assert.equal(writes,2);
  });
}

test('enrollment boundary generic frame guard cannot replace channel authority',()=>{
  let live=true;
  const w=wire([{id:1,state:'guard',value:null}],()=>live);
  assert.throws(()=>w.call('reserve',null,()=>{live=false;return true;}));
  assert.deepEqual(w.frames().map(x=>x.action),['reserve']);
});

for(const profile of ['claude-enterprise','opencode-go']){
  for(const path of ['direct','wire']){
    const stages=['reserve','sign','exchange','commit'];
    for(const key of ['installationId','appId','repositoryId','repositoryNumber','incarnation',
      'lane','profile','scope','extra','extraLane','missingSession','ledger','journal','repository','unavailable','foreign']){
      test(profile+' original authority '+path+' mismatched '+key,async()=>{
        const s=await setup(profile,'run','identity-'+key,null,null,null,null,path==='wire');
        const result=await s.run();
        assert.deepEqual(s.effects,[]);
        assert.equal(result.state,'held');
        assert.equal(s.opened(),false);
        assert.ok(!s.calls.includes('listen')&&!s.calls.includes('terminal'));
      });
    }
    for(const phase of stages){
      for(const change of ['clockRoster','clockBridge','readEndpoint','readGate','restore','inTransit','refs','changedRoster']){
        test(profile+' original authority '+path+' '+phase+' '+change,async()=>{
          const s=await setup(profile,'run','boundary-'+phase+'-'+change,null,null,null,null,path==='wire');
          const result=await s.run();
          if(!['refs','changedRoster'].includes(change))assert.equal(s.changed(),true);
          assert.deepEqual(s.effects,stages.slice(0,stages.indexOf(phase)));
          assert.equal(result.state,'held');
          assert.equal(s.opened(),false);
          assert.ok(!s.calls.includes('terminal'));
          for(const step of stages)assert.ok(s.calls.filter(x=>x===step).length<=1);
        });
      }
    }
  }
}

test('original authority managed confirmation requires the original live fence',()=>{
  const text=readFileSync(new URL('./WindowsEntry.cs',import.meta.url),'utf8');
  const confirm=text.split('private bool Confirm(long id,bool registering=false)')[1].split('private object Inspect')[0];
  assert.ok(confirm.includes('!registering || (refreshed && (index!=0 || compared))'));
  assert.ok(confirm.includes('committed || compared'));
  assert.ok(confirm.includes('action=="custody"'));
  assert.ok(text.includes('case "custody":'));
  assert.ok(text.includes('CheckFenceExamples();'));
  assert.ok(text.includes('f.Revoked.CanBeCanceled && !f.Revoked.IsCancellationRequested'));
  assert.ok(text.includes('Require(FenceCurrent(b))'));
});

const requiredFlags=['authorized','authenticated','protected','legacyFenced','exclusive','included',
  'quota','capacity','reviewed','nativeEvidence','independent'];
function deniedPolicy(rig,change){
  const {setup:a,x,p,root,consent}=rig;
  if(requiredFlags.includes(change))a[change]=false;
  else if(['paused','fallback'].includes(change))a[change]=true;
  else if(change==='truthy')a.authorized=1;
  else if(change==='profile')a.profile=a.profile==='opencode-go'?'claude-enterprise':'opencode-go';
  else if(change==='unknown')a.extra=true;
  else if(change==='version')a.version=3;
  else if(change==='channel')a.channel='unapproved';
  else if(change==='capture')a.capture='other';
  else if(change==='b'||change==='g'){
    const row=x.manifest.lanes[0];
    a.lane=row.lane.lane=row.standing.lane=change;
    a.operator=consent.operator=digest(x.manifest);
    p.put(root+a.profile+'.operator',JSON.stringify(x.manifest));
    p.put(root+a.profile+'.operator.sha256',a.operator);
    p.put(root+change+'-startup.evidence',JSON.stringify(consent));
  }else if(change==='operation')a.operation='0'.repeat(64);
  else if(change==='member')a.members['native-host.mjs']=digest('other');
  else if(change==='missingMember')delete a.members['authority.mjs'];
  else if(change==='extraMember')a.members['unapproved.mjs']=digest('other');
  else if(change==='consent')p.put(root+'alpha-startup.evidence',JSON.stringify({...consent,authenticated:false}));
  else if(change==='level')a.level=a.level==='L1'?'L2':'L1';
  else if(change==='scope'||change==='server'||change==='prompt'||change==='node')a[change]=digest('other');
  else assert.fail();
  rig.rig.put();
}
for(const profile of ['claude-enterprise','opencode-go']){
  for(const path of ['direct','wire']){
    const wire=path==='wire';
    for(const change of [...requiredFlags,'paused','fallback','truthy','profile','unknown','version',
      'channel','capture','b','g','operation','member','missingMember','extraMember','consent','level',
      'scope','server','prompt','node']){
      test(profile+' policy before enrollment '+path+' '+change,async()=>{
        const rig=await configured(profile);
        deniedPolicy(rig,change);
        const s=await setup(profile,'run','',null,rig,null,null,wire);
        const result=await s.run();
        assert.deepEqual(s.effects,[]);
        assert.equal(result.state,'held');
        assert.equal(s.opened(),false);
        assert.equal(rig.p.calls.length,0);
      });
    }
    const effects=['reserve','sign','exchange','commit'];
    for(const phase of effects){
      for(const change of ['member','consent','group']){
        test(profile+' policy before enrollment '+path+' '+phase+' '+change,async()=>{
          const multi=change==='group';
          const attached=multi?await admittedPair(profile):null;
          const s=await setup(profile,'run','boundary-'+phase+'-'+change,attached,null,null,null,wire);
          const result=await s.run();
          assert.deepEqual(s.effects,effects.slice(0,effects.indexOf(phase)));
          assert.equal(result.state,'held');
          assert.equal(s.opened(),false);
        });
      }
    }
    test(profile+' policy before enrollment '+path+' valid startup',async()=>{
      const s=await setup(profile,'run','none',null,null,null,null,wire);
      assert.equal((await s.run()).state,'requested');
      assert.deepEqual(s.effects,[...effects,'register','open']);
    });
    for(const change of ['valid','deniedSibling','capacity','budget','overlap','duplicate','mixed',
      'groupPaused','groupDenied','groupUnpartitioned','groupExpired','wrongGroup']){
      test(profile+' policy before enrollment '+path+' group '+change,async()=>{
        const rig=await admittedPair(profile);
        const {group,p,root}=rig;
        if(change==='deniedSibling')group.lanes[1].authorized=false;
        if(change==='capacity')group.capacity=1;
        if(change==='budget')group.budget--;
        if(change==='overlap')rig.second.fds[1]=0;
        if(change==='duplicate')group.lanes[1].operation=group.lanes[0].operation;
        if(change==='mixed')group.lanes[1].capture='native-v2';
        if(change!=='valid')rig.refresh();
        const file=root+'group.evidence';
        const grant=JSON.parse(p.lookup(file).data);
        if(change==='groupPaused')grant.paused=true;
        if(change==='groupDenied')grant.authorized=false;
        if(change==='groupUnpartitioned')grant.partitioned=false;
        if(change==='groupExpired')grant.expires=100000;
        if(change==='wrongGroup')grant.policy=digest('other policy');
        p.put(file,JSON.stringify(grant));
        // Stop the valid control at registration. No task or session is started here.
        const s=await setup(profile,'run','interrupted',rig,null,null,null,wire);
        const result=await s.run();
        assert.deepEqual(s.effects,change==='valid'?[...effects,'register']:[]);
        assert.equal(result.state,'held');
        assert.equal(s.opened(),false);
      });
    }
  }
}

for(const profile of ['claude-enterprise','opencode-go']){
  for(const path of ['direct','wire']){
    for(const change of ['session-alias','approval-alias','cold-pin','descriptor','wrong-session','matching-session']){
      test(profile+' policy before enrollment '+path+' '+change,async()=>{
        const present=change.endsWith('-session');
        const rig=present?await consolePair(profile):await configured(profile);
        const {p,x,root,setup:a,consent,lane}=rig;
        if(change==='session-alias')lane.session=lane.approval;
        if(change==='approval-alias')lane.approval=consent.approval=lane.console;
        if(change==='cold-pin'||change==='wrong-session')lane.session=digest('other session');
        if(change==='descriptor')lane.fds=[0,1,1];
        if(change==='matching-session')lane.session=p.permit.session;
        a.operator=consent.operator=digest(x.manifest);
        rig.rig.put();
        p.put(root+profile+'.operator',JSON.stringify(x.manifest));
        p.put(root+profile+'.operator.sha256',a.operator);
        p.put(root+'alpha-startup.evidence',JSON.stringify(consent));
        const count=p.calls.length;
        const s=await setup(profile,'run','skip',null,rig,null,null,path==='wire');
        const result=await s.run();
        const matching=change==='matching-session';
        assert.deepEqual(s.effects,matching?['reserve','sign','exchange','commit','register']:[]);
        assert.equal(result.state,matching?'skipped':'held');
        assert.equal(s.calls.filter(x=>x==='terminal').length,matching?1:0);
        assert.equal(s.opened(),false);
        assert.equal(p.calls.length,count);
      });
    }
  }
}

// The group fixture normally models only the active lane's local attachment.
// Supply the sibling's own original observations from its simulated launch.
async function admittedPair(profile){
  const rig=await consolePair(profile,false,true);
  const {p,root}=rig;
  const beta=JSON.parse(p.lookup(root+'beta.permit').data);
  const started=p.lookup(p.state+'\\beta.started').data;
  const {pid,requested}=JSON.parse(started);
  const receipt=createHash('sha256').update(started).digest('hex');
  const session=digest('second original');
  const {policy,operation,boot,bootStart}=beta;
  Object.assign(beta,{issued:requested,state:'present',idle:true,attached:true,
    pid,receipt,created:requested,session});
  p.put(root+'beta.permit',JSON.stringify(beta));
  p.put(root+'beta.origin',JSON.stringify({policy,operation,boot,bootStart,receipt,pid,session,created:requested}));
  const registration=JSON.parse(p.lookup(p.state+'\\beta.native').data).registration;
  const route=JSON.parse(p.lookup(root+'beta-route.evidence').data);
  Object.assign(route,{client:pid,parent:pid,registration,receipt,session});
  if(route.origin)route.origin.id=route.nativeId;
  p.put(root+'beta-route.evidence',JSON.stringify(route));
  for(const name of ['beta-lease','worker-842']){
    const file=root+name+'.evidence';
    const value=JSON.parse(p.lookup(file).data);
    Object.assign(value,{parent:pid,route:digest(route)});
    if(name==='beta-lease')Object.assign(value,{registration,receipt,session});
    p.put(file,JSON.stringify(value));
  }
  return rig;
}

function invalidatePermit(rig,lane,change){
  const {root,p}=rig;
  const name=root+lane+'.permit',permit=JSON.parse(p.lookup(name).data);
  if(change==='receipt'||change==='session')permit[change]=digest('contradiction');
  else if(change==='exclusive'||change==='idle'||change==='unreserved'||change==='legacyClear')permit[change]=false;
  else if(change==='expired')permit.expires=100000;
  else if(change==='edge')permit.expires=100001;
  else if(change==='changed')permit.expires--;
  else if(change==='scope')permit.native.workspaceId='1:987';
  else if(change==='wrongPid')permit.pid++;
  else if(change==='ended')return p.put(p.state+'\\'+lane+'.ended','retired');
  else if(change==='fence')return p.put(p.state+'\\console-'+permit.console,'withdrawn');
  else if(change==='ticket')return p.put(p.state+'\\'+lane+'.native','{}');
  else if(change==='origin')return p.put(root+lane+'.origin','{}');
  else if(change==='started')return p.put(p.state+'\\'+lane+'.started','{}');
  else throw Error('fixture');
  p.put(name,JSON.stringify(permit));
}

for(const profile of ['claude-enterprise','opencode-go']){
  for(const path of ['direct','wire']){
    const wire=path==='wire',prefix=profile+' durable permit '+path+' ';
    for(const lane of ['alpha','beta']){
      const multi=lane==='beta';
      for(const change of ['session','receipt','expired','exclusive','idle','unreserved','legacyClear',
        'scope','wrongPid','ended','fence','origin','ticket','started',...(multi?[]:['pinned'])]){
        test(prefix+lane+' '+change,async()=>{
          const rig=multi?await admittedPair(profile):await consolePair(profile);
          const {p,root,setup:a,consent,x}=rig;
          invalidatePermit(rig,lane,change==='pinned'?'session':change);
          if(change==='pinned'){
            rig.lane.session=JSON.parse(p.lookup(root+'alpha.permit').data).session;
            a.operator=consent.operator=digest(x.manifest);
            rig.rig.put();
            p.put(root+profile+'.operator',JSON.stringify(x.manifest));
            p.put(root+profile+'.operator.sha256',a.operator);
            p.put(root+'alpha-startup.evidence',JSON.stringify(consent));
          }
          const s=await setup(profile,'run','interrupted',multi?rig:null,multi?null:rig,null,null,wire);
          const writes=p.journal.length;
          assert.equal((await s.run()).state,'held');
          assert.deepEqual(s.effects,[]);
          assert.equal(p.journal.length,writes);
        });
      }
      const effects=['reserve','sign','exchange','commit'];
      for(const stage of effects){
        for(const change of ['exclusive','changed','edge']){
          test(prefix+lane+' '+stage+' '+change,async()=>{
            const rig=multi?await admittedPair(profile):await consolePair(profile);
            if(change==='edge')invalidatePermit(rig,lane,'edge');
            const s=await setup(profile,'run','boundary-'+stage+'-permit'+lane+change,
              multi?rig:null,multi?null:rig,null,null,wire);
            const writes=rig.p.journal.length;
            assert.equal((await s.run()).state,'held');
            assert.deepEqual(s.effects,effects.slice(0,effects.indexOf(stage)));
            assert.equal(rig.p.journal.length,writes);
          });
        }
      }
    }
    for(const state of ['clear','skip','attached']){
      test(prefix+'valid '+state,async()=>{
        const rig=state==='clear'?await configured(profile):await consolePair(profile);
        const attached=state==='attached';
        const s=await setup(profile,'run',attached?'interrupted':'none',attached?rig:null,
          attached?null:rig,null,null,wire);
        const writes=rig.p.journal.length;
        assert.equal((await s.run()).state,attached?'held':state==='skip'?'skipped':'requested');
        assert.deepEqual(s.effects,['reserve','sign','exchange','commit','register',...(state==='clear'?['open']:[])]);
        if(state!=='clear')assert.equal(rig.p.journal.length,writes);
      });
    }
  }
}

for(const profile of ['claude-enterprise','opencode-go']){
  for(const path of ['direct','wire']){
    for(const lane of ['alpha','beta']){
      for(const change of ['route','lease','registration','revoked','withdrawn','elapsed']){
        test(profile+' original permit custody '+path+' '+lane+' '+change,async()=>{
          const rig=lane==='alpha'?await consolePair(profile):await admittedPair(profile);
          const {p,root}=rig;
          if(change==='registration'){
            const file=p.state+'\\'+lane+'.native';
            p.put(file,JSON.stringify({...JSON.parse(p.lookup(file).data),registration:digest('replacement')}));
          }else if(change==='route'||change==='lease'||change==='revoked'){
            const file=root+lane+(change==='route'?'-route':'-lease')+'.evidence';
            const row=JSON.parse(p.lookup(file).data);
            if(change==='revoked')row.exclusive=false;
            else row.receipt=digest('other receipt');
            p.put(file,JSON.stringify(row));
          }
          if(change==='elapsed')invalidatePermit(rig,lane,'edge');
          const late=['withdrawn','elapsed'].includes(change);
          const s=await setup(profile,'run',late?'boundary-sign-'+change+lane:'interrupted',
            rig,null,null,null,path==='wire');
          const result=await s.run();
          assert.deepEqual(s.effects,late?['reserve']:[]);
          assert.equal(result.state,'held');
        });
      }
    }
  }
}

// The single permitted transition replaces a clear permit with the observed
// original launch. It must not bypass admission for the new endpoint.
for(const profile of ['claude-enterprise','opencode-go']){
  for(const change of ['session','receipt','exclusive','expired']){
    test(profile+' original permit after cold observation '+change,async()=>{
      let release,observed,entry,finish;
      const available=new Promise(resolve=>{observed=resolve;});
      const attached=new Promise(resolve=>{release=resolve;});
      const rig=await consolePair(profile,profile==='opencode-go',false,false,async initial=>{
        entry=await setup(profile,'run','cold-guard',null,initial,()=>{
          observed({state:'requested'});
          return attached;
        });
        finish=entry.run();
        return Promise.race([available,finish]);
      });
      invalidatePermit(rig,'alpha',change);
      release(rig);
      assert.equal((await finish).state,'held');
      assert.deepEqual(entry.effects,['reserve','sign','exchange','commit','register','open']);
      assert.equal(entry.calls.filter(a=>a==='listen').length,1);
      assert.equal(rig.p.calls.length,1);
      assert.equal(rig.journal().filter(e=>e.kind==='consume').length,0);
    });
  }
}

for(const profile of ['claude-enterprise','opencode-go']){
  for(const path of ['direct','wire']){
    const wire=path==='wire';
    for(const mode of ['startup','attached','sibling','observed']){
      const observed=mode==='observed';
      for(const change of ['edge','withdraw','cancel','absent','other','substitution','late','transit','partial']){
        const fault=mode==='sibling'&&change==='withdraw'?'sibling':change;
        test(profile+' registration deadline '+path+' '+mode+' '+fault,async()=>{
          let s,finish;
          const shorten=rig=>invalidatePermit(rig,mode==='sibling'?'beta':'alpha','edge');
          if(observed){
            let release,observed;
            const available=new Promise(resolve=>{observed=resolve;});
            const fixture=new Promise(resolve=>{release=resolve;});
            const rig=await consolePair(profile,profile==='opencode-go',false,false,async initial=>{
              s=await setup(profile,'run','cold-reg-'+fault,null,initial,()=>{
                observed({state:'requested'});
                return fixture;
              },null,wire);
              finish=s.run();
              return Promise.race([available,finish]);
            });
            shorten(rig);
            release(rig);
          }else{
            const rig=mode==='startup'?await configured(profile):mode==='sibling'?
              await admittedPair(profile):await consolePair(profile);
            shorten(rig);
            s=await setup(profile,'run','reg-'+fault,mode==='startup'?null:rig,
              mode==='startup'?rig:null,null,null,wire);
            finish=s.run();
          }
          assert.equal((await finish).state,'held');
          const base=['reserve','sign','exchange','commit'];
          const prefix=observed?[...base,'register','open']:['absent','other'].includes(fault)?[]:base;
          assert.deepEqual(s.effects,prefix);
          assert.equal(s.retained(),(observed?3:0)+(fault==='partial'?1:0));
          assert.equal(s.calls.filter(a=>a==='listen').length,observed?1:0);
          const before=s.retained();
          assert.equal((await s.run()).state,'held');
          assert.equal(s.retained(),before);
          assert.deepEqual(s.effects,prefix);
        });
      }
    }
  }
}

for(const profile of ['claude-enterprise','opencode-go']){
  for(const path of ['direct','wire']){
    for(const lane of ['alpha','beta','capture']){
      const cases=['valid','limit','writes','points','floor','excess','extraLimit','active','fraction',
        'negative','extra','predecessor','missing',...(lane==='capture'?['sourceField']:['source'])];
      for(const change of cases){
        test(profile+' attachment lease admission '+path+' '+lane+' '+change,async()=>{
          const capture=lane==='capture';
          const rig=lane==='beta'?await admittedPair(profile):await consolePair(profile,false,false,capture?'capture':false);
          const {root,p}=rig;
          const file=root+(capture?'alpha-host':lane+'-lease')+'.evidence';
          const owner=JSON.parse(p.lookup(file).data);
          const lease=capture?owner.lease:owner;
          if(change==='source')lease.source=profile==='opencode-go'?'claude-session':'opencode-session';
          if(change==='sourceField')lease.source='unexpected';
          if(change==='active')lease.goActive=profile==='opencode-go'?3:4;
          if(change==='fraction')lease.goActive=.5;
          if(change==='negative')lease.goActive=-1;
          if(change==='predecessor')lease.predecessor=true;
          if(['limit','writes','points','floor'].includes(change))lease.limits[change]=0;
          if(change==='excess')lease.limits.writes=lease.limits.limit+1;
          if(change==='extraLimit')lease.limits.extra=1;
          if(change==='extra')lease.extra=true;
          if(change==='missing')p.files.delete(file);else p.put(file,JSON.stringify(owner));
          const s=await setup(profile,'run','interrupted',rig,null,null,null,path==='wire');
          const writes=p.journal.length;
          assert.equal((await s.run()).state,'held');
          const valid=change==='valid';
          assert.deepEqual(s.effects,valid?['reserve','sign','exchange','commit','register']:[]);
          assert.equal(s.retained(),valid?3:0);
          assert.equal(p.journal.length,writes);
        });
      }
    }
  }
}

test('registration deadline managed source checks permit custody at each peer decision',()=>{
  // Source conformance only. The independent build must also exercise CheckWireExamples.
  const text=readFileSync(new URL('./WindowsEntry.cs',import.meta.url),'utf8');
  const registration=text.split('case "register":')[1].split('Require(committed && registered)')[0];
  const order=['Confirm(id,true)','Monitor.TryEnter(fence.Gate)','Live();',
    'Retain("peer",key,binding);','Live();','registered=true;','Monitor.Exit(fence.Gate)'];
  let at=0;
  for(const item of order){
    const found=registration.indexOf(item,at);
    assert.ok(found>=at,item);
    at=found+item.length;
  }
  assert.ok(text.includes('if(needsLane && !registered)'));
  assert.ok(text.includes('RegistrationCurrent(Lane.Registration,Text(Lane.Ticket,"seal"),now,Environment.TickCount64)'));
  assert.ok(text.includes('now<f.Expires && tick>=0 && tick<f.Deadline'));
  assert.ok(text.includes('CheckRegistrationExamples();'));
  assert.ok(text.includes('if(action=="registration")refreshed=true;'));
  const retain=text.split('private void Retain(')[1].split('private void Enrollment(')[0];
  assert.ok(retain.includes('Live();\n            using var f = new FileStream(file,FileMode.CreateNew'));
  assert.equal(retain.split('if(domain=="peer")Live();').length,3);
});
