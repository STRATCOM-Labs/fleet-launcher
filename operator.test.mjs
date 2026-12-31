import { allocation } from './storage.test.mjs';
// No client, transport, executable or credential is opened here.
import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { createHash } from 'node:crypto';
import { localPort, runLoop } from './delivery.mjs';
import { fixture } from './standalone.test.mjs';
import { runConfigured, reconcileOriginal, supervise, runOperator, openingRequirements } from './operator.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const profiles=['claude-enterprise','opencode-go'];
function pair(){
  const a=new EventEmitter(),b=new EventEmitter();
  for(const [x,y] of [[a,b],[b,a]]){
    x.connected=true;
    x.send=(msg,cb)=>{
      const copy=structuredClone(msg);
      queueMicrotask(()=>{if(x.connected)y.emit('message',copy);cb?.();});
      return true;
    };
    x.disconnect=()=>{
      if(!x.connected)return;
      x.connected=y.connected=false;
      a.emit('disconnect');b.emit('disconnect');
    };
  }
  return [a,b];
}
function setup(profile,count=2,key='alpha'){
  const [parent,child]=pair();
  const controller=new AbortController();
  const session=hash('original-session'+key);let owner=hash('incarnation');
  const claude=profile===profiles[0];
  const lane={profile,role:'writer',level:'L2',lane:key,queue:hash('queue'+key),policy:hash('policy'),
    config:hash('config'),boot:hash('boot'),generation:3,limit:2,emptyLimit:1,budget:20,
    approval:hash('approval'),channel:claude?'claude-channel':'opencode-session',
    selector:claude?'plugin:example@example':null,session,location:'system',
    console:hash('console'+key),fds:key==='alpha'?[0,1,2]:[3,4,5],
    refId:'REF_ledger_'+key,journalRefId:'REF_journal_'+key,repositoryId:'REPO_example'};
  const {role,level,queue,policy,config,boot,generation,limit,emptyLimit,budget,approval,channel}=lane;
  const binding={profile,role,level,lane:key,queue,owner,policy,session,config,boot,generation,limit,emptyLimit,budget};
  const calls=[],transfers=[],stored=[],claims=[];
  const issue=i=>({id:hash('id'+key+i),revision:1,task:hash('intent'+key+i),scope:hash('scope'+i),queue,
    profile,role,level,lane:key,operation:hash('operation'+key+i),stage:'ready',owner:null,receipt:null});
  const history=Array.from({length:count},(_,i)=>issue(i));
  const {refId,journalRefId,repositoryId}=lane;
  const branches=new Map([[refId,{head:hash(refId).slice(0,40),body:{version:1,revision:1,history}}],
    [journalRefId,{head:hash(journalRefId).slice(0,40),body:{version:1,events:[]}}]]);
  const authority={
    async admit(q){calls.push('admit');return q.owner===owner;},
    async consume(q){claims.push(q);calls.push('consume');return q.head===branches.get(refId).head;},
    async record(q){stored.push(q);calls.push(q.query.stage);return true;}
  };
  let challenge=null,confirmed=lane.session;
  const backend={refId,journalRefId,repositoryId,
    async exclusive(fn){return fn();},
    async graphql(doc,vars){
      const repo={id:repositoryId,isPrivate:true};
      if(doc.startsWith('query LedgerRef('))return {data:{node:{id:vars.id,prefix:'refs/heads/',
        repository:repo,target:{oid:branches.get(vars.id).head}}}};
      if(doc.startsWith('query LedgerFile(')){
        const [oid,name]=vars.expression.split(':');
        const b=branches.get(name==='ledger.json'?refId:journalRefId);
        assert.equal(oid,b.head);
        return {data:{node:{...repo,object:{isBinary:false,isTruncated:false,text:JSON.stringify(b.body)}}}};
      }
      assert.ok(doc.startsWith('mutation LedgerCommit('));
      const {branch,expectedHeadOid,fileChanges}=vars.input;
      const b=branches.get(branch.id);
      if(b.head!==expectedHeadOid)return {errors:[]};
      const next=JSON.parse(Buffer.from(fileChanges.additions[0].contents,'base64'));
      if(branch.id===refId){
        assert.deepEqual(next.history.slice(0,-1),history);
        history.push(next.history.at(-1));b.body.revision=next.revision;
      }else b.body=next;
      b.head=hash(JSON.stringify(next)).slice(0,40);
      if(b.loseReply)throw Error('uncertain');
      return {data:{createCommitOnBranch:{commit:{oid:b.head},ref:branch}}};
    },
    async inspect(request){
      const products=request.history.filter(e=>e.stage==='ready').map(e=>hash('product'+e.id));
      const approved=Object.hasOwn(authority,request.action)?await authority[request.action](request.payload):true;
      return {decision:hash(JSON.stringify(request)),authenticated:true,historyVerified:true,exclusive:true,
        legacyFenced:true,approved,included:true,quota:true,capacity:true,reviewed:true,supported:true,
        clear:true,paused:false,fallback:false,session:confirmed,products,challenge,cost:10,goActive:0,predecessor:null};
    }
  };
  const native={
    channel:lane.channel,selector:lane.selector,session,approved:true,enabled:true,
    sessionID:'ses_example',exclusive:true,retries:false,redirects:false,
    client:{session:{async prompt(frame){
      calls.push('prompt');transfers.push({method:'prompt',...frame});return {queued:true};
    }}},
    accepts:reply=>reply?.queued===true,
    async notification(frame){calls.push('notify');transfers.push(frame);},
    async request(frame){calls.push(frame.method);transfers.push(frame);return {status:200};},
    async execution(q){calls.push('execution');return {event:'session.execution.example',binding:q.binding};}
  };
  const flags={current:true,authorized:true,exclusive:true,legacyClear:true,authenticated:true,
    included:true,fallback:false,capacity:true,quota:true,supported:true,paused:false};
  const host={
    storage:allocation(history,lane.approval).open(),
    signal:controller.signal,now:()=>1000,expires:100000,
    check:()=>true,
    async bind(q){confirmed=lane.session;return {...backend,owner,approval:lane.approval};},
    async permit(method,q){if(method==='authorize')challenge=q.challenge;return {...flags,cost:10};},
    async attach(){confirmed=session;return {session,receipt:hash('startup'),native};},
    async resolve(q){
      assert.equal(calls.at(-1),'consume');
      const content='approved synthetic task '+q.entry.task;
      const body=JSON.stringify({synthetic:content});
      return {session,operation:q.entry.operation,task:q.entry.task,binding:q.binding,
        approved:true,content:claude?content:body,digest:hash(claude?content:body)};
    },
    async evidence(q,observed){
      if(!claude){
        assert.equal(observed.execution.binding,q.binding);
        assert.equal(observed.messages.status,200);
      }
      return {stage:q.stage,binding:q.binding,previous:q.previous,authenticated:true,durable:true,
        independent:true,receipt:hash(q.stage+q.binding),result:q.stage==='complete'?hash('result'+q.binding):null};
    },
    async quiet(){return true;},async extend(){return false;}
  };
  async function run(external=false){
    binding.session=lane.session;
    let control;
    try{if(!external)control=supervise(parent,lane,host);}
    catch{return {state:'held'};}
    const port=localPort(child,owner,refId,()=>({...binding}));
    try{
      const a=await port.admit({approval,channel,owner,binding});
      assert.equal(a.authenticated,true);
      assert.equal((await port.ledger.read()).state,'ok');
      const origin=await port.attach({owner,approval,session:lane.session});
      assert.equal(origin.session,session);binding.session=session;
      return await runLoop(port.ledger,port.host);
    }catch{return {state:'held'};}
    finally{port.close();control?.close();}
  }
  return {parent,child,controller,host,authority,lane,native,run,calls,transfers,claims,stored,history,flags,refId,branches,backend,owner:x=>{owner=x;},attached:()=>{confirmed=session;}};
}
for(const profile of profiles){
  test(profile+' original consumer through real parent forwards only once and records both proofs',async()=>{
    const s=setup(profile);
    assert.deepEqual(await s.run(),{state:'bounded',completed:2});
    assert.equal(s.claims.length,2);
    assert.deepEqual(s.stored.map(x=>x.query.stage),['pickup','complete','pickup','complete']);
    assert.equal(s.history.at(-1).stage,'complete');
    if(profile===profiles[0]){
      assert.equal(s.transfers.length,2);
      assert.equal(s.transfers[0].method,'notifications/claude/channel');
      assert.equal(s.transfers[0].params.meta.operation,s.claims[0].entry.operation);
    }else{
      assert.deepEqual(s.transfers.map(x=>x.method),['prompt','GET','GET','prompt','GET','GET']);
      assert.equal(s.transfers[0].sessionID,'ses_example');
      assert.equal(s.transfers[0].text,JSON.stringify({synthetic:'approved synthetic task '+s.claims[0].entry.task}));
      assert.equal(s.transfers[1].path,'/api/session/ses_example/message');
      assert.equal(s.calls.filter(x=>x==='execution').length,4);
    }
    assert.ok(s.calls.indexOf('consume')<s.calls.indexOf(profile===profiles[0]?'notify':'prompt'));
  });
  test(profile+' unknown consumption, cancellation and unsupported targets never call native clients',async()=>{
    for(const mode of ['consume','revoked','admit','unsupported','session','config','fallback','binding','task','body','deadline']){
      const s=setup(profile);
      if(mode==='consume')s.authority.consume=async()=>false;
      if(mode==='revoked')s.authority.consume=async()=>{s.controller.abort();return true;};
      if(mode==='admit')s.authority.admit=async()=>false;
      if(mode==='unsupported')s.native.enabled=false;
      if(mode==='session')s.native.session=hash('unrelated');
      if(mode==='config')s.lane.config=hash('other');
      if(mode==='fallback')s.flags.fallback=true;
      if(mode==='deadline')s.host.now=()=>s.host.expires;
      const resolve=s.host.resolve;
      if(['body','task','binding'].includes(mode))s.host.resolve=async q=>({...await resolve(q),[mode==='body'?'content':mode]:'wrong'});
      assert.equal((await s.run()).state,'held',mode);
      assert.equal(s.transfers.length,0,mode);
    }
  });
  test(profile+' queued and uncertain delivery never substitutes for independent evidence',async()=>{
    for(const mode of ['lost','mirror','wrong','missing','undurable','late']){
      const s=setup(profile);
      if(mode==='lost'){
        const method=profile===profiles[0]?'notification':'prompt';
        const target=profile===profiles[0]?s.native:s.native.client.session;
        const fn=target[method];
        target[method]=async q=>{await fn(q);throw Error('uncertain');};
      }
      if(mode==='undurable')s.authority.record=async()=>false;
      const evidence=s.host.evidence;
      s.host.evidence=async(q,r)=>{
        const proof=await evidence(q,r);
        if(mode==='mirror')proof.independent=false;
        if(mode==='wrong')proof.binding=hash('wrong');
        if(mode==='missing')return null;
        if(mode==='late')s.controller.abort();
        return proof;
      };
      assert.equal((await s.run()).state,'held',mode);
      assert.equal(s.history.at(-1).stage,'intent');
      assert.equal(s.claims.length,1);
      assert.equal(s.transfers.filter(f=>f.method!=='GET').length,1);
    }
  });
}

for(const profile of profiles){
  test(profile+' duplicate lanes and mixed profiles are rejected before admission',async()=>{
    const s=setup(profile);
    let count=0;
    const operator={ports:new Map(),preflight:async()=>{count++;return true;}};
    for(const entries of [[s.lane,s.lane],[setup(profiles.find(p=>p!==profile)).lane],[]]){
      assert.equal((await runOperator(profile,entries,operator)).state,'held');
    }
    assert.equal(count,0);
  });
  test(profile+' disconnect on withdrawal during a pending task prevents late handoff',async()=>{
    const s=setup(profile);
    let done;
    s.authority.consume=async()=>{
      queueMicrotask(()=>s.controller.abort());
      return new Promise(resolve=>{done=resolve;});
    };
    assert.equal((await s.run()).state,'held');
    done(true);
    await Promise.resolve();
    assert.equal(s.transfers.length,0);
  });
}
test('OpenCode rejects malformed session IDs and non-queue status',async()=>{
  for(const mode of ['session','status','unbound']){
    const s=setup('opencode-go');
    if(mode==='session')s.native.sessionID='not/a/session';
    if(mode==='status')s.native.client.session.prompt=async()=>({error:'unconfirmed'});
    if(mode==='unbound')s.native.execution=async()=>({event:'session.execution.example',binding:hash('another')});
    assert.equal((await s.run()).state,'held');
    assert.equal(s.stored.length,0);
  }
});
test('Claude requires the original explicitly enabled plugin selector',async()=>{
  for(const selector of ['plugin:other@example','server:test','--other',null]){
    const s=setup('claude-enterprise');
    s.native.selector=selector;
    assert.equal((await s.run()).state,'held');
    assert.equal(s.transfers.length,0);
  }
});

test('cold Claude requests require a protected explicit channel selector',async()=>{
  const s=setup(profiles[0]);
  s.lane.session=null;
  assert.deepEqual(openingRequirements(s.lane),{state:'verify-channel',
    selection:['--channels','plugin:example@example']});
  assert.equal((await s.run()).completed,2);
  assert.deepEqual(openingRequirements({...s.lane,selector:'server:unknown'}),{state:'held',reason:'unsupported-profile'});
});
test('cold OpenCode attachment requires independent proof before any delivery',async()=>{
  const s=setup(profiles[1]);
  s.lane.session=null;
  assert.equal((await s.run()).completed,2);
  assert.equal(s.claims[0].session,s.native.session);
});
test('expired deadline during consumption blocks the request even after a true reply',async()=>{
  const s=setup(profiles[0]);
  let t=1000;s.host.now=()=>t;
  s.authority.consume=async()=>{t=s.host.expires;return true;};
  assert.equal((await s.run()).state,'held');
  assert.deepEqual(s.transfers,[]);
});
test('only the exact operation can receive independent proof and the result cannot alias its prior receipt',async()=>{
  const s=setup(profiles[1]);
  const evidence=s.host.evidence;
  s.host.evidence=async(q,r)=>{
    const p=await evidence(q,r);
    if(q.stage==='complete')p.result=q.previous;
    return p;
  };
  assert.equal((await s.run()).state,'held');
  assert.equal(s.stored.length,1);
});
test('a slot cannot be shared across two registered identities',async()=>{
  const s=setup(profiles[1]);
  const extra={...s.lane,lane:'other',console:hash('new console'),approval:hash('other'),fds:[3,4,5]};
  const ports=new Map([[s.lane.lane,{lane:s.lane,link:s.parent,host:s.host}],
    [extra.lane,{lane:extra,link:s.parent,host:s.host}]]);
  assert.equal((await runOperator(profiles[1],[s.lane,extra],{ports,preflight:async()=>true})).state,'held');
  assert.deepEqual(s.calls,[]);
});

async function embedded(profile,cold=false,key='alpha'){
  const s=setup(profile,2,key),p=fixture(profile,'system',key);
  p.lane.role='writer';p.args[2]='writer';p.permit.native=p.nativeFor(p.lane);p.pin();
  if(!cold){assert.equal((await p.run()).state,'requested');p.present();}
  const {boot,console:consolePin,policy,operation,parent}=p.permit;
  Object.assign(s.lane,{policy,boot,generation:p.roster.generation,config:p.lane.config,console:consolePin,session:p.permit.session});
  const {queue,channel,limit,emptyLimit,budget,selector}=s.lane;
  const bytes=JSON.stringify({version:1,policy,operation,config:p.lane.config,boot,parent,refId:s.refId,
    queue,channel,limit,emptyLimit,budget,issued:99950,expires:109000,...(selector?{selector}:{})});
  s.lane.approval=hash(bytes);
  s.host.storage=allocation(s.history,s.lane.approval).open();
  p.put(p.state.slice(0,-5)+key+'.delivery',bytes);
  s.owner(hash(JSON.stringify(['watch/v1',s.lane.approval,hash('random launch nonce')])));
  const proof={parent,incarnation:hash('operator incarnation'),boot,console:consolePin,
    approval:s.lane.approval,selector,external:true,authenticated:true,exclusive:true};
  s.host.attach=async()=>{
    if(cold)p.present();s.attached();
    return {session:p.permit.session,receipt:p.permit.receipt,native:s.native};
  };
  const id=s.lane.lane;
  const operator={ports:new Map([[id,{lane:s.lane,io:p.io,host:s.host}]]),
    async preflight(){return true;},async attest(){return proof;},
    current(l,b){return b.incarnation===proof.incarnation && b.console===l.console;}};
  return {s,p,proof,operator,start:()=>runOperator(profile,[s.lane],operator)};
}
for(const profile of profiles){
  test(profile+' original workEntry and in-memory parent keep the same confirmed session',async()=>{
    const x=await embedded(profile);
    const r=await x.start();
    assert.equal(r.state,'bounded');
    assert.equal(r.lanes[0].completed,2);
    assert.equal(x.p.calls.length,1);
    assert.equal(x.s.claims.length,2);
    assert.equal(x.s.stored.length,4);
  });
  test(profile+' absent or disputed external parent never reaches admission',async()=>{
    for(const k of ['parent','selector','external','authenticated','incarnation','approval','boot','console','exclusive','current']){
      const x=await embedded(profile);
      if(k==='current')x.operator.current=()=>false;
      else x.proof[k]=false;
      assert.equal((await x.start()).state,'held');
      assert.deepEqual(x.s.calls,[]);
    }
  });
  test(profile+' original issuer cannot silently change during consume',async()=>{
    const x=await embedded(profile);
    x.s.authority.consume=async()=>{x.proof.incarnation=hash('replacement');return true;};
    assert.equal((await x.start()).state,'held');
    assert.equal(x.s.transfers.length,0);
  });
}
test('in-memory entry simulates fresh channel selection and two confirmed tasks for both profiles',async()=>{
  for(const profile of profiles){
    const x=await embedded(profile,true);
    const r=await x.start();
    assert.equal(r.state,'bounded');
    assert.equal(r.lanes[0].completed,2);
    assert.equal(x.p.calls.length,1);
    assert.deepEqual(x.p.calls[0].args,profile===profiles[0]?['--channels',x.s.lane.selector]:[]);
    assert.equal(x.s.claims.length,2);
    assert.equal(x.s.stored.length,4);
  }
});

async function rosterPair(profile){
  const first=await embedded(profile),second=await embedded(profile,false,'beta');
  const list=[first,second],lanes=list.map(x=>x.s.lane);
  const registry=new Map(list.map(x=>[x.s.lane.lane,x]));
  const operator={ports:new Map(list.flatMap(x=>[...x.operator.ports])),
    async preflight(){return true;},async attest(l){return registry.get(l.lane).proof;},
    current(l,p){return registry.get(l.lane).operator.current(l,p);}};
  return {first,second,lanes,operator,start:()=>runOperator(profile,lanes,operator)};
}
for(const profile of profiles){
  test(profile+' two separately fenced ledgers advance without head interference',async()=>{
    const r=await rosterPair(profile);
    const out=await r.start();
    assert.equal(out.state,'bounded');
    assert.deepEqual(out.lanes.map(x=>x.completed),[2,2]);
    for(const x of [r.first,r.second]){
      const {lane,claims,history,branches}=x.s;
      assert.deepEqual(claims.map(q=>q.entry.operation),history.slice(0,2).map(e=>e.operation));
      assert.equal(branches.get(lane.journalRefId).body.events.filter(e=>e.kind==='consume').length,2);
      assert.ok(history.every(e=>e.lane===lane.lane));
    }
  });
  test(profile+' one lane cannot credit an unrelated receipt or cause a false refill',async()=>{
    const r=await rosterPair(profile);
    const b=r.second.s;
    const evidence=b.host.evidence;
    b.host.evidence=async(q,o)=>{
      const proof=await evidence(q,o);
      if(q.stage==='complete')proof.binding=hash('other delivery');
      return proof;
    };
    assert.equal((await r.start()).state,'held');
    assert.equal(b.claims.length,1);
    assert.equal(b.history.at(-1).stage,'pickup');
    assert.equal(b.history[1].stage,'ready');
  });
  test(profile+' mixed ledger/journal aliases refuse before admission',async()=>{
    for(const key of ['refId','journalRefId','queue','session']){
      const r=await rosterPair(profile);
      r.lanes[1][key]=key==='journalRefId'?r.lanes[0].refId:r.lanes[0][key];
      assert.equal((await r.start()).state,'held');
      assert.deepEqual(r.first.s.calls,[]);
      assert.deepEqual(r.second.s.calls,[]);
    }
  });
  test(profile+' replacement operator reads the original committed intent without another call',async()=>{
    const x=await embedded(profile),s=x.s;
    s.host.evidence=async()=>{throw Error('uncertain');};
    assert.equal((await x.start()).state,'held');
    const before=JSON.stringify([...s.branches]);
    const q=s.claims[0];
    const cfg={...s.backend,owner:q.entry.owner,approval:s.lane.approval};
    const observed=await reconcileOriginal(cfg,q.entry.operation);
    assert.equal(observed.state,'ok');
    assert.equal(observed.entry.stage,'intent');
    assert.equal(JSON.stringify([...s.branches]),before);
    assert.equal(s.claims.length,1);
  });
  test(profile+' lost journal write leaves a permanent hold without repetition',async()=>{
    const x=await embedded(profile),s=x.s;
    s.branches.get(s.lane.journalRefId).loseReply=true;
    assert.equal((await x.start()).state,'held');
    const events=s.branches.get(s.lane.journalRefId).body.events;
    assert.equal(events.length,1);
    assert.equal((await x.start()).state,'held');
    assert.equal(events.length,1);
    assert.deepEqual(s.transfers,[]);
  });
}

for(const profile of profiles){
  test(profile+' two approved lanes from one pinned profile, no caller-supplied executable',async()=>{
    const r=await rosterPair(profile);
    const bytes=JSON.stringify({profile,lanes:r.lanes});
    r.operator.approved=async()=>bytes;
    r.operator.policyPin=()=>hash(bytes);
    const out=await runConfigured(profile,r.operator);
    assert.deepEqual(out.lanes.map(x=>x.completed),[2,2]);
  });
  test(profile+' changed, noncanonical or absent setup cannot reach a client',async()=>{
    for(const mode of ['unbound','changed','wrong-profile','injected','duplicate','stale']){
      const x=await embedded(profile);
      const original=JSON.stringify({profile,lanes:[x.s.lane]});
      let body=original;
      if(mode==='wrong-profile')body=JSON.stringify({profile:'other',lanes:[x.s.lane]});
      if(mode==='changed')body=original.replace('alpha','beta');
      if(mode==='injected')body=JSON.stringify({profile,lanes:[x.s.lane],options:[]});
      if(mode==='duplicate')body='{"profile":"other",'+body.slice(1);
      let reads=0;
      x.operator.approved=async()=>body;
      x.operator.policyPin=()=>mode==='changed'||(mode==='stale'&&++reads>1)?hash(original+'x'):hash(body);
      const r=await runConfigured(profile,mode==='unbound'?undefined:x.operator);
      assert.equal(r.state,'held',mode);
      assert.deepEqual(x.s.calls,[]);
    }
  });
  test(profile+' a globally duplicated product across two refs cannot be delivered twice',async()=>{
    const r=await rosterPair(profile);
    for(const x of [r.first,r.second]){
      const inspect=x.s.backend.inspect;
      x.s.backend.inspect=async q=>{
        const reply=await inspect(q);
        reply.products[0]=hash('shared product');
        return reply;
      };
    }
    assert.equal((await r.start()).state,'held');
    assert.ok(r.first.s.claims.length+r.second.s.claims.length<=1);
  });
}

for(const profile of profiles){
  test(profile+' original authenticated attachment must precede consumption in durable custody',async()=>{
    for(const cold of [true,false]){
      const x=await embedded(profile,cold);
      assert.equal((await x.start()).state,'bounded');
      const log=x.s.branches.get(x.s.lane.journalRefId).body.events;
      assert.equal(log.filter(v=>v.kind==='attach').length,1);
      const idx=log.findIndex(v=>v.kind==='attach');
      assert.ok(idx>0 && idx<log.findIndex(v=>v.kind==='consume'));
      assert.equal(log[idx].session,x.p.permit.session);
    }
  });
  test(profile+' unsupported or disputed attachment does not release a task',async()=>{
    const x=await embedded(profile,true);
    const inspect=x.s.backend.inspect;
    x.s.backend.inspect=async q=>{
      const proof=await inspect(q);
      if(q.action==='attach')proof.approved=false;
      return proof;
    };
    assert.equal((await x.start()).state,'held');
    assert.equal(x.s.transfers.length,0);
  });
}

for(const profile of profiles)for(const stage of ['pickup','complete']){
  test(profile+' original '+stage+' receipt advances after independently verified unrelated history',async()=>{
    const s=setup(profile,1);
    const original=s.host.evidence;
    const ledger=s.branches.get(s.lane.refId);
    let observed;
    s.host.evidence=async(q,value)=>{
      const proof=await original(q,value);
      if(q.stage===stage){
        observed=q.head;
        const row={...s.history[0],id:hash('foreign id'),task:hash('foreign task'),lane:'foreign',
          scope:hash('foreign scope'),queue:hash('foreign queue'),operation:hash('foreign operation')};
        s.history.push(row);
        for(const phase of ['claimed','intent','pickup','complete'])
          s.history.push({...row,stage:phase,owner:hash('independent'),receipt:hash('foreign '+phase)});
        ledger.body.revision+=5;
        ledger.head=hash(JSON.stringify(ledger.body)).slice(0,40);
      }
      return proof;
    };
    s.host.quiet=async()=>true;
    let clock=1000;
    s.host.now=()=>clock;
    s.host.quiet=async q=>{clock+=q.ms;return true;};
    assert.deepEqual(await s.run(),{state:'idle',completed:1});
    assert.equal(s.stored.find(p=>p.query.stage===stage).query.head,observed);
    assert.equal(s.history.at(-1).stage,'complete');
    assert.equal(s.claims.length,1);
    assert.equal(s.transfers.filter(f=>f.method!=='GET').length,1);
  });
}

export { embedded };
for(const profile of profiles){
  for(const cold of [true,false]){
    test(profile+' console must match the independent permit '+(cold?'cold':'warm'),async()=>{
      const x=await embedded(profile,cold);
      x.proof.console=x.s.lane.console=hash('other console');
      assert.equal((await x.start()).state,'held');
      assert.equal(x.p.calls.length,cold?0:1);
      assert.equal(x.s.calls.includes('admit'),false);
      assert.equal(x.s.transfers.length,0);
    });
  }
  for(const change of ['withdraw','deadline']){
    test(profile+' final startup guard during reservation '+change,async()=>{
      const x=await embedded(profile,true),fs=x.p.fs,sync=fs.fsyncSync;
      let changed=false;
      fs.fsyncSync=fd=>{
        sync(fd);
        if(x.p.journal.length===3){
          changed=true;
          if(change==='withdraw')x.proof.incarnation=hash('revoked');
          else x.s.host.now=()=>x.s.host.expires;
        }
      };
      assert.equal((await x.start()).state,'held');
      assert.equal(changed,true);
      assert.equal(x.p.calls.length,0);
    });
  }
  for(const key of ['io','host','slot']){
    test(profile+' no changing '+key+' between selection and startup',async()=>{
      const x=await embedded(profile,true),y=await embedded(profile,true);
      const n=x.s.lane.lane;
      x.operator.preflight=async()=>{
        const a=x.operator.ports.get(n),b=y.operator.ports.get(n);
        if(key==='slot')x.operator.ports.set(n,b);
        else a[key]=b[key];
        return true;
      };
      assert.equal((await x.start()).state,'held');
      for(const z of [x,y]){
        assert.equal(z.p.calls.length,0);
        assert.equal(z.s.calls.includes('admit'),false);
      }
    });
  }
  test(profile+' two lanes cannot switch permit consoles',async()=>{
    const r=await rosterPair(profile);
    const a=r.first,b=r.second;
    a.proof.console=a.s.lane.console=b.p.permit.console;
    b.proof.console=b.s.lane.console=a.p.permit.console;
    assert.equal((await r.start()).state,'held');
    for(const z of [a,b])assert.equal(z.s.transfers.length,0);
  });
}
for(const step of ['execution','request']){
  for(const valid of [true,false])test('OpenCode '+step+' across authorization expiry, renewed='+valid,async()=>{
    const x=await embedded('opencode-go'),{p,s}=x;
    const initial=s.native[step];
    let pending=true,t=100000;
    p.io.now=()=>t;p.io.uptime=()=>(t-p.permit.bootStart)/1000;
    s.native[step]=async(q,renew)=>{
      if(pending){
        pending=false;
        if(valid){
          const owner=hash(JSON.stringify(['watch/v1',s.lane.approval,hash('random launch nonce')]));
          const body=JSON.stringify({version:1,original:s.lane.approval,previous:s.lane.approval,
            owner,session:p.permit.session,sequence:1,request:renew.header.request,issued:t,expires:109999});
          p.put(p.state.slice(0,-5)+'alpha.renewal-'+owner+'-1',body);
          renew(hash(body));
          await Promise.resolve();
        }
        t=109000;
      }
      return initial.call(s.native,q);
    };
    assert.equal((await x.start()).state,valid?'bounded':'held');
    assert.equal(pending,false);
    assert.equal(s.transfers.filter(f=>f.method!=='GET').length,valid?2:1);
  });
}

for(const profile of profiles){
  for(const step of ['wait','extend']){
    test(profile+' authenticated arrival at '+step+' takes a fresh snapshot and never resends',async()=>{
      const s=setup(profile),rows=s.history.splice(0);
      let t=1000,wakes=0,waits=0;
      s.host.now=()=>t;
      s.host.quiet=async q=>{waits++;t+=q.ms;return true;};
      s.host.takeRefresh=g=>{
        if(g.step!==step)return false;
        assert.equal(++wakes,1);
        const b=s.branches.get(s.lane.refId);
        s.history.push(...rows);b.body.revision++;b.head=hash(JSON.stringify(b.body)).slice(0,40);
        return true;
      };
      assert.deepEqual(await s.run(),{state:'bounded',completed:2});
      assert.equal(wakes,1);
      assert.equal(waits,step==='wait'?0:1);
      assert.equal(s.claims.length,2);
    });
  }
}

for(const profile of profiles){
  for(const mode of ['missing','low','after-reserve','drift']){
    test(profile+' storage parent holds '+mode+' without a claimed ledger row',async()=>{
      const s=setup(profile),x=allocation(s.history,s.lane.approval);
      s.host.storage=mode==='missing'?undefined:x.open();
      if(mode==='low')x.free.X=0n;
      const inspect=s.backend.inspect;
      s.backend.inspect=async q=>{
        const facts=await inspect(q);
        if(mode==='after-reserve'&&q.action==='reserved')x.free.X=0n;
        if(mode==='drift'&&q.action==='commit')x.plan.epoch=hash('replacement');
        return facts;
      };
      assert.equal((await s.run()).state,'held');
      assert.ok(s.history.every(e=>e.stage==='ready'));
      assert.equal(s.transfers.length,0);
      assert.equal(s.branches.get(s.lane.journalRefId).body.events.filter(x=>x.kind==='reserve').length,
        mode==='after-reserve'?1:0);
    });
  }
}

for(const profile of profiles){
  for(const phase of ['clock','claimed','intent','resolve','observe']){
    test(profile+' storage parent loss at '+phase,async()=>{
      const s=setup(profile),x=allocation(s.history,s.lane.approval);
      const proof=x.source.proof;
      let withdrawn=false,calls=0;
      x.source.proof=()=>withdrawn?null:proof();
      if(phase==='clock')x.source.now=()=>++calls>=3?x.plan.expires:1000;
      s.host.storage=x.open();
      const graphql=s.backend.graphql,resolve=s.host.resolve,evidence=s.host.evidence;
      s.backend.graphql=async(...args)=>{
        const value=await graphql(...args);
        if(s.history.at(-1)?.stage===phase)withdrawn=true;
        return value;
      };
      s.host.resolve=async q=>{
        const task=await resolve(q);
        if(phase==='resolve')withdrawn=true;
        return task;
      };
      s.host.evidence=async(...args)=>{
        if(phase==='observe')withdrawn=true;
        return evidence(...args);
      };
      const result=await s.run();
      assert.equal(result.state,'held');
      assert.equal(s.history.at(-1).stage,({clock:'ready',resolve:'intent',observe:'complete'})[phase]??phase);
      assert.equal(s.transfers.filter(f=>f.method!=='GET').length,phase==='observe'?1:0);
      if(phase!=='clock')assert.ok(withdrawn);
      assert.equal(s.history.filter(e=>e.stage==='claimed').length,phase==='clock'?0:1);
    });
  }
}
