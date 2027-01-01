// Synthetic ports only. No shell, external session, clock or persistent data.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { createFleet, cli, parseHint, summarizeIntegrations } from './fleet.mjs';
import { planAppend, reconcileBatches } from './fleet.mjs';

test('engine declaration and direct entry support the selected Node test mode',()=>{
  const pkg=JSON.parse(readFileSync(new URL('./package.json',import.meta.url),'utf8'));
  assert.equal(pkg.engines.node,'22.20.0 || 22.22.2 || >=24.2.0');
  assert.equal(typeof import.meta.main,'boolean');
  const version=process.versions.node;
  const [major,minor]=version.split('.').map(Number);
  const exact22=version==='22.20.0' || version==='22.22.2';
  assert.ok(exact22 || major>24 || (major===24 && minor>=2));
  const isolation=exact22?'--experimental-test-isolation=none':'--test-isolation=none';
  const docs=readFileSync(new URL('./README.md',import.meta.url),'utf8').split(/\r?\n/);
  for(const suite of ['fleet.test.mjs','queue.test.mjs','standalone.test.mjs','claim-ledger.test.mjs','delivery.test.mjs','operator.test.mjs','authority.test.mjs','operator-authority.test.mjs','built-in-operator.test.mjs','native-host.test.mjs','native-observation.test.mjs','native-pull.test.mjs','storage.test.mjs','github-app.test.mjs','operator-issues.test.mjs','release.test.mjs','isolation.test.mjs'])
    assert.ok(docs.includes('node --permission --allow-fs-read=. --test '+isolation+' '+suite));
});

const id = n => createHash('sha256').update('sample-' + n).digest('hex');
const profiles = ['claude-enterprise', 'opencode-go'];
function intent(profile = profiles[0], action = 'refresh') {
  return { profile, action, role:'lead', recipient:id(1), session:id(2), generation:1,
    operation:id(3), task:id(4), from:id(5), to:id(6) };
}

// Each rig owns one independent in-memory ledger for a single synthetic intent.
function rig(request = intent(), shared = {}) {
  const x = { claims:0, writes:0, reads:0, stage:'absent', revision:1, overrides:{} };
  const change = (key, value) => ({...value, ...x.overrides[key]});
  let ticket = shared.claim ?? id(request.operation+'-claim');
  x.changeClaim=value=>{ticket=value;};
  const native = shared.native ?? id(request.operation+'-native');
  const profileEvidence = request.profile === 'claude-enterprise'
    ? {client:'claude-code',provider:'anthropic',subscription:'enterprise'}
    : {client:'opencode',provider:'opencode',subscription:'go'};
  const completed = () => x.stage === 'complete';
  function receipt(q) {
    return completed() ? {binding:q.binding, claim:ticket, native, task:q.task,
      outcome:'applied', units:23, costMicros:0, coverage:'included'} : null;
  }
  x.authority = {
    read(q) {
      x.reads++;
      assert.ok(Object.isFrozen(q));
      return change('view', {binding:q.binding, revision:x.revision, stage:x.stage,
        current:completed()?q.to:q.from, previous:completed()?q.from:q.to,
        claim:x.stage==='absent'?null:ticket, receipt:receipt(q),
        lock:'current',unlocked:true, laneOpen:true, draftFree:true, reservationsSafe:true,
        historyIntact:true, handoverSafe:true, billingOpen:true, settled:completed()});
    },
    verify(q, view, session) {
      assert.ok(Object.isFrozen(view) && Object.isFrozen(session));
      return change('proof', {binding:q.binding, revision:view.revision, capability:q.action,...profileEvidence,billingVerified:true,
        from:q.from, to:q.to, authenticated:true, delegated:true, packageVerified:true,
        sessionVerified:true, quotaCurrent:true, includedOnly:true, fallback:false});
    },
    claim(q, view, proof) {
      x.claims++;
      assert.equal(view.revision,x.revision);
      assert.equal(proof.binding,q.binding);
      assert.equal(x.stage,'absent');
      x.stage='claimed';
      x.revision++;
      return change('ticket',{binding:q.binding,revision:x.revision,claim:ticket});
    },
  };
  x.adapter = {
    inspect(q) {
      return change('session',{binding:q.binding, ...profileEvidence,visible:true, interactive:true, attached:true,
        eligible:true, exclusive:true, idle:true, pending:false, receipt:receipt(q)});
    },
    deliver(q, grant) {
      x.writes++;
      assert.equal(grant.claim,ticket);
      assert.equal(grant.revision,x.revision);
      assert.equal(q.task,request.task);
      assert.equal(q.recipient,request.recipient);
      assert.equal(q.profile,request.profile);
      assert.equal(x.stage,'claimed');
      x.stage='complete';
      x.revision++;
      return change('ack',{binding:q.binding,claim:ticket,native});
    },
  };
  x.open = () => createFleet(x.authority,x.adapter);
  x.fleet = x.open();
  x.q = request;
  return x;
}
function held(result) {
  assert.equal(result.state,'held');
  assert.equal(result.billing,'unknown');
  assert.equal(result.usage,null);
}
function untouched(x) { assert.deepEqual([x.claims,x.writes],[0,0]); }

for (const profile of profiles) {
  for (const action of ['refresh','rollback']) {
    test(profile+' '+action+' reconciles once across restart',async()=>{
      const x=rig(intent(profile,action));
      assert.equal((await x.fleet.status(x.q)).state,'pending');
      assert.equal((await x.fleet.preflight(x.q)).state,'ready');
      untouched(x);
      const result=await x.fleet[action](x.q);
      assert.equal(result.state,'complete');
      assert.equal(result.billing,'included');
      assert.deepEqual(result.usage,{units:23,costMicros:0});
      assert.equal((await x.fleet[action](x.q)).state,'complete');
      assert.equal((await x.open()[action](x.q)).state,'complete');
      assert.deepEqual([x.claims,x.writes],[1,1]);
    });
  }
  test(profile+' offline CLI and library never acquire authority',async()=>{
    for(const action of ['status','preflight','refresh','rollback']) {
      assert.equal((await cli([action,profile])).state,'plan');
      const result=await cli([action,profile,'--demo']);
      assert.equal(result.demo,true);
      assert.equal(result.state,({status:'pending',preflight:'ready',refresh:'complete',rollback:'complete'})[action]);
      const q=intent(profile,action==='rollback'?'rollback':'refresh');
      assert.equal((await createFleet()[action](q)).state,'plan');
    }
  });
}


const composeHeld = {state:'held',executable:false,exitCode:2};

function composeBoundary({authorized=true, revoke=false}={}) {
  const controller=new AbortController(), {signal}=controller;
  const host=id('compose host'),principal=id('compose principal'),generation=1;
  const ticket=Object.freeze({host,generation,issued:10,expires:50});
  const deployment=Object.freeze({profile:'opencode-go',host,principal,generation,signal,ticket});
  const calls=[];
  const unexpected=()=>{calls.push('unexpected');throw Error('no task authorized');};
  const boundary=Object.freeze({
    deployment,
    observe(deployed,context,selection){
      calls.push('observe');
      assert.equal(deployed,deployment);
      assert.equal(context,null);
      assert.equal(selection,null);
      if(revoke)controller.abort();
      return Object.freeze({deployment,context,selection,principal,generation,signal,now:20,expires:40,
        authenticated:true,original:true,exclusive:true,storage:true,entitled:authorized,priorClear:true,
        includedOnly:true,paidOverflowDisabled:true,fallback:false});
    },
    prepare(capture){
      calls.push('prepare');
      assert.equal(typeof capture,'function');
      return null;
    },
    bind:unexpected,select:unexpected,ticket:unexpected,receipts:unexpected
  });
  return {boundary,calls};
}

test('the public Compose invocation holds without a protected boundary',async()=>{
  assert.deepEqual(await cli(['compose','opencode-go']),composeHeld);
});

test('the public Compose invocation uses the protected bridge for the exact selection only',async()=>{
  const {boundary,calls}=composeBoundary();
  for(const args of [['compose','claude-enterprise'],['compose','opencode-go','--demo'],
    ['Compose','opencode-go'],['compose','opencode-go '],['compose','auto']])
    assert.equal((await cli(args,boundary)).state,'held');
  assert.deepEqual(calls,[]);
  assert.deepEqual(await cli(['compose','opencode-go'],boundary),composeHeld);
  assert.deepEqual(calls,['observe','observe','prepare']);
});

test('custody loss holds before preparation and repeats cannot restart the same operator',async()=>{
  for(const flags of [{authorized:false},{revoke:true}]){
    const {boundary,calls}=composeBoundary(flags);
    assert.deepEqual(await cli(['compose','opencode-go'],boundary),composeHeld);
    assert.deepEqual(await cli(['compose','opencode-go'],boundary),composeHeld);
    assert.deepEqual(calls,['observe']);
  }
});

test('Compose selection rejects argument and custody accessors without reading them',async()=>{
  const {boundary,calls}=composeBoundary();
  let reads=0;
  const withGetter=['compose','opencode-go'];
  Object.defineProperty(withGetter,'1',{get(){reads++;throw Error('argument getter');}});
  assert.equal((await cli(withGetter,boundary)).state,'held');
  const proxied=new Proxy(['compose','opencode-go'],{get(){reads++;throw Error('argument proxy');}});
  assert.equal((await cli(proxied,boundary)).state,'held');
  const boundaryProxy=new Proxy(boundary,{get(){reads++;throw Error('boundary proxy');}});
  assert.deepEqual(await cli(['compose','opencode-go'],boundaryProxy),composeHeld);
  const accessor={...boundary};
  Object.defineProperty(accessor,'deployment',{get(){reads++;throw Error('boundary getter');}});
  assert.deepEqual(await cli(['compose','opencode-go'],Object.freeze(accessor)),composeHeld);
  assert.equal(reads,0);
  assert.deepEqual(calls,[]);
});

test('Fleet keeps the native and Compose command modules out of eager imports',()=>{
  const source=readFileSync(new URL('./fleet.mjs',import.meta.url),'utf8');
  assert.deepEqual([...source.matchAll(/^import .+ from '([^']+)';$/gm)].map(m=>m[1]),
    ['node:crypto','node:util/types','./storage.mjs','./queue.mjs']);
  assert.deepEqual([...source.matchAll(/\bimport\('([^']+)'\)/g)].map(m=>m[1]),
    ['./standalone.mjs','./compose-cli.mjs','./compose-operator.mjs','./compose-access.mjs']);
});

test('no commands, custom endpoints, accessors or malformed pins',async()=>{
  for(const args of [['exec',profiles[0]],['refresh','unknown'],['refresh',profiles[0],'--host']])
    held(await cli(args));
  const x=rig();
  let invoked=false;
  for(const q of [{...x.q,command:'other'},{...x.q,to:'latest'},{...x.q,to:x.q.from},
    {...x.q,generation:0},{...x.q,get task(){invoked=true;}}]) held(await x.fleet.refresh(q));
  held(await x.fleet.rollback(x.q));
  assert.equal(invoked,false);
  assert.equal(x.reads,0);
  untouched(x);
});

for (const [part,fields] of Object.entries({
  view:{unlocked:false,laneOpen:false,draftFree:false,reservationsSafe:false,historyIntact:false,
    handoverSafe:false,billingOpen:false,binding:id(40),current:id(41)},
  proof:{capability:'rollback',authenticated:false,delegated:false,packageVerified:false,
    sessionVerified:false,quotaCurrent:false,includedOnly:false,fallback:true,to:id(42),revision:0},
  session:{visible:false,interactive:false,attached:false,eligible:false,exclusive:false,
    idle:false,pending:true,binding:id(43)},
})) test('deny every contradictory '+part+' field before claim',async()=>{
  for(const [key,value] of Object.entries(fields)){
    const x=rig();
    x.overrides[part]={[key]:value};
    held(await x.fleet.refresh(x.q));
    untouched(x);
  }
});

test('wrong prior release and uncertain ledger block rollback',async()=>{
  for(const change of [{previous:id(90)},{stage:'uncertain'},{stage:'failed'},{stage:'claimed'}]){
    const x=rig(intent(profiles[1],'rollback'));
    x.overrides.view=change;
    held(await x.fleet.rollback(x.q));
    untouched(x);
  }
});

test('binding covers all fields, including other profile and recipient',async()=>{
  const x=rig();
  let binding;
  const read=x.authority.read;
  x.authority.read=q=>{const v=read(q);binding??=q.binding;return {...v,binding};};
  const fleet=x.open();
  assert.equal((await fleet.preflight(x.q)).state,'ready');
  for(const [k,v] of Object.entries({...Object.fromEntries(['recipient','session','operation','task','from','to']
    .map(k=>[k,id(99)])),profile:profiles[1],role:'other',generation:2,action:'rollback'})){
    held(await x.open().preflight({...x.q,[k]:v}));
  }
  untouched(x);
});

test('reentry invalidates outstanding proof before claim',async()=>{
  const x=rig();
  const verify=x.authority.verify;
  let fleet;
  x.authority.verify=async(...args)=>{held(await fleet.refresh(x.q));return verify(...args);};
  fleet=x.open();
  held(await fleet.refresh(x.q));
  untouched(x);
});

test('interruption after claim preserves the original and prevents delivery',async()=>{
  const x=rig();
  const claim=x.authority.claim;
  let fleet;
  x.authority.claim=async(...args)=>{const ticket=claim(...args);held(await fleet.status(x.q));return ticket;};
  fleet=x.open();
  held(await fleet.refresh(x.q));
  held(await fleet.refresh(x.q));
  held(await x.open().refresh(x.q));
  assert.deepEqual([x.claims,x.writes],[1,0]);
});

test('fresh checks detect withdrawal or claim replacement',async()=>{
  for(const [part,change] of [['view',{claim:id(42)}],['proof',{delegated:false}],['session',{pending:true}]]){
    const x=rig();
    const claim=x.authority.claim;
    x.authority.claim=(...args)=>{const ticket=claim(...args);x.overrides[part]=change;return ticket;};
    held(await x.open().refresh(x.q));
    assert.deepEqual([x.claims,x.writes],[1,0]);
  }
});

test('lost claim response and stale absent read never reissue locally',async()=>{
  const x=rig();
  x.authority.claim=()=>{x.claims++;throw Error('uncertain');};
  const fleet=x.open();
  held(await fleet.refresh(x.q));
  held(await fleet.refresh(x.q));
  held(await fleet.rollback(intent(profiles[1],'rollback')));
  assert.deepEqual([x.claims,x.writes],[1,0]);
});

for (const action of ['refresh','rollback']) test(action+' lost acknowledgment reconciles read-only',async()=>{
  const x=rig(intent(profiles[1],action));
  const deliver=x.adapter.deliver;
  x.adapter.deliver=(...args)=>{deliver(...args);throw Error('lost');};
  const fleet=x.open();
  held(await fleet[action](x.q));
  assert.equal((await fleet.status(x.q)).state,'complete');
  assert.equal((await fleet[action](x.q)).state,'complete');
  assert.deepEqual([x.claims,x.writes],[1,1]);
});

test('partial delivery blocks even after restart',async()=>{
  const x=rig();
  x.adapter.deliver=()=>{x.writes++;x.stage='uncertain';throw Error('lost');};
  const fleet=x.open();
  held(await fleet.refresh(x.q));
  held(await fleet.refresh(x.q));
  held(await x.open().refresh(x.q));
  assert.deepEqual([x.claims,x.writes],[1,1]);
});

test('conflicting native acknowledgment is never silently replaced',async()=>{
  const x=rig();
  x.overrides.ack={native:id(77)};
  held(await x.fleet.refresh(x.q));
  held(await x.fleet.status(x.q));
  assert.equal(x.writes,1);
});

test('independent settlement and exact usage agreement are mandatory',async()=>{
  for(const delta of [{units:24},{native:id(33)},{task:id(88)},{costMicros:1},{coverage:'unknown'},
    {units:undefined},{units:-1},{units:Infinity},{units:0.1},{units:Number.MAX_SAFE_INTEGER+1}]){
    const x=rig();
    x.stage='complete';x.revision=2;
    const inspect=x.adapter.inspect;
    x.adapter.inspect=q=>{const s=inspect(q);return {...s,receipt:{...s.receipt,...delta}};};
    held(await x.open().status(x.q));
    untouched(x);
  }
  const x=rig();
  x.stage='complete';x.revision=2;
  x.overrides.view={settled:false};
  held(await x.fleet.refresh(x.q));
  untouched(x);
});

test('completed receipt and operation binding cannot be overwritten',async()=>{
  const x=rig();
  assert.equal((await x.fleet.refresh(x.q)).state,'complete');
  x.stage='absent';
  held(await x.fleet.refresh(x.q));
  held(await x.fleet.refresh({...x.q,recipient:id(65)}));
  assert.deepEqual([x.claims,x.writes],[1,1]);
});

function group(profile,action='refresh',duplicate=null) {
  const shared=duplicate ? {[duplicate]:id(id(301)+'-'+duplicate)} : {};
  const rigs = ['lead','builder','reviewer'].map((role,i)=>rig({...intent(profile,action),role,
    recipient:id(101+i),session:id(201+i),operation:id(301+i),task:id(401+i)},i===1?shared:{}));
  const rows=rigs.map(x=>x.q);
  function route(port,methods){
    return Object.fromEntries(methods.map(name=>[name,(q,...args)=>{
      const x=rigs.find(item=>item.q.role===q.role);
      assert.equal(q.operation,x.q.operation);
      return x[port][name](q,...args);
    }]));
  }
  const fleet=createFleet(route('authority',['read','verify','claim']),route('adapter',['inspect','deliver']));
  return {rigs,rows,fleet,run:(cmd=action)=>fleet.reconcile(profile,cmd,rows)};
}

function changeClaim(x,replacement) {
  const read=x.authority.read, inspect=x.adapter.inspect;
  x.authority.read=q=>{
    const v=read(q);
    return {...v,claim:replacement,receipt:v.receipt && {...v.receipt,claim:replacement}};
  };
  x.adapter.inspect=q=>{
    const s=inspect(q);
    return {...s,receipt:s.receipt && {...s.receipt,claim:replacement}};
  };
}

test('first observed claim cannot be substituted even by matching host and adapter',async()=>{
  for(const intermediate of [false,true]){
    const x=rig();
    x.stage='claimed';
    held(await x.fleet.status(x.q));
    changeClaim(x,id(99));
    if(intermediate){x.revision++;held(await x.fleet.status(x.q));}
    x.stage='complete'; x.revision++;
    held(await x.fleet.refresh(x.q));
    untouched(x);
  }
});

test('hold highest observed claim revision through repeated reads and partial inspection',async()=>{
  for(const delta of [-1,0,1]){
    const x=rig();
    x.stage='claimed';
    for(const n of [2,4,8,8,12]){
      x.revision=n;
      x.overrides.session={idle:n!==12};
      held(await x.fleet.status(x.q));
    }
    x.overrides.session={};
    x.stage='complete';x.revision+=delta;
    const r=await x.fleet.status(x.q);
    if(delta===1) assert.equal(r.state,'complete'); else held(r);
    untouched(x);
  }
});

test('lost ack retains subsequent read claim floor for rollback',async()=>{
  for(const delta of [-1,0,1]){
    const x=rig(intent(profiles[1],'rollback'));
    x.adapter.deliver=()=>{x.writes++;throw Error('lost');};
    const f=x.open();
    held(await f.rollback(x.q));
    for(const n of [3,6,9]){x.revision=n;held(await f.status(x.q));}
    x.stage='complete';x.revision+=delta;
    const r=await f.rollback(x.q);
    if(delta===1) assert.equal(r.state,'complete'); else held(r);
    assert.deepEqual([x.claims,x.writes],[1,1]);
  }
});

test('lost ack with changed claim or changed completed receipt stays held',async()=>{
  const x=rig();
  x.adapter.deliver=()=>{x.writes++;throw Error('lost');};
  const fleet=x.open();
  held(await fleet.refresh(x.q));
  changeClaim(x,id(444));x.stage='complete';x.revision++;
  held(await fleet.status(x.q));
  assert.equal(x.writes,1);
  const y=rig();
  assert.equal((await y.fleet.refresh(y.q)).state,'complete');
  y.revision=12;
  assert.equal((await y.fleet.status(y.q)).state,'complete');
  y.revision=10;
  held(await y.fleet.status(y.q));
});

for(const profile of profiles){
  test(profile+' requires explicit matching client, provider and subscription on both ports',async()=>{
    for(const part of ['proof','session']){
      for(const field of ['client','provider','subscription']){
        const x=rig(intent(profile));
        const other=profile==='opencode-go'?['claude-code','anthropic','enterprise']:['opencode','opencode','go'];
        x.overrides[part]={[field]:other[['client','provider','subscription'].indexOf(field)]};
        held(await x.fleet.refresh(x.q));
        untouched(x);
      }
    }
  });

  test(profile+' mixed roles keep individual holds and never replay eligible target',async()=>{
    const g=group(profile);
    g.rigs[0].overrides.view={laneOpen:false};
    g.rigs[2].overrides.view={lock:'unknown'};
    for(let n=0;n<2;n++){
      const r=await g.run();
      assert.equal(r.state,'held');
      assert.deepEqual(r.results.map(v=>v.role),['lead','builder','reviewer']);
      assert.deepEqual(r.results.map(v=>v.state),['held','complete','held']);
    }
    assert.deepEqual(g.rigs.map(x=>x.writes),[0,1,0]);
    assert.deepEqual(g.rigs.map(x=>x.claims),[0,1,0]);
  });

  test(profile+' group validates all targets before any read',async()=>{
    for(const key of ['role','recipient','session','operation','task']){
      const g=group(profile);
      g.rows[2][key]=g.rows[0][key];
      held(await g.run());
      assert.ok(g.rigs.every(x=>x.reads===0));
    }
    for(const change of [{profile:profiles.find(p=>p!==profile)},{role:' '},{action:'rollback'},
      {to:id(903)},{from:id(906)}]){
      const g=group(profile);
      Object.assign(g.rows[1],change);
      held(await g.run());
      assert.ok(g.rigs.every(x=>x.reads===0));
    }
  });

  test(profile+' held, busy, stale and unverified targets never claim',async()=>{
    const g=group(profile);
    g.rigs[0].overrides.session={idle:false};
    g.rigs[1].overrides.view={lock:'stale'};
    g.rigs[2].overrides.proof={billingVerified:false};
    assert.deepEqual((await g.run()).results.map(v=>v.state),['held','held','held']);
    g.rigs.forEach(untouched);
    assert.equal((await createFleet().reconcile(profile,'refresh',g.rows)).state,'plan');
    assert.equal((await createFleet({},{}).reconcile(profile,'refresh',g.rows)).state,'held');
  });

  test(profile+' interrupted rollback stops remaining roles and only reads the original',async()=>{
    const g=group(profile,'rollback');
    const second=g.rigs[1];
    const deliver=second.adapter.deliver;
    second.adapter.deliver=async(...args)=>{
      deliver(...args);
      held(await g.run());
      throw Error('lost');
    };
    const r=await g.run();
    assert.deepEqual(r.results.map(v=>v.state),['complete','held','held']);
    assert.deepEqual(g.rigs.map(x=>x.writes),[1,1,0]);
    assert.equal((await g.fleet.status(second.q)).state,'complete');
    assert.deepEqual(g.rigs.map(x=>x.writes),[1,1,0]);
  });

  test(profile+' full multi-role preflight and rollback are same-instance idempotent',async()=>{
    const g=group(profile,'rollback');
    assert.equal((await g.run('preflight')).state,'ready');
    g.rigs.forEach(untouched);
    assert.equal((await g.run()).state,'complete');
    assert.equal((await g.run()).state,'complete');
    assert.deepEqual(g.rigs.map(x=>x.writes),[1,1,1]);
  });
}

for(const profile of profiles){
  test(profile+' read-only observations keep a monotonic revision floor',async()=>{
    for(const mode of ['status','preflight']){
      const x=rig(intent(profile));
      for(const revision of [1,40,40]){
        x.revision=revision;
        assert.equal((await x.fleet[mode](x.q)).state,mode==='status'?'pending':'ready');
      }
      x.revision=1;
      held(await x.fleet.refresh(x.q));
      untouched(x);
      const y=rig(intent(profile));y.revision=40;
      assert.equal((await y.fleet.preflight(y.q)).state,'ready');
      assert.equal((await y.fleet.refresh(y.q)).state,'complete');
      assert.equal(y.writes,1);
    }
  });

  test(profile+' settlement conflict blocks a replacement until original agreement',async()=>{
    const x=rig(intent(profile));
    x.stage='complete';x.revision=2;x.overrides.view={settled:false};
    held(await x.fleet.status(x.q));
    const replacement={...x.q,operation:id(70)};
    x.stage='absent';x.overrides.view={};x.revision++;
    held(await x.fleet.refresh(replacement));
    untouched(x);
    x.stage='complete';x.revision++;
    assert.equal((await x.fleet.status(x.q)).state,'complete');
    untouched(x);
  });

  test(profile+' group cannot supersede unsettled original or replay healthy neighbors',async()=>{
    const g=group(profile);
    const x=g.rigs[0];
    const original={...x.q};
    x.stage='complete';x.revision=2;x.overrides.view={settled:false};
    assert.deepEqual((await g.run()).results.map(v=>v.state),['held','complete','complete']);
    x.q.operation=id(1111);x.stage='absent';x.overrides.view={};x.revision++;
    assert.deepEqual((await g.run()).results.map(v=>v.state),['held','complete','complete']);
    assert.deepEqual(g.rigs.map(y=>y.writes),[0,1,1]);
    Object.assign(x.q,original);x.stage='complete';x.revision++;
    assert.equal((await g.run('status')).state,'complete');
    assert.deepEqual(g.rigs.map(y=>y.writes),[0,1,1]);
  });
}

for (const profile of profiles) {
  for (const action of ['refresh','rollback']) {
    for (const identity of ['claim','native']) {
      test(profile+' '+action+' rejects shared '+identity+' without duplicate attribution',async()=>{
        const g=group(profile,action,identity);
        const first=await g.run();
        assert.equal(first.state,'held');
        assert.deepEqual(first.results.map(r=>r.state),['complete','held','complete']);
        held(first.results[1]);
        const counts=identity==='claim'?[1,0,1]:[1,1,1];
        assert.deepEqual(g.rigs.map(x=>x.writes),counts);
        // Neither another call nor a substituted clean-looking final can clear the collision.
        g.rigs[1].stage='complete';
        g.rigs[1].revision++;
        held(await g.fleet.status(g.rows[1]));
        const clean=rig(g.rows[1]);
        clean.stage='complete';clean.revision=20;
        Object.assign(g.rigs[1].authority,{read:clean.authority.read});
        Object.assign(g.rigs[1].adapter,{inspect:clean.adapter.inspect});
        held(await g.fleet.status(g.rows[1]));
        const again=await g.run();
        assert.deepEqual(again.results.map(r=>r.state),['complete','held','complete']);
        assert.deepEqual(g.rigs.map(x=>x.writes),counts);
        assert.deepEqual(g.rigs.map(x=>x.claims),[1,1,1]);
      });

      test(profile+' '+action+' recovery holds duplicate '+identity+' across calls',async()=>{
        const g=group(profile,action,identity);
        for(const x of g.rigs) {x.stage='complete';x.revision=2;}
        assert.equal((await g.fleet.status(g.rows[0])).state,'complete');
        const read=await g.run('status');
        assert.deepEqual(read.results.map(r=>r.state),['complete','held','complete']);
        held(read.results[1]);
        held(await g.fleet.preflight(g.rows[1]));
        g.rigs.forEach(untouched);
      });
    }

    test(profile+' '+action+' retains distinct owners through recovery',async()=>{
      const g=group(profile,action);
      assert.equal((await g.run()).state,'complete');
      const read=await g.run('status');
      assert.deepEqual(read.results.map(r=>r.billing),['included','included','included']);
      assert.deepEqual(g.rigs.map(x=>x.writes),[1,1,1]);
    });
  }

  for (const identity of ['claim','native']) {
    test(profile+' interrupted '+identity+' still belongs to original target',async()=>{
      const g=group(profile,'refresh',identity);
      const first=g.rigs[0];
      const port=identity==='claim'?first.authority:first.adapter;
      const method=identity==='claim'?'claim':'deliver';
      const original=port[method];
      let overlap;
      port[method]=async(...args)=>{
        const reply=original(...args);
        overlap=await g.fleet.refresh(g.rows[1]);
        return reply;
      };
      held(await g.fleet.refresh(g.rows[0]));
      held(overlap);
      untouched(g.rigs[1]);
      held(await g.fleet.refresh(g.rows[1]));
      assert.equal(g.rigs[1].writes,identity==='claim'?0:1);
      if(identity==='native') assert.equal((await g.fleet.status(g.rows[0])).state,'complete');
      assert.equal((await g.fleet.refresh(g.rows[2])).state,'complete');
    });

    test(profile+' unsettled recovery fences '+identity+' before settlement',async()=>{
      const g=group(profile,'rollback',identity);
      const first=g.rigs[0];
      first.stage=identity==='claim'?'claimed':'complete';
      first.overrides.view={settled:false};
      held(await g.fleet.status(first.q));
      held(await g.fleet.rollback(g.rows[1]));
      assert.equal(g.rigs[1].writes,identity==='claim'?0:1);
      first.stage='complete';first.revision++;first.overrides.view={};
      assert.equal((await g.fleet.status(first.q)).state,'complete');
      held(await g.fleet.status(g.rows[1]));
    });
  }
}

for (const profile of profiles) {
  for (const [conflict,completion] of [[12,3],[12,12],[12,13],[40,39],[40,40],[40,41]]) {
    test(profile+' original claim after conflict at '+conflict+' and completion at '+completion,async()=>{
      const x=rig(intent(profile));
      x.stage='claimed';
      x.revision=2;
      held(await x.fleet.status(x.q));
      x.revision=conflict;
      x.overrides.view={claim:id('disputed')};
      held(await x.fleet.status(x.q));
      x.overrides.view={};
      x.stage='complete';
      x.revision=completion;
      const result=await x.fleet.status(x.q);
      if(completion<=conflict) held(result);
      else assert.equal(result.state,'complete');
      x.revision=conflict+1;
      assert.equal((await x.fleet.status(x.q)).state,'complete');
      untouched(x);
    });
  }

  for(const disputedRevision of [1,12,40]){
    test(profile+' preserves rejected identity at revision '+disputedRevision+' across roles',async()=>{
      const g=group(profile,'rollback');
      const [x,y,z]=g.rigs;
      x.stage='claimed';
      x.revision=2;
      held(await g.fleet.status(x.q));
      // Observe a conflicting identity before the second role presents it.
      x.revision=disputedRevision;
      x.overrides.view={claim:id(y.q.operation+'-claim')};
      held(await g.fleet.status(x.q));
      x.overrides.view={};
      x.stage='complete';
      x.revision=Math.max(2,disputedRevision)+1;
      assert.equal((await g.fleet.status(x.q)).state,'complete');
      held(await g.fleet.rollback(y.q));
      assert.equal(y.writes,0);
      assert.equal((await g.fleet.rollback(z.q)).state,'complete');
      assert.equal(z.writes,1);
      untouched(x);
    });
  }
}

// A rejected but bound identity is exclusion evidence only. It must neither
// migrate to a new role nor become the first role's authoritative receipt.
function projected(q,claim,native) {
  return {binding:q.binding,task:q.task,claim,native,outcome:'applied',
    units:23,costMicros:0,coverage:'included'};
}
const claimOf=x=>id(x.q.operation+'-claim');
const nativeOf=x=>id(x.q.operation+'-native');

for(const profile of profiles){
  for(const action of ['refresh','rollback']){
    for(const sameNative of [true,false]){
      test(profile+' '+action+' stale native at 11 fences reuse, original recovers at 13 '+sameNative,async()=>{
        const g=group(profile,action,sameNative?'native':null);
        const [x,y,z]=g.rigs;
        x.stage='claimed';x.revision=12;
        held(await g.fleet.status(x.q));
        const read=x.authority.read;
        x.stage='complete';x.revision=11;
        const disputedNative=sameNative ? nativeOf(x) : nativeOf(y);
        x.authority.read=q=>({...read(q),receipt:projected(q,claimOf(x),disputedNative)});
        held(await g.fleet.status(x.q));
        x.authority.read=read;
        y.stage='complete';y.revision=20;
        held(await g.fleet.status(y.q));
        x.revision=12;
        held(await g.fleet.status(x.q));
        x.revision=13;
        assert.equal((await g.fleet.status(x.q)).state,'complete');
        held(await g.fleet.status(y.q));
        untouched(x);untouched(y);untouched(z);
      });
    }
  }

  for(const source of ['view','session','ticket','ack','proof']){
    test(profile+' reserves all bound identities on rejected '+source+' replies',async()=>{
      const g=group(profile);
      const [x,y,z]=g.rigs;
      const disputed=q=>projected(q,claimOf(y),nativeOf(z));
      if(source==='view'){
        const read=x.authority.read;
        x.authority.read=q=>({...read(q),stage:'uncertain',claim:claimOf(y),receipt:disputed(q)});
      } else if(source==='session'){
        const inspect=x.adapter.inspect;
        x.adapter.inspect=q=>({...inspect(q),pending:true,subscription:'unknown',receipt:disputed(q)});
      } else if(source==='ticket'){
        x.overrides.ticket={claim:claimOf(y),unverified:true};
      } else if(source==='ack'){
        x.overrides.ack={claim:claimOf(y),native:nativeOf(z)};
      } else {
        x.overrides.proof={claim:claimOf(y),native:nativeOf(z)};
      }
      held(await g.fleet.refresh(x.q));
      held(await g.fleet.refresh(y.q));
      assert.equal(y.writes,0);
      if(source!=='ticket'){
        z.stage='complete';z.revision=2;
        held(await g.fleet.status(z.q));
        untouched(z);
      }
    });
  }

  test(profile+' interrupted session reserves identities without promoting them',async()=>{
    const g=group(profile,'rollback');
    const [x,y,z]=g.rigs;
    const inspect=x.adapter.inspect;
    let overlap;
    x.adapter.inspect=async q=>{
      overlap=await g.fleet.status(y.q);
      return {...inspect(q),receipt:projected(q,claimOf(y),nativeOf(z))};
    };
    held(await g.fleet.status(x.q));
    held(overlap);
    x.adapter.inspect=inspect;
    held(await g.fleet.rollback(y.q));
    assert.equal(y.writes,0);
    z.stage='complete';z.revision=2;
    held(await g.fleet.status(z.q));
    x.stage='complete';x.revision=2;
    assert.equal((await g.fleet.status(x.q)).state,'complete');
    untouched(x);untouched(z);
  });

  test(profile+' premature session native cannot choose the later original receipt',async()=>{
    const g=group(profile);
    const [x,y]=g.rigs;
    const inspect=x.adapter.inspect;
    x.stage='claimed';x.revision=12;
    x.adapter.inspect=q=>({...inspect(q),receipt:projected(q,claimOf(x),nativeOf(y))});
    held(await g.fleet.status(x.q));
    x.adapter.inspect=inspect;
    y.stage='complete';y.revision=2;
    held(await g.fleet.status(y.q));
    x.stage='complete';x.revision=13;
    assert.equal((await g.fleet.status(x.q)).state,'complete');
    untouched(x);untouched(y);
  });

  test(profile+' unbound or accessor identities cannot reserve for a foreign role',async()=>{
    for(const bad of ['outer','inner','task','accessor']){
      const g=group(profile);
      const [x,y]=g.rigs;
      const inspect=x.adapter.inspect;
      let getter=false;
      x.adapter.inspect=q=>{
        const receipt=projected(q,claimOf(x),nativeOf(y));
        const s={...inspect(q),receipt};
        if(bad==='outer') s.binding=id('foreign');
        if(bad==='inner') receipt.binding=id('foreign');
        if(bad==='task') receipt.task=id('foreign');
        if(bad==='accessor') Object.defineProperty(receipt,'native',{get(){getter=true;return nativeOf(y);}});
        return s;
      };
      held(await g.fleet.status(x.q));
      assert.equal(getter,false);
      y.stage='complete';y.revision=2;
      assert.equal((await g.fleet.status(y.q)).state,'complete');
    }
  });
}

for(const profile of profiles){
  test(profile+' interrupted stale read reserves native without replacing the original',async()=>{
    const g=group(profile);
    const [x,y]=g.rigs;
    const read=x.authority.read;
    x.stage='claimed';x.revision=12;
    held(await g.fleet.status(x.q));
    x.stage='complete';x.revision=11;
    let overlap;
    x.authority.read=async q=>{
      overlap=await g.fleet.status(y.q);
      return {...read(q),receipt:projected(q,claimOf(x),nativeOf(y))};
    };
    held(await g.fleet.status(x.q));
    held(overlap);
    x.authority.read=read;
    y.stage='complete';y.revision=2;
    held(await g.fleet.status(y.q));
    x.revision=13;
    assert.equal((await g.fleet.status(x.q)).state,'complete');
    untouched(x);untouched(y);
  });

  test(profile+' only bound ledger replies advance the floor on malformed observations',async()=>{
    for(const source of ['view','ticket','session','proof']){
      const g=group(profile);
      const [x,y]=g.rigs;
      const ledger=source==='view' || source==='ticket';
      x.overrides[source]={revision:40,unexpected:true,native:nativeOf(y)};
      held(await g.fleet.refresh(x.q));
      x.overrides={};
      y.stage='complete';y.revision=2;
      held(await g.fleet.status(y.q));
      x.stage='complete';x.revision=3;
      if(ledger){
        held(await g.fleet.status(x.q));
        x.revision=40;
        held(await g.fleet.status(x.q));
        x.revision=41;
      }
      // A malformed grant leaves the exact operation disputed even after
      // the ledger floor advances. Read-side evidence alone can recover.
      const late=await g.fleet.status(x.q);
      if(source==='ticket') held(late); else assert.equal(late.state,'complete');
      assert.equal(x.writes,0);
      untouched(y);
    }
  });
}

// A completed record cannot precede both claim and return.
for(const profile of profiles){
  for(const action of ['refresh','rollback']){
    for(const revision of [1,2]) test(profile+' '+action+' complete at '+revision,async()=>{
      const x=rig(intent(profile,action));
      x.stage='complete';x.revision=revision;
      const r=await x.fleet[action](x.q);
      if(revision===1) held(r); else assert.equal(r.state,'complete');
      untouched(x);
    });

    test(profile+' '+action+' late receipt after lost reply only reconciles the original',async()=>{
      const x=rig(intent(profile,action));
      const deliver=x.adapter.deliver;
      x.adapter.deliver=async(...args)=>{
        deliver(...args);
        x.stage='claimed';
        throw Error('reply lost');
      };
      const f=x.open();
      held(await f[action](x.q));
      held(await f[action](x.q));
      held(await f[action]({...x.q,operation:id(33)}));
      x.stage='complete';x.revision++;
      assert.equal((await f.status(x.q)).state,'complete');
      assert.equal((await f[action](x.q)).state,'complete');
      assert.deepEqual([x.claims,x.writes],[1,1]);
    });

    test(profile+' '+action+' malformed grant or acknowledgment stays disputed',async()=>{
      for(const field of ['ticket','ack']){
        for(const change of [{binding:id(99)},{extra:true},{claim:undefined}]){
          const x=rig(intent(profile,action));
          x.overrides[field]=change;
          held(await x.fleet[action](x.q));
          x.stage='complete';x.revision++;
          held(await x.fleet.status(x.q));
          held(await x.fleet[action](x.q));
          assert.deepEqual([x.claims,x.writes],[1,field==='ticket'?0:1]);
        }
      }
    });

    test(profile+' '+action+' identity survives a synchronous reply mutation',async()=>{
      for(const [object,name] of [['authority','claim'],['adapter','deliver']]){
        const x=rig(intent(profile,action));
        const method=x[object][name];
        x[object][name]=(...args)=>{
          const correct=method(...args);
          const reply={...correct,binding:id(88)};
          queueMicrotask(()=>Object.assign(reply,correct));
          return reply;
        };
        const f=x.open();
        held(await f[action](x.q));
        held(await f.status(x.q));
        assert.deepEqual([x.claims,x.writes],[1,name==='claim'?0:1]);
      }
    });
  }

  test(profile+' changed authority after preflight invalidates the instance',async()=>{
    for(const [port,name] of [['authority','read'],['authority','verify'],['authority','claim'],
      ['adapter','inspect'],['adapter','deliver']]){
      const x=rig(intent(profile));
      assert.equal((await x.fleet.preflight(x.q)).state,'ready');
      const original=x[port][name];
      let replaced=0;
      x[port][name]=(...args)=>{replaced++;return original(...args);};
      held(await x.fleet.refresh(x.q));
      x[port][name]=original;
      held(await x.fleet.refresh(x.q));
      assert.equal(replaced,0);
      untouched(x);
    }
  });

  test(profile+' method substitution during each stage prevents onward calls',async()=>{
    for(const [port,key,claims,writes] of [['authority','read',0,0],['adapter','inspect',0,0],
      ['authority','verify',0,0],['authority','claim',1,0],['adapter','deliver',1,1]]){
      const x=rig(intent(profile));
      const old=x[port][key];
      const read=x.authority.read;
      let replaced=0;
      x[port][key]=(...args)=>{
        const value=old(...args);
        x.authority.read=(...args)=>{replaced++;return read(...args);};
        return value;
      };
      const fleet=x.open();
      held(await fleet.refresh(x.q));
      held(await fleet.status(x.q));
      assert.deepEqual([x.claims,x.writes,replaced],[claims,writes,0]);
    }
  });

  test(profile+' substitution on final confirmation is not accepted',async()=>{
    const x=rig(intent(profile));
    const verify=x.authority.verify;
    x.authority.verify=(...args)=>{
      const result=verify(...args);
      if(x.stage==='complete') x.adapter.inspect=()=>{throw Error('replaced');};
      return result;
    };
    const f=x.open();
    held(await f.refresh(x.q));
    held(await f.refresh(x.q));
    assert.deepEqual([x.claims,x.writes],[1,1]);
  });

  test(profile+' unknown ports, getter and missing acknowledgment convey no authority',async()=>{
    const x=rig(intent(profile));
    held(await createFleet({},x.adapter).refresh(x.q));
    let calls=0;
    const claim=x.authority.claim;
    Object.defineProperty(x.authority,'claim',{get(){calls++;return claim;}});
    held(await x.open().refresh(x.q));
    assert.equal(calls,0);
    untouched(x);
    const y=rig(intent(profile));
    const send=y.adapter.deliver;
    y.adapter.deliver=(...args)=>{send(...args);return undefined;};
    const f=y.open();
    held(await f.refresh(y.q));
    held(await f.status(y.q));
    assert.deepEqual([y.claims,y.writes],[1,1]);
  });
}

for(const profile of profiles){
  test(profile+' original status may recover a lost grant response without a second effect',async()=>{
    const x=rig(intent(profile));
    const claim=x.authority.claim;
    x.authority.claim=async(...args)=>{claim(...args);throw Error('unknown grant');};
    const fleet=x.open();
    held(await fleet.refresh(x.q));
    held(await fleet.refresh(x.q));
    x.stage='complete';x.revision++;
    assert.equal((await fleet.status(x.q)).state,'complete');
    assert.deepEqual([x.claims,x.writes],[1,0]);
  });
}

// A late completed record must not disclose recovery details after revocation.
// The first two cases model host-side disclosure denial. The remaining cases
// exercise withdrawal after the reads but before the final capability check.
for (const profile of profiles) {
  for (const action of ['refresh','rollback']) {
    for (const lost of ['claim','deliver']) {
      for (const revoked of ['read','inspect','verify']) {
        test(profile+' '+action+' lost '+lost+' reply, revoked at '+revoked,async()=>{
          const x=rig(intent(profile,action));
          const owner=lost==='claim'?x.authority:x.adapter;
          const effect=owner[lost];
          let withdrawn=false;
          owner[lost]=async(...args)=>{
            effect(...args);
            throw Error('lost reply');
          };
          const seen=[];
          for (const [port,name] of [[x.authority,'read'],[x.adapter,'inspect'],[x.authority,'verify']]) {
            const original=port[name];
            port[name]=(...args)=>{
              if(withdrawn) {
                seen.push(name);
                if(name===revoked) {
                  if(name==='verify') return {...original(...args),delegated:false};
                  throw Error('disclosure denied');
                }
              }
              return original(...args);
            };
          }
          const fleet=x.open();
          const expectedCounts=[1,lost==='claim'?0:1];
          const counts=()=>assert.deepEqual([x.claims,x.writes],expectedCounts);
          const withheld=(result,reason)=>{
            assert.deepEqual(result,{state:'held',reason,billing:'unknown',usage:null});
            assert.deepEqual(Reflect.ownKeys(result).sort(),['billing','reason','state','usage']);
            counts();
          };
          withheld(await fleet[action](x.q),lost==='claim'?'claim-uncertain':'delivery-uncertain');

          // Supply a late, otherwise matching original without a second effect.
          x.stage='complete';
          x.revision++;
          withdrawn=true;
          const order=['read','inspect','verify'];
          const permitted=order.slice(0,order.indexOf(revoked)+1);
          for (const command of ['status','preflight',action]) {
            seen.length=0;
            withheld(await fleet[command](x.q),'evidence-required');
            assert.deepEqual(seen,permitted);
          }
          seen.length=0;
          const batch=await fleet.reconcile(profile,'status',[x.q]);
          assert.deepEqual(batch,{state:'held',results:[{
            role:x.q.role,state:'held',reason:'evidence-required',billing:'unknown',usage:null,
          }]});
          assert.deepEqual(seen,permitted);
          counts();
          seen.length=0;
          withheld(await x.open().status(x.q),'evidence-required');
          assert.deepEqual(seen,permitted);
        });
      }
    }
  }
}

// Synthetic planning evidence is supplied separately from title input.
function planning(profile=profiles[0]) {
  const snapshot={authenticated:true,capacityVerified:true,packageVerified:true,
    approvalCurrent:true,revision:7,dispatcher:id('dispatch'),manager:id('manager'),
    capacity:8,cursor:0,packageDigest:id(6),entries:[]};
  const x=rig(intent(profile));
  function add(role='writer',slice=0) {
    const n=snapshot.entries.length;
    const writer=id('writer'+slice), approver=id('approver'+slice);
    const recipient=role==='writer'?writer:role==='approver'?approver:id('helper'+n);
    const assignment={id:id('assignment'+n),revision:3,slice:id('slice'+slice),
      writer,approver,manager:snapshot.manager,requestedBy:snapshot.dispatcher,
      scope:[id('unit'+n)],capability:id('cap'+n),approval:id('approval'+n),
      claim:id('claim'+n),attempt:1,budget:100,
      level:2,family:profile===profiles[0]?'CLAUDE':'GO',
      provider:profile===profiles[0]?'anthropic':'opencode',model:'example-small',effort:'standard',
      head:'a'.repeat(40),base:'b'.repeat(40),
      intent:{...intent(profile),role,recipient,session:id('session'+n),
        operation:id('operation'+n),task:id('task'+n)}};
    const tag=['writer','helper'].includes(role)?'[DEV/ANY/L2+]':'[REVIEW/ANY/L2+]';
    const entry={assignment,tag,phase:'ready',exclusive:true,ledgerRevision:1,
      previous:null,completion:null};
    snapshot.entries.push(entry);
    return entry;
  }
  const first=add();
  const requests=()=>snapshot.entries.filter(e=>e.phase==='ready')
    .map(e=>({title:e.tag+' Example',assignment:structuredClone(e.assignment)}));
  const open=()=>createFleet(x.authority,x.adapter,snapshot);
  const propose=()=>open().allocate(requests());
  return {x,snapshot,first,add,requests,open,propose};
}
function previous(entry,outcome='failed'){
  const a=entry.assignment;
  entry.previous={assignment:structuredClone(a),tag:entry.tag,receipt:id('old-receipt'),
    outcome,reconciled:true,reservation:false};
  a.attempt++;a.approval=id('fresh-approval');a.claim=id('fresh-claim');
  a.intent.operation=id('fresh-operation');
  if(outcome==='changes-requested'){a.revision++;a.head='c'.repeat(40);}
}
function finish(e) {
  e.phase='complete';
  e.completion={receipt:id('receipt'+e.assignment.id),assignment:e.assignment.id,
    operation:e.assignment.intent.operation,claim:e.assignment.claim,verified:true,
    outcome:'complete',reservation:false};
}

test('strict title grammar, no alias or fallback',()=>{
  for(const kind of ['DEV','REVIEW'])for(const family of ['CLAUDE','GO','CODEX','ANY'])
    for(const level of [1,2,3])for(const suffix of ['','+']){
      const tag='['+kind+'/'+family+'/L'+level+suffix+']';
      const hint=parseHint(tag+' Example');
      assert.deepEqual(hint,{tag,kind,family,level,minimum:suffix==='+'});
      assert.ok(Object.isFrozen(hint));
    }
  for(const title of [undefined,null,'','Example','[DEV/GO/L1]','[DEV/GO/L1]  ',
    '[dev/GO/L1] Example','[DEV/GO/L4] Example','[DEV/GO/L2++] Example',
    '[DEV/ANY/L1] [REVIEW/GO/L2] Example','[DEV/GO/L1] Example\nextra',
    '[DEV/GO/L1] Example\u202e','[REVIEW/GPT/L1] Example']) assert.equal(parseHint(title),null);
});

for(const profile of profiles){
  test(profile+' bootstrap and allocation are read-only and immutable',async()=>{
    const p=planning(profile),rows=p.requests(),f=p.open();
    const dry=await f.bootstrap(rows[0]);
    assert.equal(dry.state,'proposed');
    assert.equal(dry.packageDigest,p.snapshot.packageDigest);
    const r=await f.allocate(rows);
    assert.equal(r.state,'proposed');
    assert.deepEqual(r.assignments,[p.first.assignment]);
    assert.ok(Object.isFrozen(r)&&Object.isFrozen(r.assignments)&&Object.isFrozen(r.assignments[0].scope));
    rows[0].assignment.scope[0]=id(999);
    assert.equal(r.assignments[0].scope[0],id('unit0'));
    assert.equal((await f.allocate(rows)).state,'held');
    untouched(p.x);
  });
  test(profile+' triage missing, changed and incompatible hints before reads',async()=>{
    for(const title of [null,'Bad','[DEV/ANY/L2] Example','[REVIEW/ANY/L2+] Example',
      '[DEV/CODEX/L2+] Example']){
      const p=planning(profile),rows=p.requests();rows[0].title=title;
      assert.equal((await p.open().allocate(rows)).state,'triage');
      assert.equal(p.x.reads,0);
    }
    for(const [level,tag,state] of [[3,'[DEV/ANY/L2+]','proposed'],[3,'[DEV/ANY/L2]','triage'],
      [1,'[DEV/ANY/L2+]','triage'],[2,'[REVIEW/ANY/L2]','triage'],[2,'[DEV/CODEX/L2]','triage']]){
      const p=planning(profile);p.first.tag=tag;p.first.assignment.level=level;
      assert.equal((await p.propose()).state,state);
    }
    const p=planning(profile);
    p.first.tag='[DEV/'+p.first.assignment.family+'/L2]';
    assert.equal((await p.propose()).state,'proposed');
  });
  test(profile+' every assignment and bound intent field is pinned',async()=>{
    const p=planning(profile);
    for(const path of [[],['intent']]){
      const fields=path.length?p.first.assignment.intent:p.first.assignment;
      for(const k of Object.keys(fields)){
        const rows=p.requests();
        const a=path.length?rows[0].assignment.intent:rows[0].assignment;
        a[k]=typeof a[k]==='number'?a[k]+1:id('wrong');
        assert.equal((await p.open().allocate(rows)).state,'held',k);
      }
    }
    assert.equal(p.x.reads,0);
  });
  test(profile+' missing authority, profile, package or capacity remains held',async()=>{
    const root=planning(profile),rows=root.requests();
    for(const f of [createFleet(),createFleet({}, {},root.snapshot),createFleet(root.x.authority,root.x.adapter)]){
      assert.equal((await f.bootstrap(rows[0])).state,'held');
      assert.equal((await f.allocate(rows)).state,'held');
    }
    for(const k of ['authenticated','approvalCurrent','capacityVerified','packageVerified']){
      const p=planning(profile);p.snapshot[k]=false;
      assert.equal((await p.propose()).state,'held');
    }
    for(const delta of [{family:'CODEX'},{family:'ANY'},{provider:'unknown'},{model:''},{effort:''},
      {budget:0},{capability:null},{base:'main'},{head:'latest'},{requestedBy:id('helper')}]) {
      const p=planning(profile);Object.assign(p.first.assignment,delta);
      assert.equal((await p.propose()).state,'held');
    }
    for(const change of [{profile:'codex'},{to:id(90)}]){
      const p=planning(profile);Object.assign(p.first.assignment.intent,change);
      assert.equal((await p.propose()).state,'held');
    }
    for(const k of ['packageVerified','delegated','billingVerified','sessionVerified']){
      const p=planning(profile);p.x.overrides.proof={[k]:false};
      assert.equal((await p.open().bootstrap(p.requests()[0])).state,'held');untouched(p.x);
    }
    const p=planning(profile);p.x.overrides.session={subscription:'other'};
    assert.equal((await p.propose()).state,'held');
  });
  test(profile+' no nested dispatch or approval by the writer',async()=>{
    for(const mutate of [
      p=>p.first.assignment.approver=p.first.assignment.writer,
      p=>p.first.assignment.requestedBy=p.first.assignment.writer,
      p=>p.first.assignment.manager=p.first.assignment.writer,
      p=>p.first.exclusive=false,p=>p.first.ledgerRevision=2,
      p=>p.add('helper').assignment.scope=p.first.assignment.scope,
      p=>p.add('writer'),p=>p.add('advisor').assignment.intent.recipient=p.first.assignment.writer,
      p=>p.add('approver').assignment.intent.recipient=p.first.assignment.writer,
      p=>p.add('advisor').assignment.approver=id('alternate'),
      p=>p.add('writer',1).assignment.claim=p.first.assignment.claim]){
      const p=planning(profile);mutate(p);
      assert.equal((await p.propose()).state,'held');untouched(p.x);
    }
  });
  test(profile+' title routing cannot allocate the independent approval owner',async()=>{
    for(const kind of ['REVIEW','DEV']){
      const p=planning(profile);
      const owner=p.add('approver');
      owner.tag='['+kind+'/ANY/L2+]';
      const rows=p.requests();
      const f=p.open();
      held(await f.bootstrap(rows[1]));
      held(await f.allocate(rows));
      assert.equal(p.x.reads,0);
      untouched(p.x);
    }
  });
  test(profile+' advisory selection preserves independently assigned approval ownership',async()=>{
    const p=planning(profile);
    const advisor=p.add('advisor');
    const owner=p.add('approver');
    owner.phase='active';
    const rows=p.requests(),f=p.open();
    const dry=await f.bootstrap(rows[1]);
    assert.deepEqual(dry.assignments,[advisor.assignment]);
    const decision=await f.allocate(rows);
    assert.deepEqual(decision.assignments,[p.first.assignment,advisor.assignment]);
    for(const a of decision.assignments){
      assert.equal(a.approver,owner.assignment.intent.recipient);
      assert.notEqual(a.intent.recipient,a.approver);
    }
    untouched(p.x);
  });
  test(profile+' occupied identities exclude all proposed fields in either ring order',async()=>{
    const keys=['recipient','session','operation','task'];
    for(const phase of ['held','active'])for(const reverse of [false,true]){
      for(const existing of keys)for(const proposed of keys){
        const p=planning(profile);
        p.first.phase=phase;
        const candidate=p.add('writer',1).assignment;
        candidate.intent[proposed]=p.first.assignment.intent[existing];
        if(proposed==='recipient') candidate.writer=candidate.intent.recipient;
        if(reverse) p.snapshot.entries.reverse();
        const rows=p.requests(),f=p.open();
        held(await f.bootstrap(rows[0]));
        held(await f.allocate(rows));
        assert.equal(p.x.reads,0);
        untouched(p.x);
      }
      const p=planning(profile);
      p.first.phase=phase;
      const clean=p.add('writer',1);
      if(reverse) p.snapshot.entries.reverse();
      const rows=p.requests(),f=p.open();
      assert.deepEqual((await f.bootstrap(rows[0])).assignments,[clean.assignment]);
      assert.deepEqual((await f.allocate(rows)).assignments,[clean.assignment]);
      untouched(p.x);
    }
  });
  test(profile+' ready proposals cannot alias another proposed recipient',async()=>{
    for(const key of ['session','operation','task']){
      const p=planning(profile);
      const candidate=p.add('writer',1);
      candidate.assignment.intent[key]=p.first.assignment.intent.recipient;
      held(await p.propose());
      assert.equal(p.x.reads,0);
      untouched(p.x);
    }
  });
  test(profile+' helpers, reviewers and shared capacity are bounded',async()=>{
    for(const role of ['helper','advisor']){
      const p=planning(profile);
      for(let i=0;i<(role==='helper'?3:2);i++)p.add(role);
      assert.equal((await p.propose()).state,'proposed');
      p.add(role);
      assert.equal((await p.propose()).state,'held');
    }
    const p=planning(profile);p.snapshot.capacity=2;
    p.first.phase='active';p.add('helper');p.add('writer',1);
    const first=await p.propose();
    assert.equal(first.assignments.length,1);
    assert.equal(first.nextCursor,2);
    p.snapshot.cursor=first.nextCursor;
    finish(p.first);
    const next=await p.open().allocate(p.requests().reverse());
    assert.deepEqual(next.assignments.map(a=>a.id),[p.snapshot.entries[2].assignment.id,p.snapshot.entries[1].assignment.id]);
    p.first.completion.verified=false;
    assert.equal((await p.propose()).state,'held');
    untouched(p.x);
  });
  test(profile+' held work, consumed receipts and incomplete candidate sets cannot refill',async()=>{
    const p=planning(profile);p.add('helper');p.first.phase='held';
    assert.equal((await p.propose()).state,'held');
    p.add('writer',1);
    assert.deepEqual((await p.propose()).assignments.map(a=>a.id),[p.snapshot.entries[2].assignment.id]);
    assert.equal((await p.open().allocate(p.requests().slice(1))).state,'held');
    finish(p.first);finish(p.snapshot.entries[1]);
    p.snapshot.entries[1].completion.receipt=p.first.completion.receipt;
    assert.equal((await p.propose()).state,'held');
  });
  test(profile+' confirmed failures require fresh attempts and focused fixes retain owners',async()=>{
    for(const reason of ['failed','changes-requested']){
      const good=planning(profile);previous(good.first,reason);
      assert.equal((await good.propose()).state,'proposed');untouched(good.x);
      for(const mutate of [
        e=>e.previous.reservation=true,e=>e.previous.reconciled=false,e=>e.previous.outcome='unknown',
        e=>e.assignment.approval=e.previous.assignment.approval,e=>e.assignment.claim=e.previous.assignment.claim,
        e=>e.assignment.intent.operation=e.previous.assignment.intent.operation,
        e=>e.assignment.level++,e=>e.assignment.budget++,e=>e.assignment.model='other',
        e=>e.assignment.effort='other',e=>e.assignment.writer=id('substitute'),
        e=>e.assignment.approver=id('substitute'),e=>e.assignment.intent.role='approver',
        e=>e.assignment.intent.task=id('substitute'),e=>e.assignment.scope=[id('other')]]){
        const p=planning(profile);previous(p.first,reason);mutate(p.first);
        assert.equal((await p.propose()).state,'held');
      }
    }
  });
}

test('planning evidence is pinned before mutation and reentry is held',async()=>{
  const p=planning(),rows=p.requests(),f=p.open();
  p.first.assignment.budget++;
  assert.equal((await f.allocate(p.requests())).state,'held');
  const g=planning();let fleet,inner;
  const read=g.x.authority.read;
  g.x.authority.read=async q=>{inner=await fleet.refresh(rows[0].assignment.intent);return read(q);};
  fleet=g.open();
  assert.equal((await fleet.allocate(g.requests())).state,'held');
  held(inner);untouched(g.x);
});
test('reporting deduplicates verified receipts, defects and UTC integration dates',()=>{
  const a={kind:'integration',receipt:id(301),assignment:id(302),head:'a'.repeat(40),
    reviewedHead:'a'.repeat(40),base:'b'.repeat(40),liveBase:'b'.repeat(40),
    branch:'selected',verified:true,approved:true,checksPassed:true,startedMs:10,
    integratedMs:30,defects:[id(306)]};
  const b={...a,receipt:id(401),assignment:id(402),head:'c'.repeat(40),
    reviewedHead:'c'.repeat(40),startedMs:86399990,integratedMs:86400010};
  const d={kind:'deployment',receipt:id(500),integration:a.receipt,verified:true};
  const report=summarizeIntegrations([a,b,d,structuredClone(a),d]);
  assert.deepEqual(report,{state:'summary',days:[{day:'1970-01-01',integrations:1},
    {day:'1970-01-02',integrations:1}],defectsResolved:1,latencyMs:[20,20],deployments:1});
  assert.equal(summarizeIntegrations([a]).deployments,0);
  for(const delta of [{verified:false},{approved:false},{checksPassed:false},{liveBase:'c'.repeat(40)},
    {reviewedHead:'d'.repeat(40)},{integratedMs:9},{branch:''}]){
    assert.equal(summarizeIntegrations([{...a,...delta}]).state,'held');
  }
  assert.equal(summarizeIntegrations([a,{...a,integratedMs:90}]).state,'held');
  assert.equal(summarizeIntegrations([a,{...a,receipt:id(509)}]).state,'held');
  assert.equal(summarizeIntegrations([d]).state,'held');
});
test('unbound planning CLI has no effect or implicit profile',async()=>{
  for(const profile of profiles) for(const command of ['bootstrap','allocate']){
    const r=await cli([command,profile]);
    assert.equal(r.state,'held');assert.equal(r.reason,'planning-evidence-required');
    held(await cli([command,profile,'--demo']));
  }
});

test('rotate from the confirmed cursor, never from input order or unconfirmed work',async()=>{
  const p=planning();
  p.add('writer',1);p.add('writer',2);
  p.snapshot.capacity=1;
  for(let i=0;i<3;i++){
    const expected=p.snapshot.entries[i];
    const r=await p.open().allocate(p.requests().reverse());
    assert.deepEqual(r.assignments.map(a=>a.id),[expected.assignment.id]);
    assert.equal(r.nextCursor,(i+1)%3);
    expected.phase='active';
    p.snapshot.cursor=r.nextCursor;
    p.snapshot.revision++;
    assert.equal((await p.propose()).state,'held');
    finish(expected);
    p.snapshot.revision++;
  }
  untouched(p.x);
});
test('refill requires the original completed assignment, operation, claim and released slot',async()=>{
  for(const delta of [{outcome:'uncertain'},{reservation:true},{verified:false},{assignment:id(501)},
    {operation:id(502)},{claim:id(503)},{receipt:null}]){
    const p=planning();
    p.snapshot.capacity=1;finish(p.first);
    Object.assign(p.first.completion,delta);p.add('writer',1);
    assert.equal((await p.propose()).state,'held');
    assert.equal(p.x.reads,0);
  }
});
test('a later failed preflight withholds the entire selection',async()=>{
  const p=planning();
  const second=p.add('writer',1);
  const verify=p.x.authority.verify;
  p.x.authority.verify=(q,...rest)=>({...verify(q,...rest),delegated:q.operation!==second.assignment.intent.operation});
  const f=p.open();
  const decision=await f.allocate(p.requests());
  assert.equal(decision.state,'held');
  assert.equal('assignments' in decision,false);
  assert.equal(p.x.reads,2);
  assert.equal((await f.allocate(p.requests())).state,'held');
  assert.equal(p.x.reads,2);
  untouched(p.x);
});
test('matching changes on both sides cannot silently switch retry route, level or reviewed base',async()=>{
  for(const delta of [{family:'GO',provider:'opencode'},{base:'f'.repeat(40)},
    {level:3},{revision:5},{approval:null},{scope:[id(95)]},{capability:id(96)}]){
    const p=planning();previous(p.first);
    Object.assign(p.first.assignment,delta);
    if(delta.family) p.first.assignment.intent.profile='opencode-go';
    assert.equal((await p.propose()).state,'held');
    assert.equal(p.x.reads,0);
  }
});
test('a focused correction cannot promote an adviser or substitute a new reviewer',async()=>{
  const p=planning();
  const advisor=p.add('advisor');
  previous(advisor,'changes-requested');
  Object.assign(p.first.assignment,{head:advisor.assignment.head,revision:advisor.assignment.revision});
  assert.equal((await p.propose()).state,'proposed');
  advisor.assignment.intent.role='approver';
  advisor.assignment.intent.recipient=advisor.assignment.approver;
  assert.equal((await p.propose()).state,'held');
  const q=planning();previous(q.first,'changes-requested');
  q.first.assignment.approver=id('new-reviewer');
  assert.equal((await q.propose()).state,'held');
  untouched(p.x);untouched(q.x);
});
test('untrusted title and approval accessors are not invoked',async()=>{
  const p=planning(),rows=p.requests();
  let invoked=false;
  Object.defineProperty(rows[0],'title',{get(){invoked=true;}});
  assert.equal((await p.open().allocate(rows)).state,'triage');
  const normal=p.requests();
  Object.defineProperty(p.first.assignment,'model',{get(){invoked=true;}});
  assert.equal((await p.open().allocate(normal)).state,'held');
  assert.equal(invoked,false);
  untouched(p.x);
});
test('allocation cannot select an unsupported profile or silently infer ANY',async()=>{
  const p=planning();
  Object.assign(p.first.assignment,{family:'CODEX',provider:'codex'});
  p.first.assignment.intent.profile='codex';
  p.first.tag='[DEV/CODEX/L2+]';
  assert.equal((await p.propose()).state,'held');
  assert.equal(p.x.reads,0);
});
test('unchanged release preflight does not require routing hints',async()=>{
  const x=rig();
  const client=createFleet(x.authority,x.adapter,{});
  assert.equal((await client.preflight(x.q)).state,'ready');
  assert.equal((await client.allocate([])).state,'held');
  untouched(x);
});

test('retagged repeat attempts require triage even when inbox and current tag agree',async()=>{
  for(const outcome of ['failed','changes-requested']){
    const p=planning();
    previous(p.first,outcome);
    p.first.tag='[DEV/CLAUDE/L2]';
    assert.equal((await p.open().bootstrap(p.requests()[0])).state,'triage');
    assert.equal((await p.propose()).state,'triage');
    assert.equal(p.x.reads,0);
    untouched(p.x);
  }
});
test('reporting rejects custom array behavior without invoking it',()=>{
  let called=false;
  class Untrusted extends Array {
    toJSON(){called=true;return [];}
  }
  const row={kind:'integration',receipt:id(801),assignment:id(802),head:'a'.repeat(40),
    reviewedHead:'a'.repeat(40),base:'b'.repeat(40),liveBase:'b'.repeat(40),
    branch:'selected',verified:true,approved:true,checksPassed:true,startedMs:10,
    integratedMs:30,defects:new Untrusted(id(803))};
  const r=summarizeIntegrations([row]);
  assert.equal(called,false);
  assert.equal(r.state,'held');
});

// The writer's observation and the helper's preflight use distinct synthetic
// effects. An available helper must never erase the writer's earlier hold.
async function observeWriter(p,f,stage='claimed',revision=2) {
  p.x.stage=stage;
  p.x.revision=revision;
  const r=await f.status(p.first.assignment.intent);
  p.x.stage='absent';
  p.x.revision=1;
  return r;
}

for(const profile of profiles){
  test(profile+' uncertain ready writer invalidates the slot even when the helper goes first',async()=>{
    for(const capacity of [1,2]){
      const p=planning(profile);
      p.snapshot.capacity=capacity;
      p.add('helper');
      p.snapshot.cursor=1;
      const f=p.open(),rows=p.requests();
      held(await observeWriter(p,f));
      held(await f.bootstrap(rows[1]));
      held(await f.allocate(rows));
      assert.equal(p.x.reads,1);
      untouched(p.x);
    }
  });
  test(profile+' a purported completion cannot overrule an unresolved original',async()=>{
    for(const stage of ['claimed','absent']){
      const p=planning(profile);
      p.snapshot.capacity=1;
      finish(p.first);
      p.first.ledgerRevision=2;
      p.add('writer',1);
      const f=p.open(),rows=p.requests();
      const prior=await observeWriter(p,f,stage);
      assert.equal(prior.state,stage==='claimed'?'held':'pending');
      held(await f.bootstrap(rows[0]));
      held(await f.allocate(rows));
      assert.equal(p.x.reads,1);
      untouched(p.x);
    }
  });
  test(profile+' active or held writer never enables a sibling after uncertainty',async()=>{
    for(const phase of ['active','held']){
      const p=planning(profile);
      p.snapshot.capacity=2;
      p.first.phase=phase;
      p.first.ledgerRevision=2;
      p.add('helper');
      const f=p.open(),rows=p.requests();
      held(await observeWriter(p,f));
      held(await f.bootstrap(rows[0]));
      held(await f.allocate(rows));
      assert.equal(p.x.reads,1);
      untouched(p.x);
    }
  });
  test(profile+' uncertain slots count once and leave independently free capacity',async()=>{
    for(const phase of ['ready','active','held','complete']){
      const p=planning(profile);
      p.snapshot.capacity=2;
      if(phase==='complete') finish(p.first);
      else p.first.phase=phase;
      p.first.ledgerRevision=2;
      p.add('helper');
      const other=p.add('advisor',1);
      p.add('helper',2);
      const f=p.open(),rows=p.requests();
      held(await observeWriter(p,f));
      const target=rows.find(row=>row.assignment.id===other.assignment.id);
      assert.deepEqual((await f.bootstrap(target)).assignments,[other.assignment]);
      const allocation=await f.allocate(rows);
      assert.deepEqual(allocation.assignments,[other.assignment]);
      assert.equal(p.x.reads,3);
      untouched(p.x);
    }
  });
  test(profile+' conflicting sibling tags cannot count toward an allocation',async()=>{
    for(const phase of ['complete','active','held']){
      for(const tag of ['[REVIEW/ANY/L2+]','[DEV/ANY/L3]','[DEV/CODEX/L2+]','[DEV/ANY/L2+] extra','']){
        const p=planning(profile);
        if(phase==='complete') finish(p.first);
        else p.first.phase=phase;
        p.first.tag=tag;
        p.add('writer',1);
        const f=p.open(),rows=p.requests();
        held(await f.bootstrap(rows[0]));
        held(await f.allocate(rows));
        assert.equal(p.x.reads,0);
        untouched(p.x);
      }
    }
  });
  test(profile+' matching verified completion allows refill at the bound revision only',async()=>{
    for(const revision of [2,3,4]){
      const p=planning(profile);
      p.snapshot.capacity=1;
      finish(p.first);
      p.first.ledgerRevision=3;
      p.add('helper');
      const f=p.open(),rows=p.requests();
      assert.equal((await observeWriter(p,f,'complete',revision)).state,'complete');
      const expected=revision===3?'proposed':'held';
      assert.equal((await f.bootstrap(rows[0])).state,expected);
      assert.equal((await f.allocate(rows)).state,expected);
      untouched(p.x);
    }
  });
  test(profile+' an unresolved original with no exact pool binding cannot justify capacity',async()=>{
    for(const field of ['operation','session']){
      const p=planning(profile);
      p.snapshot.capacity=1;
      p.add('helper');
      const f=p.open(),rows=p.requests();
      p.x.stage='claimed';p.x.revision=2;
      held(await f.status({...p.first.assignment.intent,[field]:id('elsewhere')}));
      p.x.stage='absent';p.x.revision=1;
      held(await f.bootstrap(rows[1]));
      held(await f.allocate(rows));
      assert.equal(p.x.reads,1);
      untouched(p.x);
    }
  });
}

for(const profile of profiles){
  test(profile+' a contradicted completion still excludes its occupied identities and scope',async()=>{
    for(const collision of ['recipient','scope']){
      const p=planning(profile);
      p.snapshot.capacity=2;
      finish(p.first);
      p.first.ledgerRevision=2;
      const next=p.add('helper',1).assignment;
      if(collision==='recipient') next.intent.recipient=p.first.assignment.intent.session;
      else next.scope=p.first.assignment.scope;
      const f=p.open(),rows=p.requests();
      assert.equal((await observeWriter(p,f,'complete',3)).state,'complete');
      held(await f.bootstrap(rows[0]));
      held(await f.allocate(rows));
      assert.equal(p.x.reads,1);
      untouched(p.x);
    }
  });
}

// Synthetic host approvals and independent watcher pages. Only tests build pins.
const queueHash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
function pagesFor(q) {
  return q.batches.flatMap(b=>['references','events'].map(stream=>({
    revision:q.revision,root:q.root,batch:b.id,stream,offset:0,total:b[stream].length,
    next:null,items:structuredClone(b[stream])
  })));
}
function repin(p,e) {
  const {revision,batches}=e.snapshot;
  const root=queueHash({version:1,revision,batches});
  e.snapshot.root=root;
  e.snapshot.checkpoint={revision,root,counts:batches.map(b=>({
    batch:b.id,references:b.references.length,events:b.events.length
  }))};
  Object.assign(p.snapshot.queue,{root,checkpointRoot:root,checkpointRevision:revision});
  e.pages=pagesFor(e.snapshot);
}
function ledger(p){
  const {entries,revision}=p.snapshot;
  const authority=id('queue-authority'),active=id('queue-active');
  const batch={id:active,authority,label:'example',references:[],events:[]};
  const bindings=[];
  for(const [index,row] of entries.entries()){
    const a=row.assignment;
    const scope=id('scope'+index),actor=id('actor'+index),repository=7,issue=index+1,pin=id('pin'+index);
    bindings.push({id:a.id,scope,units:[...a.scope],actor,repository,issue,pin,authority});
    batch.references.push({id:a.id,revision:a.revision,task:a.intent.task,scope,repository,issue,pin,authority});
    function event(kind,key){
      batch.events.push({id:key,sequence:batch.events.length+1,assignment:a.id,revision:a.revision,
        task:a.intent.task,actor,kind,claim:a.claim});
    }
    if(row.phase!=='ready')event('claim',a.claim);
    if(row.phase==='complete')event('complete',row.completion.receipt);
  }
  p.snapshot.queue={bindings};
  const e={snapshot:{revision,root:null,active,batches:[batch],checkpoint:null}};
  repin(p,e);
  return e;
}
function scaled(profile=profiles[0]) {
  const p=planning(profile);
  const {snapshot}=p;
  const rigs=new Map(profiles.map(k=>[k,rig(intent(k))]));
  const authority={},adapter={};
  for(const name of ['read','verify','claim'])
    authority[name]=(q,...args)=>rigs.get(q.profile).authority[name](q,...args);
  for(const name of ['inspect','deliver'])
    adapter[name]=(q,...args)=>rigs.get(q.profile).adapter[name](q,...args);
  function add(role,slice,which=profile){
    const row=p.add(role,slice);
    Object.assign(row.assignment,which===profiles[0]?{family:'CLAUDE',provider:'anthropic'}:
      {family:'GO',provider:'opencode'});
    row.assignment.intent.profile=which;
    return row;
  }
  function evidence(){
    const lanes=p.requests().map(({assignment:a})=>({
      id:a.id,revision:a.revision,task:a.intent.task,recipient:a.intent.recipient,
      capability:a.capability,competency:2,risk:1,riskLimit:2,workload:0,workLimit:1,
      wait:0,blocker:false
    }));
    return {verified:true,revision:snapshot.revision,...ledger(p),
      caps:{'claude-enterprise':8,'opencode-go':8},helperLimit:3,budget:800,
      developersPerAdvisor:4,reservesPerLane:3,maxWait:5,
      pressure:{review:0,integration:0,low:1,high:4,paused:false},lanes};
  }
  const open=policy=>createFleet(authority,adapter,snapshot,policy);
  const allocate=policy=>open(policy).allocate(p.requests());
  const reads=()=>[...rigs.values()].reduce((sum,r)=>sum+r.reads,0);
  const noEffects=()=>{for(const r of rigs.values())untouched(r);};
  return {...p,add,evidence,open,allocate,rigs,reads,noEffects,legacy:()=>createFleet(authority,adapter,snapshot)};
}
const chosen=r=>r.assignments.map(a=>a.id);

for(const profile of profiles){
  test(profile+' scaled planning requires actual compared references at both exact revisions',async()=>{
    const p=scaled(profile),row=p.requests()[0];
    held(await p.allocate(undefined));
    for(const mutate of [
      e=>e.verified=false,e=>e.revision++,e=>e.snapshot=null,e=>e.pages.pop(),
      e=>e.comparison=Object.freeze({state:'compared',eligible:[]}),
      e=>e.snapshot.revision++,e=>e.pages[0].root=id(17),
      ...['id','revision','task','scope'].map(k=>e=>e.pages[0].items[0][k]=k==='revision'?4:id('mismatch'))
    ]){
      const e=p.evidence();mutate(e);
      const f=p.open(e);
      held(await f.bootstrap(row));
      held(await f.allocate([row]));
    }
    assert.equal(p.reads(),0);
    p.noEffects();
  });
  test(profile+' scaled cold creation stays closed and attachment and refresh need separate evidence',async()=>{
    const p=scaled(profile),row=p.requests()[0],f=p.open(p.evidence());
    held(await f.bootstrap(row,'create'));
    held(await f.bootstrap(row,'other'));
    assert.equal(p.reads(),0);
    assert.equal((await f.bootstrap(row,'attach')).state,'proposed');
    assert.equal((await f.bootstrap(row,'refresh')).state,'proposed');
    const rig=p.rigs.get(profile);
    rig.overrides.session={attached:false};
    held(await f.bootstrap(row,'attach'));
    const q=scaled(profile);
    q.rigs.get(profile).overrides.proof={fallback:true};
    held(await q.open(q.evidence()).bootstrap(q.requests()[0],'refresh'));
    const b=scaled(profile);
    b.first.assignment.intent.action='rollback';
    held(await b.open(b.evidence()).bootstrap(b.requests()[0],'refresh'));
    assert.equal(b.reads(),0);
    p.noEffects();q.noEffects();b.noEffects();
  });
  test(profile+' scaled matcher holds unverified competency, workload, risk or capacity',async()=>{
    const p=scaled(profile);
    for(const patch of [{competency:1},{competency:4},{capability:id(987)},{recipient:id(987)},
      {risk:3},{risk:0},{riskLimit:4},{workload:1},{workload:-1},{workLimit:0},
      {wait:-1},{blocker:1},{revision:4},{task:id('changed')}]){
      const e=p.evidence();Object.assign(e.lanes[0],patch);
      held(await p.allocate(e));
    }
    for(const mutate of [e=>e.caps[profile]=0,e=>e.caps[profile]=-1,e=>delete e.caps[profile],
      e=>e.budget=99,e=>e.helperLimit=-1,e=>e.developersPerAdvisor=0,
      e=>e.reservesPerLane=-1,e=>e.pressure.high=e.pressure.low,e=>e.pressure.paused=null,
      e=>e.maxWait=0,e=>e.lanes.push({...e.lanes[0]})]){
      const e=p.evidence();mutate(e);
      held(await p.allocate(e));
    }
    assert.equal(p.reads(),0);
    p.noEffects();
  });
  test(profile+' distinct standby references are checked without admission or cursor consumption',async()=>{
    const p=scaled(profile);p.snapshot.capacity=1;
    for(let i=1;i<6;i++)p.add('writer',i);
    const e=p.evidence(),f=p.open(e);
    e.caps[profile]=0;e.lanes[0].competency=0;
    const r=await f.allocate(p.requests().reverse());
    assert.deepEqual(chosen(r),[p.first.assignment.id]);
    assert.deepEqual(r.reserves,e.lanes.slice(1,4).map(({id,revision,task})=>({id,revision,task})));
    assert.ok(Object.isFrozen(r.reserves)&&r.reserves.every(Object.isFrozen));
    assert.equal(r.nextCursor,1);assert.equal(p.reads(),4);
    held(await f.allocate(p.requests()));
    const fewer=p.evidence();fewer.reservesPerLane=1;
    assert.equal((await p.allocate(fewer)).reserves.length,1);
    p.noEffects();
  });
  test(profile+' scaled planning pins the trusted subset and never borrows unrelated approvals',async()=>{
    const p=scaled(profile);
    const a=p.add('writer',1);
    const e=p.evidence();
    e.lanes=e.lanes.slice(1);
    held(await p.allocate(e));
    p.first.phase='active';
    Object.assign(e,p.evidence());
    const f=p.open(e);
    assert.deepEqual(chosen(await f.allocate(p.requests())),[a.assignment.id]);
    const q=scaled(profile);q.rigs.get(profile).overrides.proof={includedOnly:false};
    held(await q.allocate(q.evidence()));
    p.noEffects();q.noEffects();
  });
  test(profile+' scaled refusal memory includes disputed completed profile slots',async()=>{
    const p=scaled(profile);
    finish(p.first);
    p.add('helper',1);
    const e=p.evidence();e.caps[profile]=1;
    const f=p.open(e),x=p.rigs.get(profile);
    x.stage='claimed';x.revision=2;
    held(await f.status(p.first.assignment.intent));
    x.stage='absent';x.revision=1;
    held(await f.allocate(p.requests()));
    assert.equal(p.reads(),1);
    p.noEffects();
  });
}

test('mixed profiles share the global capacity, helper cap and remaining budget',async()=>{
  const p=scaled();
  p.snapshot.capacity=4;
  p.first.phase='active';
  const helper=p.add('helper',0,profiles[1]);
  p.add('helper',1,profiles[1]);
  p.add('writer',2);
  const review=p.add('advisor',3,profiles[1]);
  const e=p.evidence();
  e.caps[profiles[0]]=1;e.helperLimit=1;e.budget=300;
  const r=await p.allocate(e);
  assert.deepEqual(chosen(r),[helper.assignment.id,review.assignment.id]);
  assert.equal(r.reserves.length,1);
  e.budget=199;held(await p.allocate(e));
  e.budget=300;e.caps[profiles[1]]=0;held(await p.allocate(e));
  e.caps[profiles[1]]=2;e.helperLimit=0;
  assert.deepEqual(chosen(await p.allocate(e)),[review.assignment.id]);
  p.noEffects();
});
test('pressure hysteresis throttles fresh intake and admits relief and aged work',async()=>{
  for(const key of ['review','integration']){
    const p=scaled();
    const fix=p.add('writer',1);
    previous(fix,'changes-requested');
    const blocker=p.add('writer',2,profiles[1]);
    const reviewer=p.add('advisor',3);
    const e=p.evidence();e.lanes[2].blocker=true;
    for(const [depth,prior,paused] of [[4,false,true],[3,true,true],[2,true,true],[1,true,false],[3,false,false]]){
      e.pressure[key]=depth;e.pressure.paused=prior;
      const r=await p.allocate(e);
      assert.equal(r.paused,paused);
      const order=[fix,blocker,reviewer,...(paused?[]:[p.first])];
      assert.deepEqual(chosen(r),order.map(row=>row.assignment.id));
    }
    const a=scaled();a.snapshot.capacity=1;
    a.add('writer',1);
    const b=a.evidence();b.pressure[key]=6;
    held(await a.allocate(b));
    b.lanes[1].blocker=true;b.lanes[0].wait=b.maxWait;
    assert.deepEqual(chosen(await a.allocate(b)),[a.snapshot.entries[1].assignment.id]);
    p.noEffects();a.noEffects();
  }
});
test('review target adapts to occupied developers and the explicit ratio',async()=>{
  const p=scaled();p.snapshot.capacity=5;
  p.first.phase='active';
  for(let i=1;i<4;i++)p.add('writer',i).phase='active';
  const writer=p.add('writer',4);
  const advisor=p.add('advisor',5,profiles[1]);
  const e=p.evidence();
  assert.deepEqual(chosen(await p.allocate(e)),[advisor.assignment.id]);
  e.developersPerAdvisor=5;
  assert.deepEqual(chosen(await p.allocate(e)),[writer.assignment.id]);
  p.noEffects();
});
test('scaled refill uses the confirmed cursor, original receipt and current queue revision',async()=>{
  const p=scaled();p.snapshot.capacity=1;
  p.add('writer',1,profiles[1]);p.add('writer',2);
  for(const row of p.snapshot.entries){
    const e=p.evidence();
    const r=await p.open(e).allocate(p.requests().reverse());
    assert.deepEqual(chosen(r),[row.assignment.id]);
    p.snapshot.cursor=r.nextCursor;
    row.phase='active';p.snapshot.revision++;
    held(await p.allocate(p.evidence()));
    finish(row);row.completion.reservation=true;
    held(await p.allocate(p.evidence()));
    row.completion.reservation=false;p.snapshot.revision++;
    held(await p.allocate(e));
  }
  p.noEffects();
});
test('concurrent scaled comparisons cannot consume the same client twice',async()=>{
  const p=scaled(),f=p.open(p.evidence());
  const attempts=await Promise.all([f.allocate(p.requests()),f.allocate(p.requests())]);
  attempts.forEach(held);
  held(await f.allocate(p.requests()));
  p.noEffects();
});
test('a failed standby proof invalidates the complete proposal without effects',async()=>{
  const p=scaled();p.snapshot.capacity=1;
  p.add('writer',1);
  const r=p.rigs.get(profiles[0]);
  const verify=r.authority.verify;
  r.authority.verify=(q,...args)=>({...verify(q,...args),quotaCurrent:q.task===p.first.assignment.intent.task});
  held(await p.allocate(p.evidence()));
  assert.equal(p.reads(),2);
  p.noEffects();
});

test('pressure state remains visible on a saturated hold and clears only at low water',async()=>{
  const p=scaled();
  const e=p.evidence();
  e.pressure.review=4;
  const stopped=await p.allocate(e);
  held(stopped);assert.equal(stopped.paused,true);
  e.pressure.paused=stopped.paused;e.pressure.review=2;
  const steady=await p.allocate(e);
  held(steady);assert.equal(steady.paused,true);
  assert.equal(p.reads(),0);
  e.pressure.review=1;
  assert.equal((await p.allocate(e)).paused,false);
  p.noEffects();
});
test('cold creation has no port even if a trusted comparison is present',async()=>{
  const p=scaled(),row=p.requests()[0];
  const r=await p.open(p.evidence()).bootstrap(row,'create');
  held(r);assert.equal(r.reason,'cold-creation-unavailable');
  assert.equal(p.reads(),0);
  p.noEffects();
});
test('equally aged eligible work follows the authority cursor despite newer blockers',async()=>{
  const p=scaled();
  p.snapshot.capacity=1;p.snapshot.cursor=1;
  const first=p.add('writer',1),second=p.add('writer',2);
  const e=p.evidence();
  e.lanes[0].blocker=true;e.lanes[1].wait=e.lanes[2].wait=e.maxWait;
  const a=await p.allocate(e);
  assert.deepEqual(chosen(a),[first.assignment.id]);
  finish(first);
  p.snapshot.cursor=a.nextCursor;p.snapshot.revision++;
  const b=p.evidence();b.lanes[0].blocker=true;b.lanes[1].wait=b.maxWait+1;
  assert.deepEqual(chosen(await p.allocate(b)),[second.assignment.id]);
  p.noEffects();
});
test('restart needs current comparison and cannot replay a spent reference after rotation',async()=>{
  const p=scaled(),old=p.evidence();
  finish(p.first);
  const next=p.add('writer',1);
  p.snapshot.revision++;
  held(await p.allocate(old));
  const carried=p.evidence();
  carried.pages=old.pages;
  held(await p.allocate(carried));
  assert.equal(p.reads(),0);
  assert.deepEqual(chosen(await p.allocate(p.evidence())),[next.assignment.id]);
  p.noEffects();
});
test('operator caps and eligibility limit standby choices without implicit rerouting',async()=>{
  const p=scaled();p.snapshot.capacity=2;
  const alt=profiles[1];
  p.add('writer',1,alt);
  const good=p.add('writer',2),other=p.add('writer',3,alt);
  p.add('writer',4);p.add('writer',5,alt);
  const e=p.evidence();
  e.caps[profiles[0]]=e.caps[alt]=1;
  e.lanes[4].workload=1;e.lanes[5].risk=3;
  const r=await p.allocate(e);
  assert.deepEqual(r.reserves.map(x=>x.id),[good.assignment.id,other.assignment.id]);
  assert.equal(p.reads(),4);
  e.caps[alt]=0;
  const single=await p.allocate(e);
  assert.deepEqual(chosen(single),[p.first.assignment.id]);
  assert.deepEqual(single.reserves.map(x=>x.id),[good.assignment.id]);
  p.noEffects();
});
test('extra queue evidence stays opaque and is excluded from reserves',async()=>{
  const p=scaled();p.snapshot.capacity=1;p.add('writer',1);
  const e=p.evidence();
  let called=false;
  Object.defineProperty(e.pages[0].items[0],'extra',{get(){called=true;}});
  held(await p.allocate(e));
  e.pages=pagesFor(e.snapshot);
  const result=await p.allocate(e);
  assert.deepEqual(Object.keys(result.reserves[0]),['id','revision','task']);
  assert.equal(called,false);
  p.noEffects();
});
test('a disputed helper still consumes the shared helper allowance across providers',async()=>{
  const p=scaled();
  p.first.phase='active';
  const h=p.add('helper',0);
  finish(h);
  p.add('helper',1,profiles[1]);
  const e=p.evidence();e.helperLimit=1;
  const f=p.open(e),x=p.rigs.get(profiles[0]);
  x.stage='claimed';x.revision=2;
  held(await f.status(h.assignment.intent));
  held(await f.allocate(p.requests()));
  assert.equal(p.reads(),1);
  p.noEffects();
});

for(const profile of profiles){
  test(profile+' comparison is bound to independently approved roots, mappings and scopes',async()=>{
    for(const mutate of [
      (p,e)=>p.snapshot.queue.root=id(901),
      (p,e)=>p.snapshot.queue.checkpointRoot=id(902),
      (p,e)=>p.snapshot.queue.checkpointRevision--,
      (p,e)=>p.snapshot.queue.bindings[0].units=[id(903)],
      (p,e)=>p.snapshot.queue.bindings.push(p.snapshot.queue.bindings[0]),
      (p,e)=>p.snapshot.queue.bindings.pop(),
      ...['id','scope','pin','authority','repository','issue'].map(k=>(p,e)=>
        p.snapshot.queue.bindings[0][k]=['repository','issue'].includes(k)?999:id('other')),
      ...['id','revision','task','scope','pin','repository','issue'].map(k=>(p,e)=>{
        e.snapshot.batches[0].references[0][k]=['revision','repository','issue'].includes(k)?123:id('substitution');
        repin(p,e);
      })
    ]){
      const p=scaled(profile),e=p.evidence();
      mutate(p,e);
      assert.equal(reconcileBatches(e.snapshot,e.pages).state,'compared');
      held(await p.allocate(e));
      assert.equal(p.reads(),0);
      p.noEffects();
    }
  });
  test(profile+' malformed scaled data cannot fall through to release or legacy planning',async()=>{
    const p=scaled(profile),row=p.requests()[0],e=p.evidence();
    e.pages.pop();
    const forged={...e,comparison:Object.freeze({state:'compared',revision:e.revision,
      root:e.snapshot.root,eligible:Object.freeze(e.lanes)})};
    for(const f of [p.open(e),p.open(forged),p.legacy()]){
      held(await f.bootstrap(row));
      held(await f.allocate([row]));
      held(await f.refresh(row.assignment.intent));
    }
    assert.equal(p.reads(),0);p.noEffects();
  });
  test(profile+' live or blocked claims cannot become supervised retries or fresh corrections',async()=>{
    for(const outcome of ['failed','changes-requested'])for(const kind of ['claim','blocked','complete']){
      const p=scaled(profile);previous(p.first,outcome);
      const e=p.evidence(),a=p.first.assignment,actor=p.snapshot.queue.bindings[0].actor;
      assert.equal((await p.allocate(e)).state,'proposed');
      const events=e.snapshot.batches[0].events;
      const claim=p.first.previous.assignment.claim;
      events.push({id:claim,sequence:1,assignment:a.id,revision:a.revision,
        task:a.intent.task,actor,kind:'claim',claim});
      if(kind!=='claim')events.push({...events[0],id:id('terminal'),sequence:2,kind});
      repin(p,e);
      const compared=reconcileBatches(e.snapshot,e.pages);
      assert.deepEqual(compared.eligible,[]);
      held(await p.allocate(e));
      assert.equal(p.reads(),1);
      p.noEffects();
    }
  });
  test(profile+' host occupancy must agree with queue actor, original claim and terminal',async()=>{
    for(const phase of ['active','held','complete'])for(const field of ['actor','claim','state']){
      const p=scaled(profile);
      if(phase==='complete')finish(p.first);
      else p.first.phase=phase;
      p.add('writer',1);
      const e=p.evidence(),events=e.snapshot.batches[0].events;
      assert.equal((await p.allocate(e)).state,'proposed');
      if(field==='actor')for(const ev of events)ev.actor=id('other-actor');
      if(field==='claim'){
        events[0].id=id('other-claim');
        for(const ev of events)ev.claim=events[0].id;
      }
      if(field==='state'){
        if(phase==='complete')events[1].id=id('other-receipt');
        else events.length=0;
      }
      repin(p,e);
      assert.equal(reconcileBatches(e.snapshot,e.pages).state,'compared');
      held(await p.allocate(e));
      p.noEffects();
    }
  });
  test(profile+' reserve shortfalls are reported per selected function and capacity slot',async()=>{
    const p=scaled(profile);p.snapshot.capacity=2;
    const review=p.add('advisor',1);
    const dev=p.add('helper',2);
    const advisor=p.add('advisor',3);
    const more=p.add('writer',4);
    const e=p.evidence();
    const r=await p.allocate(e);
    assert.deepEqual(r.reserveSlots,[
      {assignment:p.first.assignment.id,kind:'developer',alternatives:[dev.assignment.id,more.assignment.id],shortfall:1},
      {assignment:review.assignment.id,kind:'advisor',alternatives:[advisor.assignment.id],shortfall:2}
    ]);
    assert.ok(Object.isFrozen(r.reserveSlots)&&r.reserveSlots.every(s=>Object.isFrozen(s)&&Object.isFrozen(s.alternatives)));
    e.lanes[3].risk=3;
    const missing=await p.allocate(e);
    assert.equal(missing.reserveSlots[1].shortfall,3);
    assert.deepEqual(missing.reserveSlots[1].alternatives,[]);
    p.noEffects();
  });
}
test('real append comparison, paginated rotation and restart preserve the drained predecessor',async()=>{
  const p=scaled();
  finish(p.first);
  const old=p.evidence();
  const next=p.add('writer',1,profiles[1]);
  p.snapshot.revision++;
  const current=p.evidence();
  const batch=current.snapshot.batches[0];
  const fresh=batch.references[1];
  const nextBatch=id('rotated');
  const limits={revision:old.revision,root:old.snapshot.root,count:'utf16',headroom:100};
  const append=planAppend(old.snapshot,[fresh],limits);
  assert.equal(append.state,'append');
  const rotate=planAppend(old.snapshot,[fresh],{...limits,nextBatch,ceiling:append.size+limits.headroom-1});
  assert.equal(rotate.state,'rotate');assert.equal(rotate.requiresDrain,false);
  current.snapshot.active=nextBatch;
  current.snapshot.batches=[old.snapshot.batches[0],
    {id:nextBatch,authority:batch.authority,label:batch.label,references:[fresh],events:[]}];
  repin(p,current);
  current.snapshot.checkpoint=old.snapshot.checkpoint;
  Object.assign(p.snapshot.queue,{checkpointRoot:old.snapshot.root,checkpointRevision:old.revision});
  const ev=current.pages[1];
  current.pages.splice(1,1,{...ev,next:1,items:ev.items.slice(0,1)},{...ev,offset:1,items:ev.items.slice(1)});
  const compared=reconcileBatches(current.snapshot,current.pages);
  assert.equal(compared.state,'compared');
  const proposal=await p.allocate(structuredClone(current));
  assert.deepEqual(chosen(proposal),[next.assignment.id]);
  assert.equal(proposal.root,compared.root);
  held(await p.allocate({...current,pages:current.pages.slice(1)}));
  held(await p.allocate(old));
  p.noEffects();
});
test('reconciliation cannot ignore an outstanding operation omitted from the host pool',async()=>{
  const p=scaled();
  p.first.phase='active';p.add('helper',1);
  const e=p.evidence();
  p.snapshot.entries.shift();
  p.snapshot.queue.bindings.shift();
  held(await p.allocate(e));
  assert.equal(p.reads(),0);
  p.noEffects();
});

for(const profile of profiles){
  test(profile+' one saturated slot goes to eligible relief before aged routine intake',async()=>{
    for(const kind of ['correction','blocker','advisor']){
      const p=scaled(profile);p.snapshot.capacity=1;
      const relief=p.add(kind==='advisor'?'advisor':'writer',1);
      if(kind==='correction') previous(relief,'changes-requested');
      const e=p.evidence();
      e.pressure.integration=e.pressure.high;e.lanes[0].wait=e.maxWait+1;
      if(kind==='blocker') e.lanes[1].blocker=true;
      assert.deepEqual(chosen(await p.allocate(e)),[relief.assignment.id]);
      p.snapshot.capacity=2;
      assert.deepEqual(chosen(await p.allocate(e)),[relief.assignment.id,p.first.assignment.id]);
      e.lanes[1].workload=1;
      assert.deepEqual(chosen(await p.allocate(e)),[p.first.assignment.id]);
      p.noEffects();
    }
  });
  test(profile+' complete reserve matching protects budget-constrained slots',async()=>{
    const p=scaled(profile);p.snapshot.capacity=2;p.first.assignment.budget=200;
    p.add('writer',1);
    for(const [i,cost] of [100,100,100,200,200,200].entries())p.add('writer',i+2).assignment.budget=cost;
    const e=p.evidence();e.budget=300;
    const r=await p.allocate(e);
    assert.equal(r.reserves.length,6);
    assert.equal(new Set(r.reserves.map(row=>row.id)).size,6);
    for(const [i,slot] of r.reserveSlots.entries()){
      assert.equal(slot.shortfall,0);
      assert.equal(slot.alternatives.length,3);
      for(const key of slot.alternatives)
        assert.equal(p.snapshot.entries.find(row=>row.assignment.id===key).assignment.budget,i?100:200);
    }
    assert.equal(p.reads(),8);
    p.noEffects();
  });
}

test('fifty-eight-member package retains the direct entry and reviewed comparison bytes',()=>{
  const pkg=JSON.parse(readFileSync(new URL('./package.json',import.meta.url),'utf8'));
  assert.deepEqual(pkg.exports,{".":"./fleet.mjs","./operator":"./operator.mjs","./native":"./native-host.mjs","./issues":"./operator-issues.mjs","./enrollment":"./enrollment.mjs","./compose-backend":"./compose-backend.mjs","./compose/home.json":"./compose/home.json","./compose/work.json":"./compose/work.json","./operator-host":"./operator-host.mjs","./operator-entry":"./operator-entry.mjs","./bootstrap-profile":"./bootstrap-profile.mjs","./fleet-scheduler":"./fleet-scheduler.mjs"});
  assert.deepEqual([...pkg.files,'package.json'].sort(),
    [".gitattributes",".github/workflows/ci.yml","BOOTSTRAP.md","README.md","RELEASE.md","WindowsEntry.cs","WindowsOperator.cs","WindowsSigner.cs","WindowsSupervisor.Tests.cs","WindowsSupervisor.cs","authority.mjs","authority.test.mjs","bootstrap-profile.mjs","bootstrap-profile.test.mjs","built-in-operator.mjs","built-in-operator.test.mjs","claim-ledger.mjs","claim-ledger.test.mjs","compose-backend.mjs","compose-backend.test.mjs","compose/home.json","compose/work.json","delivery.mjs","delivery.test.mjs","enrollment.mjs","enrollment.test.mjs","fleet-scheduler.mjs","fleet-scheduler.test.mjs","fleet.mjs","fleet.test.mjs","github-app.mjs","github-app.test.mjs","isolation.test.mjs","native-host.mjs","native-host.test.mjs","native-observation.mjs","native-observation.test.mjs","native-pull.mjs","native-pull.test.mjs","operator-authority.mjs","operator-authority.test.mjs","operator-entry.mjs","operator-entry.test.mjs","operator-host.mjs","operator-host.test.mjs","operator-issues.mjs","operator-issues.test.mjs","operator.mjs","operator.test.mjs","package.json","queue.mjs","queue.test.mjs","release.mjs","release.test.mjs","standalone.mjs","standalone.test.mjs","storage.mjs","storage.test.mjs"]);
  for(const [name,expected] of [
    ['claim-ledger.mjs','7c923cc21536ec8e875abf65665ab5d85506a035d53d16a320474a210da38fde'],
    ['claim-ledger.test.mjs','c6f17fc290998ffb5668d453d7b68fc120679a541ac6f5a25b7e556bfe1f11b5'],
    ['queue.mjs','2ec7d5d9545a06d676b222b2c4c768841b07d9c2f3f40d9f48a9ef84192a28a5'],
    ['queue.test.mjs','601c8b57b457b47a450afb30b2b7a5012e503d0dd3e870e52defd887cc5e3403']
  ])assert.equal(createHash('sha256').update(readFileSync(new URL(name,import.meta.url))).digest('hex'),expected);
});
test('a scaled client has no effect path even after a successful queue join',async()=>{
  const p=scaled(),e=p.evidence(),client=p.open(e);
  assert.equal((await client.allocate(p.requests())).state,'proposed');
  held(await client.refresh(p.first.assignment.intent));
  held(await client.reconcile(profiles[0],'refresh',[p.first.assignment.intent]));
  p.noEffects();
});
test('no two live rows can be assigned the same lane incarnation',async()=>{
  const p=scaled();
  p.add('helper',1);
  const e=p.evidence(),[first,other]=p.snapshot.queue.bindings;
  other.actor=first.actor;
  held(await p.allocate(e));
  assert.equal(p.reads(),0);
  p.noEffects();
});
test('an original queue event cannot be reused as a fresh assignment claim',async()=>{
  const p=scaled();
  p.first.phase='active';
  const next=p.add('helper',1);
  const e=p.evidence();
  const event=e.snapshot.batches[0].events[0];
  e.snapshot.batches[0].events.push({...event,id:next.assignment.claim,kind:'blocked',sequence:2});
  repin(p,e);
  p.snapshot.entries.shift();
  p.snapshot.queue.bindings.shift();
  assert.equal(reconcileBatches(e.snapshot,e.pages).state,'compared');
  held(await p.allocate(e));
  assert.equal(p.reads(),0);
  p.noEffects();
});
test('an archived batch cannot disappear between the host checkpoint and the new active batch',async()=>{
  const p=scaled();finish(p.first);
  const old=p.evidence();
  const e=structuredClone(old);
  const b=e.snapshot.batches[0];
  const empty=key=>({...b,id:id(key),references:[],events:[]});
  e.snapshot.batches.push(empty('gap'),empty('current'));
  e.snapshot.active=id('current');
  p.snapshot.revision+=2;e.revision=e.snapshot.revision=p.snapshot.revision;
  repin(p,e);
  e.snapshot.checkpoint=old.snapshot.checkpoint;
  Object.assign(p.snapshot.queue,{checkpointRevision:old.revision,checkpointRoot:old.snapshot.root});
  assert.equal(reconcileBatches(e.snapshot,e.pages).state,'held');
  held(await p.allocate(e));
  p.noEffects();
});

function retainedAttempt(profile,outcome,archive,terminal){
  const p=scaled(profile);
  finish(p.first);
  const retry=p.add('writer',1);
  previous(retry,outcome);
  const e=p.evidence(), batch=e.snapshot.batches[0];
  const [claim,receipt]=batch.events;
  receipt.kind=terminal;
  if(archive){
    const active={...batch,id:id('new-active'),references:batch.references.splice(1),events:[]};
    e.snapshot.batches.push(active);
    e.snapshot.active=active.id;
  }
  repin(p,e);
  // A drained original is retained in queue history, outside the live pool.
  p.snapshot.entries.shift();
  p.snapshot.queue.bindings.shift();
  const view=reconcileBatches(e.snapshot,e.pages);
  assert.equal(view.state,'compared');
  assert.deepEqual(view.eligible.map(row=>row.id),[retry.assignment.id]);
  return {p,e,retry,claim:claim.id,receipt:receipt.id};
}
for(const profile of profiles){
  test(profile+' scope units require ordered primitive pins and never call serialization hooks',async()=>{
    for(const shape of ['method','getter','boxed','reversed','short','long','invalid']){
      const p=scaled(profile);
      p.first.assignment.scope.push(id('second-unit'));
      const e=p.evidence(),units=p.snapshot.queue.bindings[0].units;
      let calls=0;
      const original=units[1];
      const serialize=()=>{calls++;return original;};
      if(shape==='method')units[1]={toJSON:serialize};
      if(shape==='getter')units[1]={get toJSON(){calls++;return serialize;}};
      if(shape==='boxed')units[1]=Object(original);
      if(shape==='reversed')units.reverse();
      if(shape==='short')units.pop();
      if(shape==='long')units.push(id('extra-unit'));
      if(shape==='invalid')units[1]=null;
      const f=p.open(e),rows=p.requests();
      const dry=await f.bootstrap(rows[0]), full=await f.allocate(rows);
      assert.equal(calls,0,shape);
      assert.equal(p.reads(),0,shape);
      held(dry);held(full);p.noEffects();
    }
    const p=scaled(profile);
    p.first.assignment.scope.push(id('second-unit'));
    assert.deepEqual(chosen(await p.allocate(p.evidence())),[p.first.assignment.id]);
    p.noEffects();
  });
  for(const field of ['claim','receipt']){
    test(profile+' prior '+field+' cannot take an original event from retained queue history',async()=>{
      for(const outcome of ['failed','changes-requested'])for(const archive of [true,false])
        for(const terminal of ['complete','blocked'])for(const event of ['claim','receipt']){
          const x=retainedAttempt(profile,outcome,archive,terminal);
          if(field==='claim')x.retry.previous.assignment.claim=x[event];
          else x.retry.previous.receipt=x[event];
          const f=x.p.open(x.e),rows=x.p.requests();
          const dry=await f.bootstrap(rows[0]),full=await f.allocate(rows);
          assert.equal(x.p.reads(),0);
          held(dry);held(full);x.p.noEffects();
        }
    });
  }
  test(profile+' independent prior evidence and an unclaimed queue key remain eligible',async()=>{
    for(const outcome of ['failed','changes-requested'])for(const terminal of ['complete','blocked']){
      const {p,e,retry}=retainedAttempt(profile,outcome,true,terminal);
      const f=p.open(e),rows=p.requests();
      assert.deepEqual(chosen(await f.bootstrap(rows[0])),[retry.assignment.id]);
      assert.deepEqual(chosen(await f.allocate(rows)),[retry.assignment.id]);
      assert.equal(p.reads(),2);
      p.noEffects();
    }
  });
}

for(const profile of profiles){
  for(const place of ['selection','reserve']){
    test(profile+' disputed completion retains its actor against '+place,async()=>{
      for(const disputed of [true,false]){
        const p=scaled(profile);
        p.snapshot.capacity=disputed?2:1;
        finish(p.first);
        p.first.ledgerRevision=2;
        if(place==='reserve')p.add('helper',1);
        const other=p.add('helper',2);
        const e=p.evidence();
        const bindings=p.snapshot.queue.bindings;
        bindings.at(-1).actor=bindings[0].actor;
        const f=p.open(e),rig=p.rigs.get(profile);
        // Changing the caller's copy after construction must not drop the exclusion.
        bindings.at(-1).actor=id('replacement-actor');
        rig.stage=disputed?'claimed':'complete';
        rig.revision=2;
        const original=await f.status(p.first.assignment.intent);
        assert.equal(original.state,disputed?'held':'complete');
        rig.stage='absent';rig.revision=1;
        const dry=await f.bootstrap(p.requests().at(-1));
        const full=await f.allocate(p.requests());
        if(disputed){
          held(dry);held(full);
          assert.equal(p.reads(),1);
        }else{
          assert.deepEqual(chosen(dry),[other.assignment.id]);
          assert.equal(full.state,'proposed');
          if(place==='reserve')assert.deepEqual(full.reserves.map(r=>r.id),[other.assignment.id]);
        }
        p.noEffects();
      }
    });
  }
  test(profile+' one scope pin has a single ordered mapping across the entire pool',async()=>{
    for(const phase of ['ready','active','held','complete']){
      for(const change of ['different','reverse','same']){
        const p=scaled(profile);
        p.first.assignment.scope.push(id('scope-extra'));
        if(phase==='complete')finish(p.first);
        else p.first.phase=phase;
        const other=p.add('advisor',1);
        other.assignment.scope=[...p.first.assignment.scope];
        if(change==='different')other.assignment.scope[1]=id('other-unit');
        if(change==='reverse')other.assignment.scope.reverse();
        const e=p.evidence();
        const [first,second]=p.snapshot.queue.bindings;
        second.scope=first.scope;
        e.snapshot.batches[0].references[1].scope=first.scope;
        repin(p,e);
        assert.equal(reconcileBatches(e.snapshot,e.pages).state,'compared');
        const f=p.open(e),rows=p.requests();
        const dry=await f.bootstrap(rows.at(-1)),full=await f.allocate(rows);
        if(change==='same'){
          assert.equal(dry.state,'proposed');
          assert.equal(full.state,'proposed');
        }else{
          held(dry);held(full);
          assert.equal(p.reads(),0);
        }
        p.noEffects();
      }
    }
  });
}
