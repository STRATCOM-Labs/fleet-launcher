// Synthetic ports only. No shell, external session, clock or persistent data.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { createFleet, cli } from './fleet.mjs';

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
  for(const suite of ['fleet.test.mjs','isolation.test.mjs'])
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
