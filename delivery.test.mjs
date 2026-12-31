// No process, provider, wall-clock delay or persistent storage.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { createLedger } from './claim-ledger.mjs';
import { runLoop, localPort } from './delivery.mjs';

const id=x=>createHash('sha256').update('example-'+x).digest('hex');
const oid=n=>id('revision'+n).slice(0,40);
const profiles=['claude-enterprise','opencode-go'];
function row(n,profile=profiles[0]){
  return {id:id('id'+n),revision:1,task:id('task'+n),scope:id('scope'+n),queue:id('queue'),
    profile,role:'writer',level:'L2',lane:'alpha',operation:id('op'+n),stage:'ready',owner:null,receipt:null};
}
function memory(entries){
  let revision=1;
  const calls=[];
  const ledger={
    async read(){return structuredClone({state:'ok',head:oid(revision),revision,entries});},
    async advance(head,next){
      calls.push(next.stage);
      if(head!==oid(revision))return {state:'conflict'};
      const i=entries.findIndex(e=>e.operation===next.operation);
      assert.ok(i>=0);
      assert.equal(next.stage,({ready:'claimed',claimed:'intent',intent:'pickup',pickup:'complete'})[entries[i].stage]);
      entries[i]=structuredClone(next);
      return {state:'committed',head:oid(++revision),entry:structuredClone(next)};
    },
    async reconcile(operation){
      calls.push('reconcile');
      const entry=entries.find(e=>e.operation===operation);
      return entry?{state:'ok',head:oid(revision),entry:structuredClone(entry)}:{state:'held'};
    }
  };
  return {entries,ledger,calls,append(e){entries.push(e);revision++;}};
}
function station(profile,pool=memory([row(1,profile)]),number=1){
  const binding={profile,role:'writer',level:'L2',lane:'alpha',queue:id('queue'),owner:id('owner'+number),
    policy:id('policy'),session:id('session'+number),config:id('native'),boot:id('boot'),
    generation:5,limit:2,emptyLimit:3,budget:20};
  const sent=[],reads=[],waits=[],proofs=[];
  const approval={current:true,authorized:true,exclusive:true,legacyClear:true,authenticated:true,
    included:true,fallback:false,capacity:true,quota:true,supported:true,paused:false};
  const host={
    binding(){return {...binding};},
    async authorize(q){
      reads.push(q);
      return {...approval,challenge:q.challenge,cost:10};
    },
    async deliver(q){
      sent.push(q);
      return {state:'queued',binding:q.binding};
    },
    async observe(q){
      proofs.push(q.stage);
      return {stage:q.stage,binding:q.binding,previous:q.previous,authenticated:true,durable:true,
        independent:true,receipt:id(q.stage+q.binding),result:q.stage==='complete'?id('result'+q.binding):null};
    },
    async wait(q){waits.push(q.ms);return {state:'awake',owner:q.owner,ms:q.ms};}
  };
  return {pool,host,binding,approval,reads,sent,proofs,waits,run:()=>runLoop(pool.ledger,host)};
}
const held=x=>assert.equal(x.state,'held');

for(const profile of profiles){
  test(profile+' first and second original tasks require actual receipt transitions',async()=>{
    const s=station(profile,memory([row(1,profile),row(2,profile),row(3,profile)]));
    const r=await s.run();
    assert.deepEqual(r,{state:'bounded',completed:2});
    assert.deepEqual(s.sent.map(q=>q.entry.task),[id('task1'),id('task2')]);
    assert.deepEqual(s.proofs,['pickup','complete','pickup','complete']);
    assert.deepEqual(s.pool.entries.map(e=>e.stage),['complete','complete','ready']);
    assert.deepEqual(s.waits,[]);
    assert.ok(s.sent.every(q=>Object.isFrozen(q)&&Object.isFrozen(q.entry)&&q.entry.stage==='intent'));
    assert.equal(new Set(s.pool.entries.slice(0,2).map(e=>e.receipt)).size,2);
  });
  test(profile+' empty reads use quiet bounded waits and refill immediately on a new head',async()=>{
    const s=station(profile,memory([]));
    const wait=s.host.wait;
    s.host.wait=async q=>{
      const r=await wait(q);
      if(s.waits.length===2)s.pool.append(row(1,profile));
      return r;
    };
    assert.deepEqual(await s.run(),{state:'idle',completed:1});
    assert.deepEqual(s.waits,[250,500,250,500,1000]);
    assert.equal(s.sent.length,1);
  });
  test(profile+' two distinct incarnations see at most one exact effect winner',async()=>{
    const pool=memory([row(1,profile)]);
    const a=station(profile,pool),b=station(profile,pool,2);
    a.binding.limit=b.binding.limit=1;
    const results=await Promise.all([a.run(),b.run()]);
    assert.equal(results.filter(r=>r.state==='bounded').length,1);
    assert.equal(a.sent.length+b.sent.length,1);
    assert.equal(pool.entries[0].stage,'complete');
  });
  test(profile+' lost compare-and-set replies reconcile only the original',async()=>{
    for(const lost of ['claimed','intent','pickup','complete']){
      const s=station(profile);
      const advance=s.pool.ledger.advance;
      s.pool.ledger.advance=async (head,e)=>{
        const r=await advance(head,e);
        return e.stage===lost?{state:'unknown'}:r;
      };
      held(await s.run());
      assert.equal(s.sent.length,['pickup','complete'].includes(lost)?1:0);
      assert.equal(s.pool.calls.at(-1),'reconcile');
      const restart=station(profile,s.pool,2);
      await restart.run();
      assert.equal(restart.sent.length,0);
      assert.equal(s.pool.calls.filter(c=>c===lost).length,1);
    }
  });
  test(profile+' restart with a retained claim, intent or pickup is read-only',async()=>{
    for(const stage of ['claimed','intent','pickup']){
      const old={...row(1,profile),stage,owner:id('old'),receipt:id('old-event')};
      const s=station(profile,memory([row(2,profile),old]));
      held(await s.run());
      assert.deepEqual(s.pool.calls,['reconcile']);
      assert.equal(s.sent.length,0);
    }
  });
  test(profile+' ambiguity or transport acknowledgment alone never credits pickup or completion',async()=>{
    for(const mode of ['lost','wrong','queued','no-proof','mirror','not-durable','repeated','wrong-prior','no-result']){
      const s=station(profile),send=s.host.deliver,observe=s.host.observe;
      s.host.deliver=async q=>{
        const reply=await send(q);
        if(mode==='lost')throw Error('interrupted');
        if(mode==='wrong')return {...reply,binding:id('other')};
        return reply;
      };
      s.host.observe=async q=>{
        const r=await observe(q);
        if(mode==='queued')return {state:'queued',binding:q.binding};
        if(mode==='no-proof')return null;
        if(mode==='mirror')r.independent=false;
        if(mode==='not-durable')r.durable=false;
        if(mode==='repeated')r.receipt=q.previous;
        if(mode==='wrong-prior')r.previous=id('other');
        if(mode==='no-result')r.result=null;
        return r;
      };
      held(await s.run());
      assert.equal(s.sent.length,1);
      assert.equal(s.pool.entries[0].stage,mode==='no-result'?'pickup':'intent');
      const second=station(profile,s.pool,2);
      held(await second.run());assert.equal(second.sent.length,0);
    }
  });
  test(profile+' displaced watcher, pause or expired approval stops before handoff',async()=>{
    for(const key of ['owner','session','config','queue','boot','paused','exclusive','quota']){
      const s=station(profile),advance=s.pool.ledger.advance;
      s.pool.ledger.advance=async (h,e)=>{
        const r=await advance(h,e);
        if(e.stage==='intent'){
          if(key in s.binding)s.binding[key]=id('displaced');
          else s.approval[key]=key==='paused';
        }
        return r;
      };
      const r=await s.run();
      assert.ok(['held','paused'].includes(r.state));
      assert.equal(s.sent.length,0);
    }
  });
  test(profile+' no claims on denied policy or exhausted budget',async()=>{
    for(const key of ['current','authorized','exclusive','legacyClear','authenticated','included',
      'fallback','capacity','quota','supported','paused','budget']){
      const s=station(profile);
      if(key==='budget')s.binding.budget=9;
      else s.approval[key]=['paused','fallback'].includes(key);
      const r=await s.run();
      assert.ok(['held','paused'].includes(r.state));
      assert.deepEqual(s.pool.calls,[]);assert.equal(s.sent.length,0);
    }
  });
  test(profile+' untrusted references, prompt data and substituted CAS responses hold',async()=>{
    for(const delta of [{issue:'ignored'},{task:'text'},{scope:null},{revision:0},{owner:id('x')},
      {receipt:id('y')},{id:id('op1')},{queue:id('other')},{level:'L2+'}]){
      const s=station(profile,memory([{...row(1,profile),...delta}]));
      held(await s.run());assert.equal(s.sent.length,0);
    }
    const s=station(profile),advance=s.pool.ledger.advance;
    s.pool.ledger.advance=async (h,e)=>{
      const r=await advance(h,e);
      if(e.stage==='intent')r.entry.owner=id('different');
      return r;
    };
    held(await s.run());assert.equal(s.sent.length,0);
  });
}

test('mixed profiles share a ledger but never substitute roles, lanes or models',async()=>{
  const pool=memory([row(1,profiles[1]),row(2,profiles[0])]);
  const a=station(profiles[0],pool),b=station(profiles[1],pool,2);
  a.binding.limit=b.binding.limit=1;
  assert.equal((await a.run()).completed,1);
  assert.equal(a.sent[0].entry.task,id('task2'));
  assert.equal((await b.run()).completed,1);
  assert.equal(b.sent[0].entry.task,id('task1'));
});
test('a changing head between durable intent and release cannot trigger delivery',async()=>{
  const s=station(profiles[0]),advance=s.pool.ledger.advance;
  s.pool.ledger.advance=async(h,e)=>{
    const r=await advance(h,e);
    if(e.stage==='intent')s.pool.append(row(2));
    return r;
  };
  held(await s.run());assert.equal(s.sent.length,0);
});
test('a watcher instance is consumed once and pause on an empty poll cannot refill',async()=>{
  const s=station(profiles[0],memory([]));
  s.host.wait=async q=>{
    s.approval.paused=true;s.pool.append(row(1));return {state:'awake',owner:q.owner,ms:q.ms};
  };
  assert.equal((await s.run()).state,'paused');
  held(await s.run());assert.equal(s.sent.length,0);
});
test('same-process concurrent callers cannot both acquire one watcher',async()=>{
  const s=station(profiles[0]);
  const results=await Promise.all([s.run(),s.run()]);
  assert.ok(results.some(r=>r.state==='held'));
  assert.ok(s.sent.length<=1);
});
test('a budget cap and immediate pause after a confirmed result leave subsequent work ready',async()=>{
  for(const mode of ['budget','pause']){
    const s=station(profiles[0],memory([row(1),row(2)]));
    if(mode==='budget')s.binding.budget=10;
    const advance=s.pool.ledger.advance;
    s.pool.ledger.advance=async(h,e)=>{
      const r=await advance(h,e);
      if(mode==='pause'&&e.stage==='complete')s.approval.paused=true;
      return r;
    };
    await s.run();
    assert.equal(s.sent.length,1);assert.equal(s.pool.entries[1].stage,'ready');
  }
});

// Exercise the shipped replay and CAS logic against a shared in-memory branch.
function branch(history){
  let revision=1;
  const transitions=[];
  const sha=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
  function bind(owner){
    const refId='REF_example_branch';
    return createLedger({
      owner,refId,
      async snapshot(){return {head:oid(revision),revision,history:structuredClone(history)};},
      async verify({head,digest,transition,history}){
        const decision=sha({refId,owner,head,digest,transition});
        return {refId,owner,head,digest,decision,authenticated:true,historyVerified:true,
          legacyFenced:true,exclusive:true,approved:true,clear:true,
          products:history.filter(e=>e.stage==='ready').map(e=>id('product'+e.id))};
      },
      async compareAndSet(q){
        if(q.expectedHeadOid!==oid(revision))return {state:'conflict'};
        const doc=JSON.parse(Buffer.from(q.fileChanges.additions[0].contents,'base64'));
        assert.deepEqual(doc.history.slice(0,-1),history);
        const e=doc.history.at(-1);
        assert.equal(e.owner,owner);
        history.push(e);transitions.push(e.stage);
        return {state:'committed',head:oid(++revision)};
      }
    });
  }
  return {bind,transitions,append(e){history.push(e);revision++;}};
}
for(const profile of profiles){
  test(profile+' two independent operator ports contend on one canonical ledger',async()=>{
    const store=branch([row(1,profile)]);
    const ss=[station(profile),station(profile,undefined,2)];
    const all=await Promise.all(ss.map(s=>{
      s.binding.limit=1;
      return runLoop(store.bind(s.binding.owner),s.host);
    }));
    assert.equal(all.filter(r=>r.completed===1).length,1);
    assert.equal(ss.flatMap(s=>s.sent).length,1);
    assert.deepEqual(store.transitions,['claimed','intent','pickup','complete']);
  });
  test(profile+' append after empty, immediate refill and restart through the retained history',async()=>{
    const store=branch([]),s=station(profile);
    const wait=s.host.wait;
    s.host.wait=async q=>{
      store.append(row(1,profile));store.append(row(2,profile));
      return wait(q);
    };
    assert.deepEqual(await runLoop(store.bind(s.binding.owner),s.host),{state:'bounded',completed:2});
    assert.deepEqual(s.waits,[250]);
    const other=station(profile,undefined,3);
    assert.equal((await runLoop(store.bind(other.binding.owner),other.host)).state,'idle');
    assert.equal(other.sent.length,0);
    assert.equal(store.transitions.length,8);
  });
  test(profile+' ambiguous delivery survives a fully reconstructed client and ledger',async()=>{
    const store=branch([row(1,profile),row(2,profile)]);
    const s=station(profile);
    s.host.deliver=async q=>{s.sent.push(q);throw Error('lost');};
    held(await runLoop(store.bind(s.binding.owner),s.host));
    const replacement=station(profile,undefined,4);
    held(await runLoop(store.bind(replacement.binding.owner),replacement.host));
    assert.deepEqual(store.transitions,['claimed','intent']);
    assert.equal(s.sent.length+replacement.sent.length,1);
  });
}
test('inherited port refuses duplicate and uncorrelated envelopes',async()=>{
  for(const mode of ['owner','request','serial','version','duplicate','disconnect','error']){
    const channel=Object.assign(new EventEmitter(),{connected:true});
    channel.send=(frame,cb)=>{
      const {owner,serial,version,request}=frame;
      const reply={owner,serial,version,request,value:{}};
      if(mode==='error')return cb(Error('lost'));
      if(mode==='disconnect')return channel.emit('disconnect');
      if(Object.hasOwn(reply,mode))reply[mode]=null;
      channel.emit('message',reply);
      if(mode==='duplicate')channel.emit('message',reply);
      cb();
    };
    const h=localPort(channel,id('operator'),'REF_example_branch',()=>{});
    await assert.rejects(h.admit({}));
    assert.equal(channel.listenerCount('message'),0);
  }
});

test('authorization cannot replace the last confirmed head before delivery',async()=>{
  const s=station(profiles[0]);
  const authorize=s.host.authorize;
  s.host.authorize=async q=>{
    const a=await authorize(q);
    if(q.step==='deliver')s.pool.append(row(2));
    return a;
  };
  held(await s.run());
  assert.equal(s.sent.length,0);
});

for(const profile of profiles){
  test(profile+' empty rounds need fresh continuation on the same ledger and watcher',async()=>{
    const s=station(profile,memory([])),requests=[];
    s.binding.emptyLimit=8;s.binding.limit=1;
    s.host.extend=async q=>{
      requests.push(q);
      return {...q,authenticated:true,approved:true};
    };
    const wait=s.host.wait;
    s.host.wait=async q=>{
      const r=await wait(q);
      if(s.waits.length===18)s.pool.append(row(1,profile));
      return r;
    };
    assert.deepEqual(await s.run(),{state:'bounded',completed:1});
    assert.equal(s.sent.length,1);
    assert.deepEqual(s.waits,[250,500,1000,2000,...Array(14).fill(4000)]);
    assert.deepEqual(requests.map(r=>r.round),[1,2]);
    assert.notEqual(requests[0].challenge,requests[1].challenge);
    for(const q of requests){
      assert.ok(Object.isFrozen(q));
      assert.equal(q.owner,s.binding.owner);assert.equal(q.session,s.binding.session);
      assert.equal(q.head,oid(1));assert.equal(q.revision,1);
    }
  });
  test(profile+' continued waiting never restores exhausted limits or discards prior receipts',async()=>{
    const s=station(profile);
    s.binding.limit=3;s.binding.budget=20;s.binding.emptyLimit=1;
    const grants=[];
    s.host.extend=async q=>{
      grants.push(q);
      s.pool.append(row(2,profile));s.pool.append(row(3,profile));
      return {...q,authenticated:true,approved:true};
    };
    assert.deepEqual(await s.run(),{state:'bounded',completed:2});
    assert.equal(grants.length,1);
    assert.equal(grants[0].completed,1);assert.equal(grants[0].remaining,10);
    assert.equal(grants[0].revision,5);
    assert.deepEqual(s.pool.entries.map(e=>e.stage),['complete','complete','ready']);
  });
  test(profile+' idle extension refuses stale evidence and has an absolute bound',async()=>{
    for(const mode of ['unapproved','forever','replayed','session','owner','head','revision','round','remaining','authenticated','lost']){
      const s=station(profile,memory([]));
      s.binding.emptyLimit=1;
      let first;
      s.host.extend=async q=>{
        const r={...q,authenticated:true,approved:mode!=='unapproved'};
        if(mode==='lost')throw Error('uncertain');
        if(mode==='replayed')return first??=r;
        if(mode in r)r[mode]=false;
        return r;
      };
      const r=await s.run();
      assert.equal(r.state,['forever','unapproved'].includes(mode)?'idle':'held',mode);
      assert.equal(s.waits.length,mode==='forever'?33:mode==='replayed'?2:1,mode);
      assert.equal(s.sent.length,0);
    }
  });
  test(profile+' withdrawal or unresolved work takes precedence over pause',async()=>{
    for(const key of ['authorized','exclusive','legacyClear','included','capacity','quota','supported','fallback']){
      const s=station(profile);
      s.approval.paused=true;s.approval[key]=key==='fallback';
      held(await s.run());
      assert.equal(s.sent.length,0);
    }
    for(const stage of ['claimed','intent','pickup']){
      const s=station(profile),advance=s.pool.ledger.advance;
      s.pool.ledger.advance=async(h,e)=>{
        const r=await advance(h,e);
        if(e.stage===stage)s.approval.paused=true;
        return r;
      };
      held(await s.run());
      assert.equal(s.sent.length,stage==='pickup'?1:0);
      assert.equal(s.pool.entries[0].stage,stage);
      const restarted=station(profile,s.pool,2);
      restarted.approval.paused=true;
      held(await restarted.run());assert.equal(restarted.sent.length,0);
    }
  });
  test(profile+' clean pause verifies current history and respects completed count',async()=>{
    const s=station(profile),advance=s.pool.ledger.advance;
    s.pool.ledger.advance=async(h,e)=>{
      const r=await advance(h,e);
      if(e.stage==='complete')s.approval.paused=true;
      return r;
    };
    assert.deepEqual(await s.run(),{state:'paused',completed:1});
    const t=station(profile);
    t.approval.paused=true;
    t.pool.ledger.read=async()=>({state:'held'});
    held(await t.run());
  });
}

for(const profile of profiles){
  test(profile+' a completed predecessor retains its receipts without pinning the next queue',async()=>{
    for(const mode of ['same','successor','unresolved','duplicate']){
      const first=station(profile);
      first.binding.limit=1;
      assert.equal((await first.run()).completed,1);
      const old=first.pool.entries[0];
      const next=station(profile,first.pool,2);
      if(mode!=='same')next.binding.queue=id('successor');
      if(mode==='unresolved')old.stage='intent';
      first.pool.append({...row(2,profile),queue:next.binding.queue,task:mode==='duplicate'?old.task:id('task2')});
      const outcome=await next.run();
      if(['duplicate','unresolved'].includes(mode)){
        held(outcome);assert.equal(next.sent.length,0);
      }else{
        assert.equal(outcome.completed,1,mode);assert.equal(next.sent[0].entry.id,id('id2'));
      }
    }
  });
  test(profile+' real ledger preserves historical operations across rollover',async()=>{
    const store=branch([row(1,profile)]),s=station(profile);
    s.binding.limit=1;
    assert.equal((await runLoop(store.bind(s.binding.owner),s.host)).completed,1);
    const fresh=station(profile,undefined,2);
    fresh.binding.queue=id('successor queue');
    store.append({...row(2,profile),queue:fresh.binding.queue});
    assert.equal((await runLoop(store.bind(fresh.binding.owner),fresh.host)).completed,1);
    assert.equal(fresh.sent.length,1);
    assert.equal(store.transitions.length,8);
  });
}

for(const profile of profiles){
  for(const stage of ['pickup','complete']){
    test(profile+' unrelated durable progress while observing '+stage+' advances only the CAS cursor',async()=>{
      const store=branch([row(1,profile)]),s=station(profile);
      s.binding.limit=1;
      const observe=s.host.observe;
      s.host.observe=async q=>{
        const proof=await observe(q);
        if(q.stage===stage){
          const other=station(profile,undefined,2);
          other.binding.lane='beta';other.binding.limit=1;
          store.append({...row(2,profile),lane:'beta',scope:id('unrelated-scope')});
          assert.equal((await runLoop(store.bind(other.binding.owner),other.host)).completed,1);
          assert.equal(other.sent.length,1);
        }
        return proof;
      };
      assert.deepEqual(await runLoop(store.bind(s.binding.owner),s.host),{state:'bounded',completed:1});
      assert.equal(s.sent.length,1);
      assert.deepEqual(s.proofs,['pickup','complete']);
      assert.equal(store.transitions.filter(x=>x==='complete').length,2);
    });
    test(profile+' post-observation refresh rejects affected lane drift at '+stage,async()=>{
      for(const field of ['task','owner','receipt','stage','same-lane','removed','expired','same-head','unrelated-owner']){
        const s=station(profile);
        const observe=s.host.observe,read=s.pool.ledger.read;
        let change=false;
        s.host.observe=async q=>{
          const p=await observe(q);
          if(q.stage===stage)change=true;
          return p;
        };
        s.pool.ledger.read=async()=>{
          const view=await read();
          if(!change)return view;
          if(field==='expired')return {state:'held'};
          view.revision++;
          if(field!=='same-head')view.head=oid(view.revision);
          if(field==='removed')view.entries.shift();
          if(field==='same-lane')view.entries.push(row(2,profile));
          if(field==='unrelated-owner')view.entries.push({...row(2,profile),lane:'beta',stage:'complete',
            owner:s.binding.owner,receipt:id('other-event')});
          if(['owner','task','receipt'].includes(field))view.entries[0][field]=id('disputed');
          if(field==='stage')view.entries[0].stage='complete';
          return view;
        };
        held(await s.run());
        assert.equal(s.sent.length,1,field);
        assert.equal(s.pool.calls.filter(x=>x===stage).length,0,field);
      }
    });
  }
}

for(const profile of profiles){
  for(const approved of [true,false]){
    test(profile+' work arriving during the quiet-round decision skips another wait, approved='+approved,async()=>{
      const s=station(profile,memory([]));
      s.binding.emptyLimit=1;s.binding.limit=1;
      s.host.extend=async q=>{
        s.pool.append(row(42,profile));
        return {...q,authenticated:true,approved};
      };
      assert.deepEqual(await s.run(),{state:'bounded',completed:1});
      assert.deepEqual(s.waits,[250]);
      assert.equal(s.sent.length,1);
    });
  }
}

for(const profile of profiles)test(profile+' storage refusal precedes the first ledger advance',async()=>{
  const x=station(profile);
  let attempts=0;
  x.host.storage=async q=>{
    attempts++;
    assert.equal(q.head,oid(1));
    assert.deepEqual(q.entry,{...row(1,profile),stage:'claimed',owner:x.binding.owner,receipt:q.entry.receipt});
    return false;
  };
  held(await x.run());
  assert.equal(attempts,1);
  assert.deepEqual(x.pool.calls,[]);
  assert.equal(x.sent.length,0);
});

for(const profile of profiles)test(profile+' storage managed mode requires its pinned admission port',async()=>{
  const x=station(profile);
  held(await runLoop(x.pool.ledger,x.host,true));
  assert.equal(x.pool.calls.length,0);
  assert.equal(x.sent.length,0);
});
