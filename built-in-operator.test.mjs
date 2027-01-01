import { allocation } from './storage.test.mjs';
// Verified fake consoles and authenticated branch doubles only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { embedded } from './operator.test.mjs';
import { bootstrap } from './operator.mjs';
import { openOperator } from './built-in-operator.mjs';

const sha=s=>createHash('sha256').update(s).digest('hex');
const digest=x=>sha(JSON.stringify(x));
const profiles=['claude-enterprise','opencode-go'];
import { syntheticApp } from './github-app.test.mjs';
async function provision(profile,cold=true){
  const x=await embedded(profile,cold),{s,p,proof}=x;
  const lane=s.lane;
  const {role,level,queue,policy,config,boot,generation,limit,emptyLimit,budget}=lane;
  const standing={profile,role,level,lane:lane.lane,queue,policy,config,boot,generation,limit,emptyLimit,budget,
    issued:99950,expires:109000,capability:'review',scope:sha('approved scope'),repository:42,capacity:1,cost:10};
  const assignments=s.history.map((entry,i)=>{
    const task={version:1,capability:'review',repository:42,issue:i+1,
      revision:sha('approved revision').slice(0,40),scope:standing.scope};
    Object.assign(entry,{scope:task.scope,task:digest(task)});
    return {entry:{...entry},repository:42,issue:i+1,revision:task.revision,capability:task.capability};
  });
  const preallocated=assignments.map(a=>a.entry);
  const register={version:1,assignments};
  let queries=0;
  const graphql=async(doc,vars)=>{
    if(!doc.startsWith('query AuthorityView('))return s.backend.graphql(doc,vars);
    const repo={id:lane.repositoryId,isPrivate:true};
    const ref=id=>({id,prefix:'refs/heads/',repository:repo,target:{oid:s.branches.get(id).head}});
    assert.equal(vars.ledger,lane.refId);
    assert.equal(vars.journal,lane.journalRefId);
    const data={ledger:ref(lane.refId),journal:ref(lane.journalRefId),
      rateLimit:{remaining:4500-++queries,cost:1,resetAt:'2027-01-01T10:00:00Z'}};
    if(vars.repo){
      assert.equal(vars.repo,lane.repositoryId);
      data.repo={...repo};
      for(const [key,name,id] of [['work','ledger.json',lane.refId],['tasks','assignments.json',lane.refId],
        ['log','authority.json',lane.journalRefId]]){
        if(!vars[key])continue;
        const b=s.branches.get(id);
        assert.equal(vars[key],b.head+':'+name);
        const content=key==='tasks'?register:b.body;
        data.repo[key]={isBinary:false,isTruncated:false,text:JSON.stringify(content)};
      }
    }
    return {data};
  };
  const installation=syntheticApp(lane.repositoryId,graphql);
  const manifest={version:1,profile,lanes:[{lane,standing}],github:installation.policy};
  const approved=digest(manifest);
  const receipts=new Map();
  const controller=new AbortController();
  const bindings=[],events=[];
  const station={
    requests:{limit:3000,writes:200,points:4000,floor:10,async reserve(){return true;}},
    policyPin:()=>approved,read:()=>JSON.stringify(manifest),verified:()=>true,
    async claim(lane,owner){
      bindings.push(owner);
      return {storage:allocation(preallocated,lane.approval).source,parent:proof,io:p.io,signal:controller.signal,exclusive:s.backend.exclusive,
        githubApp:installation.app,requestCurrent:()=>true,originalReceipt:p.permit.receipt,now:p.io.now,valid:()=>true,
        async status(){
          return {owner,approval:lane.approval,authenticated:true,exclusive:true,legacyFenced:true,
            historyVerified:true,approved:true,reviewed:true,supported:true,included:true,
            fallback:false,quota:true,capacity:true,paused:false,clear:true,goActive:0,predecessor:null};
        },
        async session(){
          if(cold)p.present();
          return {authenticated:true,owner,session:p.permit.session,receipt:p.permit.receipt,
            config:p.lane.config,boot:p.permit.boot,channel:lane.channel,selector:lane.selector,native:s.native};
        },
        async correlation(q,observed){
          if(profile===profiles[1]){
            assert.equal(observed.execution.binding,q.binding);
            assert.equal(observed.messages.status,200);
          }
          return {owner,session:p.permit.session,client:lane.config,operation:q.entry.operation,task:q.entry.task,
            binding:q.binding,previous:q.previous,stage:q.stage,message:digest(['native',q.binding]),
            authenticated:true,independent:true};
        },
        async receipt(q,observed){
          events.push(q.stage);
          if(profile===profiles[1]){
            assert.equal(observed.execution.binding,q.binding);
            assert.equal(observed.messages.status,200);
          }
          const fact={stage:q.stage,binding:q.binding,previous:q.previous,authenticated:true,durable:true,
            independent:true,receipt:digest(['receipt',q]),result:q.stage==='complete'?digest(['result',q]):null};
          receipts.set(q.binding+q.stage,digest({query:q,proof:fact}));
          return fact;
        },
        observation:q=>receipts.get(q.binding+q.stage),
        async quiet(){return false;},async extend(){return false;}
      };
    }
  };
  return {...x,installation,manifest,station,bindings,events,register,controller,receipts,
    run:()=>bootstrap([profile],station)};
}
for(const profile of profiles){
  for(const cold of [true,false])test(profile+' built-in original profile to two durable results, cold='+cold,async()=>{
    const x=await provision(profile,cold);
    const out=await x.run();
    assert.equal(out.state,'bounded');
    assert.equal(out.lanes[0].completed,2);
    assert.deepEqual(x.events,['pickup','complete','pickup','complete']);
    assert.equal(x.bindings.length,1);
    assert.equal(x.p.calls.length,1);
    const log=x.s.branches.get(x.s.lane.journalRefId).body.events;
    assert.equal(log.filter(v=>v.kind==='attach').length,1);
    assert.equal(log.filter(v=>v.kind==='consume').length,2);
    assert.equal(log.filter(v=>v.kind==='record').length,4);
    assert.equal(x.s.transfers.filter(f=>f.method!=='GET').length,2);
  });
  test(profile+' wrong standing rule, lost custody or replaced request cannot deliver',async()=>{
    for(const mode of ['role','scope','capture','expiry','digest','client','wrong','busy']){
      const x=await provision(profile);
      if(mode==='role')x.manifest.lanes[0].standing.role='other';
      if(mode==='scope')x.register.assignments[0].entry.scope=sha('other');
      if(mode==='capture')x.station.verified=()=>false;
      if(mode==='expiry')x.p.io.now=()=>109000;
      if(mode==='digest')x.station.policyPin=()=>sha('replacement');
      if(mode==='client')x.s.native.session=sha('different');
      if(mode==='wrong')x.register.assignments[0].issue++;
      if(mode==='busy')x.controller.abort();
      assert.equal((await x.run()).state,'held',mode);
      assert.equal(x.s.transfers.length,0);
    }
  });
  test(profile+' missing independent observation leaves the original consumed and never refills',async()=>{
    const x=await provision(profile);
    const claim=x.station.claim;
    x.station.claim=async(...args)=>({...await claim(...args),observation:()=>null});
    assert.equal((await x.run()).state,'held');
    assert.equal(x.s.transfers.filter(f=>f.method!=='GET').length,1);
    assert.equal(x.s.history.at(-1).stage,'intent');
  });
}
test('bootstrap refuses extra arguments, unsupported profiles and missing verified access',async()=>{
  for(const args of [[],['other'],[profiles[0],'command']])assert.equal((await bootstrap(args,{})).state,'held');
  await assert.rejects(openOperator(profiles[0],null));
});

import { localStation } from './built-in-operator.mjs';
function machine(x){
  const profile=x.s.lane.profile;
  const dir=x.p.state.slice(0,-5);
  const bytes=JSON.stringify(x.manifest);
  x.p.put(dir+profile+'.operator',bytes);
  x.p.put(dir+profile+'.operator.sha256',sha(bytes));
  const attempts=[],discoveries=[];
  const verified={
    requests:x.station.requests,fs:x.p.fs,now:x.p.io.now,platform:'win32',
    accepts:(p,h)=>p===profile&&h===sha(bytes),
    async enroll(lane,owner,challenge){
      attempts.push(challenge);
      const d=await x.station.claim(lane,owner);
      const a={version:1,profile,lane:lane.lane,approval:lane.approval,owner,challenge,
        parent:d.parent,issued:99999,expires:109000};
      x.p.put(dir+lane.lane+'.witness',JSON.stringify(a));
      const original=d.session;
      return {...d,attested:proof=>JSON.stringify(a)===JSON.stringify(proof),
        Service:{async discover(){discoveries.push(challenge);return {known:true};}},
        verifyService:v=>v.known===true,
        async session(q){
          const observed=await original(q);
          return {...observed,challenge};
        }};
    }
  };
  return {verified,attempts,discoveries,dir,run:()=>bootstrap([profile],localStation(profile,verified))};
}
for(const profile of profiles){
  for(const cold of [true,false]){
    test(profile+' local protected roster and enrollment through task refill, cold='+cold,async()=>{
      const x=await provision(profile,cold),m=machine(x);
      assert.equal((await m.run()).state,'bounded');
      assert.equal(m.attempts.length,1);
      assert.match(m.attempts[0],/^[a-f0-9]{64}$/);
      assert.equal(m.discoveries.length,profile===profiles[1]?1:0);
      assert.deepEqual(x.events,['pickup','complete','pickup','complete']);
      for(const [i,t] of x.s.transfers.filter(f=>f.method!=='GET').entries()){
        const raw=t.text??t.params.content;
        assert.equal(sha(raw),x.register.assignments[i].entry.task);
      }
    });
  }
  for(const mode of ['untrusted','replaced','link','witness','differentSession','missing']){
    test(profile+' local binding blocks '+mode,async()=>{
      const x=await provision(profile),m=machine(x),v=m.verified;
      const enroll=v.enroll;
      if(mode==='missing')delete v.enroll;
      if(mode==='untrusted')v.accepts=()=>false;
      if(mode==='link')x.p.lookup(m.dir+profile+'.operator').link=true;
      v.enroll=mode==='missing'?undefined:async(...a)=>{
        const d=await enroll(...a);
        if(mode==='replaced')x.p.put(m.dir+profile+'.operator',JSON.stringify(x.manifest));
        if(mode==='witness')d.attested=()=>false;
        if(mode==='differentSession'){
          const original=d.session;
          d.session=async q=>({...await original(q),challenge:sha('different')});
        }
        return d;
      };
      assert.equal((await m.run()).state,'held');
      assert.equal(x.s.transfers.length,0);
      if(mode!=='differentSession')assert.equal(x.p.calls.length,0);
    });
  }
}

for(const profile of profiles){
  for(const mode of ['session','operation','task','message','stage','previous','owner','client']){
    test(profile+' original native correlation rejects '+mode+' without resend',async()=>{
      const x=await provision(profile);
      const old=x.station.claim;
      x.station.claim=async(...args)=>{
        const d=await old(...args),original=d.correlation;
        d.correlation=async(q,observed)=>{
          const a=await original(q,observed);
          if(mode==='message'){
            if(q.stage==='complete')a.message=sha('different message');
          }else if(mode==='stage')a.stage='complete';
          else a[mode]=sha('same title different identity');
          return a;
        };
        return d;
      };
      assert.equal((await x.run()).state,'held');
      assert.equal(x.s.transfers.filter(f=>f.method!=='GET').length,1);
      assert.equal(x.s.history.at(-1).stage,mode==='message'?'pickup':'intent');
    });
  }
  test(profile+' a native message cannot serve two different assignments',async()=>{
    const x=await provision(profile);
    const old=x.station.claim;
    x.station.claim=async(...args)=>{
      const d=await old(...args),original=d.correlation;
      d.correlation=async(...a)=>({...await original(...a),message:sha('replayed')});
      return d;
    };
    assert.equal((await x.run()).state,'held');
    assert.equal(x.s.history.at(-1).stage,'intent');
    assert.equal(x.s.history.filter(e=>e.stage==='complete').length,1);
  });
}

for(const profile of profiles){
  for(const mode of ['quota','denied','missing','idle-wake']){
    test(profile+' original request budget '+mode,async()=>{
      const x=await provision(profile);
      let tickets=0;
      if(mode==='missing')delete x.station.requests;
      else x.station.requests.reserve=async ticket=>{
        tickets++;
        assert.ok(Number.isSafeInteger(ticket.weight));
        return mode!=='denied';
      };
      if(mode==='idle-wake'){
        const original=x.station.claim;
        const batch=x.s.history.splice(0),table=x.register.assignments.splice(0);
        let t=100000;
        x.p.io.now=()=>t;
        x.p.io.uptime=()=>(t-10000)/1000;
        x.station.claim=async(...args)=>{
          const d=await original(...args);
          return {...d,quiet:async q=>{
            t+=q.ms;
            const b=x.s.branches.get(x.s.lane.refId);
            x.s.history.push(...batch);x.register.assignments.push(...table);
            b.body.revision++;b.head=digest(b.body).slice(0,40);
            return true;
          }};
        };
      }
      const result=await x.run();
      const ok=mode==='quota'||mode==='idle-wake';
      assert.equal(result.state,ok?'bounded':'held');
      assert.equal(x.s.transfers.filter(f=>f.method!=='GET').length,ok?2:0);
      if(mode!=='missing')assert.ok(tickets>0);
      if(mode==='denied')assert.equal(tickets,1);
    });
  }
}

import { startHost, workerPull } from './operator.mjs';
for(const profile of profiles){
  test(profile+' enrolled host selects the pinned roster for cold opening',async()=>{
    const x=await provision(profile),m=machine(x);
    assert.equal((await startHost(profile,m.verified)).state,'bounded');
    assert.equal(m.attempts.length,1);
    assert.equal(x.events.length,4);
  });
  for(const mode of ['approved','extra','session','claim','profile','cold','denied','revoked','repeat']){
    test(profile+' bound worker pull '+mode,async()=>{
      const x=await provision(profile,mode==='cold'),m=machine(x);
      const {lane,session,approval}=x.s.lane;
      const request={profile,lane,session,approval,request:sha('pull'+profile+mode)};
      if(mode==='extra')request.task='untrusted';
      if(mode==='session')request.session=sha('swapped');
      if(mode==='claim')request.approval=sha('other');
      if(mode==='profile')request.profile=profiles.find(p=>p!==profile);
      let valid=mode!=='denied';
      m.verified.verifyPull=()=>valid;
      const old=m.verified.enroll;
      m.verified.enroll=async(...args)=>{
        const d=await old(...args);
        if(mode==='revoked')valid=false;
        return d;
      };
      const pull=()=>workerPull(profile,m.verified,request);
      const ok=mode==='approved'||mode==='repeat';
      assert.equal((await pull()).state,ok?'bounded':'held');
      if(mode==='repeat')assert.equal((await pull()).state,'held');
      assert.equal(m.attempts.length,ok||mode==='revoked'?1:0);
      assert.equal(x.events.length,ok?4:0);
    });
  }
}

for(const profile of profiles){
  test(profile+' original console capability cannot be wrapped into a second owner',async()=>{
    const x=await provision(profile);
    await openOperator(profile,x.station);
    await assert.rejects(openOperator(profile,x.station));
    assert.equal(x.p.calls.length,0);
  });
  test(profile+' revoked runtime after enrollment cannot reach a claim',async()=>{
    const x=await provision(profile),m=machine(x);
    const enroll=m.verified.enroll;
    m.verified.enroll=async(...args)=>{
      const d=await enroll(...args);
      m.verified.accepts=()=>false;
      return d;
    };
    assert.equal((await m.run()).state,'held');
    assert.equal(x.p.calls.length,0);
    assert.equal(x.s.transfers.length,0);
  });
}

for(const profile of profiles){
  for(const phase of ['consume','resolve']){
    test(profile+' original session busy during '+phase+' prevents submission',async()=>{
      const x=await embedded(profile);
      const o=phase==='consume'?x.s.authority:x.s.host;
      const before=o[phase];
      o[phase]=async(...args)=>{
        const value=await before(...args);
        x.p.permit.idle=false;x.p.writePermit();
        return value;
      };
      assert.equal((await x.start()).state,'held');
      assert.equal(x.s.transfers.length,0);
      assert.equal(x.s.history.at(-1).stage,'intent');
      assert.equal((await x.start()).state,'held');
      assert.equal(x.s.transfers.length,0);
    });
  }
  test(profile+' quiet original handover retains the startup receipt and historical cost',async()=>{
    const x=await provision(profile,false),{p,s,manifest,station,proof}=x;
    const second=s.history.pop(),row=x.register.assignments.pop();
    const root=p.state.slice(0,-5),name=root+'alpha.delivery';
    const original=p.permit.receipt,session=p.permit.session,policy=p.permit.policy;
    const claim=station.claim;
    let now=100000;
    p.io.now=()=>now;p.io.uptime=()=>(now-p.permit.bootStart)/1000;
    station.claim=async(...args)=>({...await claim(...args),quiet:async q=>{now+=q.ms;return true;}});
    assert.deepEqual((await x.run()).lanes,[{lane:'alpha',state:'idle',completed:1}]);
    const prior=x.bindings[0];
    const file=JSON.parse(p.lookup(name).data);
    file.issued=100100;file.watcherGeneration=p.roster.generation+1;
    p.put(name,JSON.stringify(file));
    manifest.lanes[0].standing.generation=s.lane.generation=file.watcherGeneration;
    s.lane.approval=proof.approval=digest(file);
    proof.incarnation=sha('successor process');
    station.policyPin=()=>digest(manifest);
    const graph=s.branches.get(s.lane.refId);
    s.history.push(second);x.register.assignments.push(row);graph.body.revision++;graph.head=digest(graph.body).slice(0,40);
    station.claim=async(...args)=>{
      const d=await claim(...args),status=d.status;
      return {...d,io:{...p.io},quiet:async q=>{now+=q.ms;return true;},
        status:async q=>({...await status(q),predecessor:prior})};
    };
    const next=await x.run();
    assert.equal(next.lanes?.[0]?.completed,1);
    const events=s.branches.get(s.lane.journalRefId).body.events;
    assert.deepEqual(events.filter(e=>e.kind==='attach').map(e=>[e.session,e.data.receipt]),
      [[session,original],[session,original]]);
    assert.equal(events.filter(e=>e.kind==='reserve'&&e.data.entry.stage==='claimed')
      .reduce((n,e)=>n+e.data.cost,0),20);
    assert.equal(p.permit.policy,policy);
    assert.equal(p.calls.length,1);
    assert.equal(x.s.history.filter(e=>e.stage==='complete').length,2);
    assert.equal((await x.run()).state,'held');
    assert.equal(p.calls.length,1);
  });
}

export { provision };

for(const profile of profiles){
  for(const key of ['session','receipt','observation','correlation','signal',...(profile===profiles[1]?['Service']:[])]){
    test(profile+' original enrollment requires '+key+' throughout',async()=>{
      const x=await provision(profile),m=machine(x),old=m.verified.enroll;
      m.verified.enroll=async(...args)=>{
        const d=await old(...args),status=d.status;
        if(key==='signal'){
          d.status=async q=>{
            if(q.action==='resolve')d.signal=AbortSignal.abort();
            return status(q);
          };
        }else delete d[key];
        return d;
      };
      assert.equal((await m.run()).state,'held');
      assert.equal(x.s.transfers.length,0);
      if(key!=='signal')assert.equal(x.p.calls.length,0);
    });
  }
  for(const mode of ['live','late','lineage','replaced']){
    test(profile+' independent enrollment successor '+mode,async()=>{
      const x=await provision(profile),m=machine(x),original=m.verified.enroll;
      let clock=100000;
      m.verified.now=()=>clock;
      m.verified.enroll=async(...args)=>{
        const d=await original(...args),receipt=d.receipt,name=m.dir+'alpha.witness';
        const raw=x.p.lookup(name).data.toString(),a=JSON.parse(raw);
        let successor=null;
        d.attested=w=>JSON.stringify(w)===raw||JSON.stringify(w)===successor;
        d.receipt=async(...input)=>{
          if(!successor){
            clock=mode==='late'?109000:108000;
            successor=JSON.stringify({...a,issued:107000,expires:130000,previous:mode==='lineage'?sha('wrong'):sha(raw),
              sequence:1,session:x.p.permit.session,receipt:x.p.permit.receipt});
            x.p.put(name+'.1',successor);
          }else{
            clock=112000;
            if(mode==='replaced')x.p.put(name+'.1',successor);
          }
          return receipt(...input);
        };
        return d;
      };
      assert.equal((await m.run()).state,mode==='live'?'bounded':'held');
      assert.equal(x.s.transfers.filter(f=>f.method!=='GET').length,mode==='live'?2:1);
    });
  }
}

for(const profile of profiles)for(const after of ['attach','reserve']){
  test(profile+' storage rechecked after pacing before '+after+' successor write',async()=>{
    const f=await provision(profile,false);
    const x=allocation(f.s.history,f.s.lane.approval);
    const claim=f.station.claim;
    f.station.claim=async(...args)=>({...await claim(...args),storage:x.source});
    let observed=false;
    const events=()=>f.s.branches.get(f.s.lane.journalRefId).body.events;
    f.station.requests.reserve=async t=>{
      if(t.write && events().at(-1)?.kind===after){
        observed=true;x.free.X=0n;
      }
      return true;
    };
    assert.equal((await f.run()).state,'held');
    assert.ok(observed);
    assert.equal(events().at(-1).kind,after);
    assert.ok(f.s.history.every(e=>e.stage==='ready'));
    assert.equal(f.s.transfers.length,0);
  });
}

for(const profile of profiles){
  for(const phase of ['missing','broader','wrong-installation','wrong-repository','withdrawn','swapped','clock','claim-lost','lost-intent','guard']){
    test(profile+' App built-in '+phase,async()=>{
      const x=await provision(profile);
      const {facts,app,calls,transport}=x.installation;
      const claim=x.station.claim;
      let fallback=0;
      if(phase==='missing')x.station.claim=async(...args)=>({...await claim(...args),
        githubApp:undefined,graphql:()=>{fallback++;throw Error();}});
      if(phase==='broader')facts.permissions.actions='read';
      if(phase==='wrong-installation')facts.installationId++;
      if(phase==='wrong-repository')facts.repositoryId='OtherRepository';
      const original=app.commit;
      app.commit=(body,guard)=>{
        if(body.branch.id===x.s.lane.refId){
          if(phase==='guard')facts.active=false;
          if(phase==='clock')facts.expires=x.p.io.now();
        }
        return original(body,guard);
      };
      const send=transport.send;
      transport.send=async(...args)=>{
        const value=await send(...args);
        const stage=x.s.history.at(-1).stage;
        if(stage==='claimed'){
          if(phase==='withdrawn')facts.active=false;
          if(phase==='swapped')app.view=()=>assert.fail();
          if(phase==='claim-lost')throw Error('uncertain');
        }
        if(stage==='intent'&&phase==='lost-intent')throw Error('uncertain');
        return value;
      };
      const result=await x.run();
      assert.equal(result.state,'held');
      assert.equal(fallback,0);
      assert.equal(x.s.transfers.length,0);
      if(['missing','broader','wrong-installation','wrong-repository'].includes(phase)){
        assert.equal(x.p.calls.length,0);assert.deepEqual(calls,[]);
      }
      const expected=['withdrawn','swapped','claim-lost'].includes(phase)?'claimed':phase==='lost-intent'?'intent':'ready';
      assert.equal(x.s.history.at(-1).stage,expected);
    });
  }
}

for(const profile of profiles){
  for(const phase of ['reserve','claimed','complete']){
    test(profile+' App replacement reconciles original '+phase+' without a second write',async()=>{
      const x=await provision(profile,false),{s,station,installation}=x;
      const {transport,calls}=installation;
      const send=transport.send;
      let lost=false;
      const journal=()=>s.branches.get(s.lane.journalRefId).body.events;
      transport.send=async(...args)=>{
        const value=await send(...args);
        if(!lost && (phase==='reserve'?journal().at(-1)?.kind==='reserve':s.history.at(-1).stage===phase)){
          lost=true;
          throw Error('uncertain response');
        }
        return value;
      };
      assert.equal((await x.run()).state,'held');
      assert.ok(lost);
      const original=s.history[0].operation;
      const before=digest([s.history,journal()]);
      const index=calls.length;
      const old=station.claim;
      station.claim=async(...a)=>{
        const device=await old(...a);
        return {...device,io:{...device.io},githubApp:{...device.githubApp}};
      };
      const replacement=await openOperator(profile,station);
      const host=replacement.ports.get(s.lane.lane).host;
      const report=await host.reconcile(original);
      assert.equal(report.state,'ok');
      assert.deepEqual(report.entry,s.history.filter(e=>e.operation===original).at(-1));
      assert.ok(calls.length>index&&calls.slice(index).every(k=>k==='view'));
      assert.equal(digest([s.history,journal()]),before);
      assert.equal(s.transfers.filter(f=>f.method!=='GET').length,phase==='complete'?1:0);
    });
  }
}
