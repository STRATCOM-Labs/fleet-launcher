import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { openIssueDesk } from './operator-issues.mjs';
import { provision } from './built-in-operator.test.mjs';

const digest=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const profiles=['claude-enterprise','opencode-go'];
const manager=digest('manager'),coordinator=digest('coordinator'),approver=digest('review');
const project=digest('project'),other=digest('other project');
const principal=id=>({id,role:id===manager?'manager':'coordinator',delegatedBy:id===manager?null:manager,
  limit:id===manager?3:1,maxPriority:id===manager?3:2,projects:id===manager?[project,other]:[project]});

async function fixture(profile,actor=manager,shared=new Set(),alter=()=>{}){
  const x=await provision(profile,false),{station,manifest}=x;
  const {lane,standing}=manifest.lanes[0];
  const {queue,scope}=standing;
  standing.repository=manifest.github.repositoryNumber;standing.capacity=3;
  alter(lane,standing);
  const root=digest(manifest);
  station.policyPin=()=>root;
  const pin={...manifest.github,incarnation:digest('issues only')};
  const policy={operator:root,github:pin,queue,scope,capacity:3,approver,submitters:[principal(manager),principal(coordinator)]};
  const facts={...pin,issued:99900,expires:108000,authenticated:true,active:true,private:true,
    operatorOnly:true,repositoryCount:1,permissions:{metadata:'read',issues:'write'}};
  const user={actor,role:principal(actor).role,authenticated:true,trusted:true,incarnation:digest(['operator',actor])};
  const submit={revision:1,operation:digest('proposal'),project,scope,priority:2,title:'Example request',body:'Review the approved change.'};
  const track={revision:1,operation:digest('status'),project,scope,number:8};
  const correct={...track,revision:2,operation:digest('correction'),priority:2,body:'Clarify the acceptance criteria.'};
  const issue={repositoryId:lane.repositoryId,number:8,id:'IssueExample',content:digest([submit.title,submit.body])};
  const original={...issue,queue,scope,project,origin:submit.operation,revision:1,writer:digest('author'),
    reviewer:digest('adviser'),state:'changes-requested',receipt:digest('outcome')};
  const writes=[],records=[],reads=[],debits=[],changes={};
  let t=100000;
  const approval=digest(policy);
  const initially=new Map();
  const access={
    policy:JSON.stringify(policy),verified:(p,h)=>p===root&&h===approval,
    principal:()=>user,inspect:()=>facts,now:()=>t,
    async reserve(q){
      if(shared.has(q.operation)||shared.has(q.reservation)||(q.correction&&shared.has(q.correction)))return null;
      if(q.correction)shared.add(q.correction);
      shared.add(q.reservation);
      shared.add(q.operation);
      const grant={reservation:q.reservation,ticket:digest(['exclusive',q.operation]),binding:digest(q),approver,authenticated:true,
        approved:true,cleared:true,exclusive:true,budget:true,quota:true,included:true,legacyClear:true,
        active:0,assigned:0,priority:q.priority,expires:106000,original:q.kind==='submit'?null:original,...(q.correction?{correction:q.correction,
          lineage:digest(['outcome/v1',q.correction,original.id,original.origin,original.receipt,original.revision])}:{}),...changes};
      initially.set(grant.ticket,digest(grant));
      return grant;
    },
    current:(ticket,h)=>initially.get(ticket)===h,
    async record(result){records.push(result);return true;},
    async create(q,guard){assert.equal(guard(),true);writes.push(q);return issue;},
    async read(q,guard){assert.equal(guard(),true);reads.push(q);return issue;},
    async comment(q,guard){
      assert.equal(guard(),true);writes.push(q);
      return {repositoryId:lane.repositoryId,number:8,issue:issue.id,id:'CommentExample',content:digest(q.body)};
    }
  };
  station.requests.reserve=async q=>{debits.push(q);return true;};
  station.issues=access;
  return {x,access,policy,user,submit,track,correct,issue,original,writes,reads,records,debits,facts,changes,
    open:()=>openIssueDesk(profile,station),time:n=>t=n};
}

for(const profile of profiles){
  for(const actor of [manager,coordinator]){
    test(profile+' Issues approved '+principal(actor).role+' submits, tracks and coordinates a correction',async()=>{
      const f=await fixture(profile,actor),api=await f.open();
      const p=await api.submit(f.submit);
      assert.equal(p.state,'submitted');
      assert.equal(p.number,8);
      const report=await api.track(f.track);
      assert.equal(report.state,'changes-requested');
      assert.equal(report.receipt,f.original.receipt);
      assert.equal((await api.correct(f.correct)).state,'commented');
      assert.deepEqual(f.debits.map(x=>x.write),[true,false,false,true]);
      assert.equal(f.writes.length,2);
      assert.equal(f.records.length,2);
      assert.equal(f.records[1].original.writer,f.original.writer);
      assert.equal(f.records[1].original.reviewer,f.original.reviewer);
      assert.ok(Object.isFrozen(f.records[1])&&Object.isFrozen(report));
      assert.equal(JSON.stringify([p,report,f.records]).includes(f.submit.body),false);
      assert.equal(f.x.bindings.length,0);
      assert.deepEqual(f.x.installation.calls,[]);
      assert.ok(f.x.s.history.every(e=>e.stage==='ready'));
    });
  }
  for(const kind of ['actor','role','delegation','trust','profile','repo','private','permission','ledger','changed',
    'priority','limit','full','budget','queue','scope','clearance','approver','self','broader','invalid',
    'operation','ambiguous','quota','expired','withdrawn','new-user','extra','getter','accessor','legacy']){
    test(profile+' Issues refuses '+kind,async()=>{
      const f=await fixture(profile,coordinator),{access,user,changes,facts,submit}=f;
      if(kind==='actor')user.actor=digest('other');
      if(kind==='role')user.role='manager';
      if(kind==='delegation')submit.project=other;
      if(kind==='trust')user.trusted=false;
      if(kind==='profile')access.verified=()=>false;
      if(kind==='repo')facts.repositoryNumber++;
      if(kind==='private')facts.private=false;
      if(kind==='permission')facts.permissions.issues='read';
      if(kind==='ledger')facts.permissions.contents='write';
      if(kind==='broader')facts.permissions.administration='read';
      if(kind==='priority')submit.priority=3;
      if(kind==='limit')changes.assigned=1,changes.active=1;
      if(kind==='full')changes.active=3;
      if(kind==='budget')changes.budget=false;
      if(kind==='queue')submit.queue=digest('other');
      if(kind==='scope')submit.scope=digest('other');
      if(kind==='clearance')changes.cleared=false;
      if(kind==='approver')changes.approver=digest('other');
      if(kind==='self')changes.approver=coordinator;
      if(kind==='operation')changes.binding=digest('substitution');
      if(kind==='ambiguous')changes.exclusive=false;
      if(kind==='invalid')submit.priority=0;
      if(kind==='extra')submit.role='manager';
      if(kind==='legacy')changes.legacyClear=false;
      let touched=false;
      if(kind==='accessor')Object.defineProperty(submit,'body',{get(){touched=true;return 'new';}});
      if(kind==='getter')Object.defineProperty(facts,'private',{get(){touched=true;return true;}});
      f.x.station.requests.reserve=async()=>{
        if(kind==='expired')f.time(106000);
        if(kind==='withdrawn')access.current=()=>false;
        if(kind==='new-user')user.actor=manager;
        if(kind==='changed')facts.installationId++;
        return kind!=='quota';
      };
      const api=await f.open();
      assert.equal((await api.submit(submit)).state,'held');
      assert.equal(touched,false);
      assert.deepEqual(f.writes,[]);
      assert.deepEqual(f.x.installation.calls,[]);
    });
  }
  for(const kind of ['other-project','other-queue','other-issue','other-author','not-requested','different-proof','edited','lost']){
    test(profile+' Issues correction rejects '+kind,async()=>{
      const f=await fixture(profile),{original}=f;
      if(kind==='other-project')original.project=other;
      if(kind==='other-queue')original.queue=digest('unrelated');
      if(kind==='other-issue')original.number=9;
      if(kind==='other-author')original.writer=approver;
      if(kind==='not-requested')original.state='complete';
      if(kind==='different-proof')original.receipt='0'.repeat(64);
      if(kind==='edited')f.issue.content=digest('issue text cannot grant approval');
      if(kind==='lost')f.access.read=async()=>{throw Error();};
      const api=await f.open();
      assert.equal((await api.correct(f.correct)).state,'held');
      assert.deepEqual(f.writes,[]);
    });
  }
  test(profile+' Issues shared durable authority admits one operation across two principals',async()=>{
    const seen=new Set(),a=await fixture(profile,manager,seen),b=await fixture(profile,coordinator,seen);
    const [x,y]=await Promise.all([a.open(),b.open()]);
    const r=await Promise.all([x.submit(a.submit),y.submit(b.submit)]);
    assert.deepEqual(r.map(e=>e.state).sort(),['held','submitted']);
    assert.equal(a.writes.length+b.writes.length,1);
  });
  for(const kind of ['late','unknown','unrecorded','replaced']){
    test(profile+' Issues holds '+kind+' without replay across replacement',async()=>{
      const seen=new Set(),f=await fixture(profile,manager,seen),create=f.access.create;
      f.access.create=async(...args)=>{
        const value=await create(...args);
        if(kind==='late')f.time(106000);
        if(kind==='unknown')throw Error('uncertain');
        if(kind==='replaced')return {...value,content:digest('changed')};
        return value;
      };
      if(kind==='unrecorded')f.access.record=async()=>false;
      const api=await f.open();
      assert.equal((await api.submit(f.submit)).state,'held');
      assert.equal((await api.submit(f.submit)).state,'held');
      const replacement=await fixture(profile,manager,seen);
      assert.equal((await (await replacement.open()).submit(f.submit)).state,'held');
      assert.equal(f.writes.length,1);
      assert.deepEqual(replacement.writes,[]);
    });
  }
}

for(const profile of profiles){
  test(profile+' Issues single submitter revision fence ignores changed operation and project',async()=>{
    const set=new Set(),a=await fixture(profile,manager,set),b=await fixture(profile,manager,set);
    const [x,y]=await Promise.all([a.open(),b.open()]);
    const result=await Promise.all([x.submit(a.submit),y.submit({...b.submit,project:other,operation:digest('distinct')})]);
    assert.deepEqual(result.map(r=>r.state).sort(),['held','submitted']);
    assert.equal(a.writes.length+b.writes.length,1);
    const c=await fixture(profile,manager,set);
    assert.equal((await (await c.open()).submit({...c.submit,operation:digest('again')})).state,'held');
    assert.deepEqual(c.writes,[]);
  });
  for(const kind of ['manager','coordinator','delegation','priority','revoked','revision','grant','subject']){
    test(profile+' Issues independent reviewer or authority rejects '+kind,async()=>{
      const f=await fixture(profile,coordinator);
      if(kind==='manager')f.policy.approver=manager;
      if(kind==='coordinator')f.policy.approver=coordinator;
      if(kind==='delegation')f.policy.submitters[1].delegatedBy=coordinator;
      if(kind==='priority')f.policy.submitters[0].maxPriority=1;
      if(kind==='revoked')f.access.current=()=>false;
      if(kind==='revision')f.correct.revision=1;
      if(kind==='grant')f.changes.reservation=digest('other revision');
      if(kind==='subject')f.correct.number++;
      f.access.policy=JSON.stringify(f.policy);
      f.access.verified=()=>true;
      assert.equal((await (await f.open()).correct(f.correct)).state,'held');
      assert.deepEqual(f.writes,[]);
    });
  }
}

for(const profile of profiles){
  for(const [kind,method] of [['submit','create'],['track','read'],['correct','comment']]){
    for(const mode of ['remove','replace','clock','ambient','meter','permissions']){
      test(profile+' final Issues guard '+method+' '+mode,async()=>{
        const f=await fixture(profile),{access,x}=f,call=access[method];
        let reached=false;
        access[method]=async(data,guard)=>{
          reached=true;
          if(mode==='remove')delete x.station.issues;
          if(mode==='replace')x.station.issues={...access};
          if(mode==='clock'){const now=access.now;access.now=()=>now();}
          if(mode==='ambient')x.station.graphql=()=>assert.fail();
          if(mode==='meter')x.station.requests.reserve=()=>true;
          if(mode==='permissions')f.facts.permissions.contents='read';
          return call(data,guard);
        };
        const api=await f.open();
        assert.equal((await api[kind](f[kind])).state,'held');
        assert.ok(reached);
        assert.equal(f.writes.length,0);
        if(method==='read')assert.equal(f.reads.length,0);
        assert.equal(f.records.length,0);
      });
    }
  }
}

for(const profile of profiles){
  test(profile+' Issues brief grants no approval or dispatch and cannot promote a coordinator',async()=>{
    const f=await fixture(profile,coordinator);
    const desk=await f.open(),b=desk.brief();
    assert.deepEqual(b,{role:'coordinator',queue:f.policy.queue,scope:f.policy.scope,projects:[project],
      maxPriority:2,limit:1,approval:false,dispatch:false});
    assert.ok(Object.isFrozen(b)&&Object.isFrozen(b.projects));
    f.user.role='manager';
    assert.equal(desk.brief().state,'held');
    assert.deepEqual(f.writes,[]);
  });
  test(profile+' Issues shared operator refuses duplicate revision even if the same client is reopened',async()=>{
    const f=await fixture(profile);
    let grants=0;
    const reserve=f.access.reserve;
    f.access.reserve=q=>{grants++;return reserve(q);};
    const [a,b]=await Promise.all([f.open(),f.open()]);
    const results=await Promise.all([a.submit(f.submit),b.submit({...f.submit,operation:digest('replacement')})]);
    assert.deepEqual(results.map(r=>r.state).sort(),['held','submitted']);
    assert.equal(grants,1);
    assert.equal(f.writes.length,1);
  });
}

for(const profile of profiles){
  for(const [label,alter] of [
    ['lane',(l,s)=>s.lane='different-lane'],
    ['role',(l,s)=>s.role='different-role'],
    ['budget',(l,s)=>l.budget=s.budget=0],
    ['cost',(l,s)=>s.cost=l.budget+1],
    ['capability',(l,s)=>s.capability='admin'],
    ['channel',(l,s)=>l.channel='unknown']
  ]){
    test(profile+' Issues standing mismatch '+label,async()=>{
      const seen=new Set(),f=await fixture(profile,manager,seen,alter);
      assert.equal((await (await f.open()).submit(f.submit)).state,'held');
      assert.equal(seen.size,0);
      assert.deepEqual([f.debits,f.writes],[[],[]]);
    });
  }
  for(const lost of [false,true]){
    test(profile+' Issues original revision exclusion across principals, lost='+lost,async()=>{
      const seen=new Set(),a=await fixture(profile,manager,seen),b=await fixture(profile,coordinator,seen);
      const comment=a.access.comment;
      if(lost)a.access.comment=async(...args)=>{await comment(...args);throw Error('uncertain');};
      const [x,y]=await Promise.all([a.open(),b.open()]);
      const changed={...b.correct,operation:digest('distinct operation'),body:'Different suggestion.'};
      const results=lost?[await x.correct(a.correct),await y.correct(changed)]:
        await Promise.all([x.correct(a.correct),y.correct(changed)]);
      assert.equal(a.writes.length+b.writes.length,1);
      assert.equal(a.reads.length+b.reads.length,1);
      assert.deepEqual(results.map(r=>r.state).sort(),lost?['held','held']:['commented','held']);
      const c=await fixture(profile,coordinator,seen);
      assert.equal((await (await c.open()).correct({...changed,operation:digest('replacement')})).state,'held');
      assert.equal(c.reads.length+c.writes.length,0);
      assert.ok(seen.has(digest(['correction/v1',a.issue.repositoryId,a.issue.number,a.correct.revision])));
    });
  }
  for(const key of ['lineage','correction']){
    test(profile+' Issues original revision refuses substituted '+key,async()=>{
      const f=await fixture(profile);
      f.changes[key]=digest('wrong');
      assert.equal((await (await f.open()).correct(f.correct)).state,'held');
      assert.equal(f.writes.length+f.reads.length,0);
    });
  }
}

import { enrollmentFixture } from './enrollment.test.mjs';

for(const profile of profiles){
  for(const mode of ['live','withdraw','worker','revoke']){
    test(profile+' enrolled Issues desk final authority '+mode,async()=>{
      const f=await fixture(profile),{access,x}=f;
      const {inspect,create,read,comment,...local}=access;
      const source={policy:f.policy.github,facts:f.facts,app:{}};
      const h=enrollmentFixture(profile,'issues',source);
      Object.assign(source.app,{inspect,create,read,comment});
      x.station.issues=local;
      const e=h.open();
      assert.equal((await e.activate()).state,'enrolled');
      const desk=await e.issues(x.station);
      assert.equal(desk.brief().role,'manager');
      if(mode==='withdraw')h.auth.current=false;
      if(mode==='worker')h.gate.actor=h.gate.worker;
      if(mode==='revoke')assert.equal((await e.revoke()).state,'revoked');
      assert.equal((await desk.submit(f.submit)).state,mode==='live'?'submitted':'held');
      assert.equal(f.writes.length,mode==='live'?1:0);
      assert.deepEqual(x.installation.calls,[]);
    });
  }
}

export { fixture as issueFixture };
