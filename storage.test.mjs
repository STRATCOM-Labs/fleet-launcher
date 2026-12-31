// Synthetic metadata only. Every directory and byte count is in memory.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createSpaceGuard, createDiagnostics, planReclamation } from './storage.mjs';

const id=x=>createHash('sha256').update('fixture-'+x).digest('hex');
const oid=x=>id(x).slice(0,40);
const sample=(i=1)=>({id:id('job'+i),revision:i,operation:id('op'+i),task:id('task'+i),
  scope:id('scope'),queue:id('queue'),lane:'worker',profile:'opencode-go',role:'writer',level:'L2',
  owner:id('owner'),receipt:id('receipt'+i),stage:'claimed'});
const target=(drive,n,peak)=>({directory:drive+':\\Managed\\Job'+n,volume:id(drive),object:String(10+n),peak});
const row=(drive,entries)=>({volume:id(drive),device:drive==='X'?'11':'12',headroom:20,other:10,
  grants:entries.map((e,i)=>({operation:e.operation,offset:i*100,bytes:100}))});
export function allocation(entries,approval){
  const plan={version:1,epoch:id('cohort'),authenticated:true,disjoint:true,durable:true,
    complete:true,legacyFenced:true,issued:1,expires:10000000,
    volumes:[row('X',entries)],
    jobs:entries.map(({operation,task,scope,id,revision,queue,lane,profile,role,level},i)=>({
      approval,operation,task,scope,id,revision,queue,lane,profile,role,level,targets:[target('X',i,80)]}))};
  const free={X:10000n,Y:10000n},nodes=new Map();
  function install(drive,n){
    const dev=drive==='X'?11n:12n;
    for(const [key,ino] of [[drive+':\\',1],[drive+':\\Managed',2],[target(drive,n).directory,10+n]])
      nodes.set(key,{ino:BigInt(ino),dev,isDirectory:()=>true,isSymbolicLink:()=>false});
  }
  entries.forEach((_,i)=>install('X',i));
  install('X',2);
  install('Y',2);
  const fs={lstatSync:key=>nodes.get(key),realpathSync:{native:key=>key},
    statfsSync:key=>({bavail:free[key[0]],bsize:1n})};
  const proof=()=>({epoch:plan.epoch,table:createHash('sha256').update(JSON.stringify(plan)).digest('hex'),
    issuer:id('allocator'),authenticated:true,enforced:true,exclusive:true,restartSafe:true});
  const source={fs,read:()=>plan,proof,now:()=>1000};
  return {plan,nodes,free,source,open:()=>createSpaceGuard(source,approval)};
}

const entries=[sample(),sample(2)],approval=id('approval');
const fixture=()=>allocation(entries,approval);
const request=(i=0)=>({head:oid('head'+i),entry:entries[i]});
test('storage combines peaks on the actual volume and accounts for all other grants',()=>{
  const x=fixture();
  x.plan.jobs[0].targets.push(target('X',2,21));
  assert.equal(x.open().admit(request()),false);
  x.plan.jobs[0].targets[1].peak=20;
  x.free.X=229n;
  assert.equal(x.open().admit(request()),false);
  x.free.X=230n;
  assert.equal(x.open().admit(request()),true);
});
test('storage never pools separate volumes',()=>{
  const x=fixture();
  x.plan.volumes.push(row('Y',[entries[0]]));
  x.plan.jobs[0].targets.push(target('Y',2,100));
  x.free.Y=129n;
  assert.equal(x.open().admit(request()),false);
  x.free.Y++;
  assert.equal(x.open().admit(request()),true);
});
test('storage simultaneous owners cannot use overlapping allocations',async()=>{
  for(const disjoint of [true,false]){
    const x=fixture();
    if(!disjoint)x.plan.volumes[0].grants[1].offset=99;
    const start=Promise.resolve();
    const results=await Promise.all([0,1].map(i=>start.then(()=>x.open().admit(request(i)))));
    assert.deepEqual(results,[disjoint,disjoint]);
  }
});
test('storage interrupted admission retains headroom after restart and never restores a lost check',()=>{
  const x=fixture(),g=x.open();
  assert.ok(g.admit(request()));
  x.free.X=200n;
  assert.equal(g.check(request()),false);
  assert.equal(x.open().admit(request(1)),false);
  x.free.X=500n;
  assert.equal(g.check(request()),false);
  assert.equal(g.admit(request()),false);
});
for(const [name,change] of Object.entries({
  unknown:x=>delete x.free.X,negative:x=>x.free.X=-1n,missing:x=>x.plan.jobs.pop(),
  insufficient:x=>x.free.X=229n,alias:x=>x.source.fs.realpathSync.native=()=>'',expired:x=>x.plan.expires=1000,
  wrongObject:x=>x.nodes.get(target('X',0).directory).ino++,linked:x=>x.nodes.get('X:\\Managed').isSymbolicLink=()=>true,
  otherVolume:x=>x.nodes.get(target('X',0).directory).dev++,untrusted:x=>x.plan.authenticated=false,
  shared:x=>x.plan.disjoint=false,partial:x=>x.plan.complete=false,volatile:x=>x.plan.durable=false,
  stale:x=>x.plan.legacyFenced=false,overflow:x=>x.plan.volumes[0].other=Number.MAX_SAFE_INTEGER,
  changed:x=>x.plan.epoch=id('next'),reassigned:x=>x.plan.jobs[0].task=id('other'),
  zero:x=>x.plan.volumes[0].headroom=0
}))test('storage revalidates '+name+' through commit',()=>{
  const x=fixture(),g=x.open();
  assert.ok(g.admit(request()));
  change(x);
  assert.equal(g.check(request()),false);
});
test('storage binds exact owner, intent, receipt and ledger head',()=>{
  for(const k of ['owner','task','receipt','scope','operation','head']){
    const x=fixture(),g=x.open(),q=structuredClone(request());
    assert.ok(g.admit(q));
    if(k==='head')q.head=oid('other');else q.entry[k]=id('other');
    assert.equal(g.check(q),false);
  }
});
test('diagnostic limits apply by bytes, age and count without accepting arbitrary text',()=>{
  let t=1000;
  const d=createDiagnostics({bytes:70,entries:2,retentionMs:20},()=>t);
  const receipts=Object.freeze([id('retained')]);
  for(let i=0;i<20;i++)d.note('held');
  assert.equal(d.read().length,2);
  assert.ok(Buffer.byteLength(JSON.stringify(d.read()))<=70);
  assert.equal(d.note('unapproved'),false);
  t+=20;
  assert.deepEqual(d.read(),[]);
  const tiny=createDiagnostics({bytes:8,entries:10,retentionMs:20},()=>t);
  assert.equal(tiny.note('held'),false);
  const failed=createDiagnostics({bytes:128,entries:1,retentionMs:1},()=>{throw Error();});
  assert.equal(failed.note('held'),false);
  assert.deepEqual(receipts,[id('retained')]);
});

const clean={managed:true,disposable:true,exclusive:true,published:true,clean:true,fullyScanned:true,
  claimsReleased:true,dirty:false,untracked:false,ignored:false,locked:false,active:false,
  ambiguous:false,shared:false,linked:false,protected:false,backup:false,history:false,receipts:false,evidence:false};
function merge(){
  const target='refs/heads/main',head=oid('head'),accepted=oid('merge'),tip=oid('tip');
  return {version:1,authenticated:true,complete:true,repository:id('repo'),target,tip,
    items:['worktree','artifact'].map((kind,i)=>({kind,identity:id(i),volume:id('volume'),object:id('object'+i),
      owner:id('manager'),bytes:40,branch:target,head,merge:accepted,approvedHead:head,accepted,
      verified:true,ancestry:[{commit:tip,parents:[accepted]},{commit:accepted,parents:[oid('base'),head]}],
      facts:{...clean}}))};
}
test('dry run verifies the exact accepted merge and emits no executable action',()=>{
  const x=merge(),prior=structuredClone(x);
  const result=planReclamation(x);
  assert.equal(result.state,'plan');
  assert.equal(result.bytes,80);
  assert.deepEqual(result.items[0].ancestry,x.items[0].ancestry);
  assert.ok(Object.isFrozen(result.items[0].ancestry));
  assert.equal(result.items[0].identity,x.items[0].identity);
  assert.ok(Object.isFrozen(result.items[0])&&Object.isFrozen(result.items));
  assert.deepEqual(x,prior);
  assert.equal(JSON.stringify(result).includes('command'),false);
});
for(const key of Object.keys(clean))test('reclamation excludes '+key,()=>{
  const x=merge();
  x.items[0].facts[key]=!clean[key];
  const r=planReclamation(x);
  assert.equal(r.bytes,40);
  assert.ok(r.items[0].reasons.includes(key));
});
for(const [k,fn] of Object.entries({
  branch:x=>x.branch='refs/heads/other',head:x=>x.head=oid('other'),acceptance:x=>x.accepted=oid('other'),
  detached:x=>x.ancestry[0].parents=[oid('other')],squash:x=>x.ancestry[1].parents.pop(),
  ancestry:x=>x.ancestry[1].parents[1]=oid('other'),unverified:x=>x.verified=false
}))test('reclamation refuses '+k,()=>{
  const x=merge();fn(x.items[0]);
  const conflict=['detached','squash','ancestry'].includes(k);
  if(conflict){
    assert.equal(planReclamation(x).state,'held');
    x.items.pop();
  }
  const r=planReclamation(x);
  assert.equal(r.bytes,conflict?0:40);assert.ok(r.items[0].reasons.length);
});
test('reclamation rejects ambiguous identities and never invokes an accessor',()=>{
  const x=merge();x.items[1].object=x.items[0].object;
  assert.equal(planReclamation(x).state,'held');
  let reads=0;
  Object.defineProperty(x.items[0].facts,'dirty',{get(){reads++;return false;}});
  assert.equal(planReclamation(x).state,'held');
  assert.equal(reads,0);
});

test('a volume reading or an unverified table cannot replace independent allocation proof',()=>{
  for(const kind of ['missing','other','unfenced','volatile','lost']){
    const x=fixture(),proof=x.source.proof();
    x.source.proof=()=>kind==='missing'?null:proof;
    if(kind==='other')proof.table=id('another');
    if(kind==='unfenced')proof.exclusive=false;
    if(kind==='volatile')proof.restartSafe=false;
    const g=x.open();
    assert.equal(g.admit(request()),kind==='lost');
    if(kind==='lost'){proof.enforced=false;assert.equal(g.check(request()),false);}
  }
});
test('two simultaneous proposals sharing a protected allocation root cannot split its identity',async()=>{
  const x=fixture(),y=fixture();
  y.source.proof=x.source.proof;
  y.plan.volumes[0].grants[1].offset=200;
  assert.deepEqual(await Promise.all([x,y].map(async (v,i)=>v.open().admit(request(i)))),[true,false]);
});
export { merge };

test('reclamation accepts a verified empty inventory only as a zero-byte plan',()=>{
  const x=merge();x.items=[];
  assert.equal(planReclamation(x).bytes,0);
  x.complete=false;
  assert.equal(planReclamation(x).state,'held');
});

// Every accepted row describes the same immutable Git objects on one tip.
for(const kind of ['tip','deeper','merge','compatible']){
  test('reclamation cross-record ancestry '+kind,()=>{
    const x=merge(),[a,b]=x.items;
    const middle=oid('middle');
    if(kind==='tip'){
      b.merge=b.accepted=oid('second-merge');
      b.ancestry[0].parents=[b.merge];
      b.ancestry[1].commit=b.merge;
    }else if(kind==='merge'){
      b.ancestry[1].parents[0]=oid('another-base');
    }else{
      for(const row of [a,b]){
        row.ancestry[0].parents=[middle];
        row.ancestry.splice(1,0,{commit:middle,parents:[row.merge,oid('parallel')]});
      }
      if(kind==='deeper')b.ancestry[1].parents[1]=oid('different');
    }
    const r=planReclamation(x);
    assert.equal(r.state,kind==='compatible'?'plan':'held');
    if(kind==='compatible')assert.equal(r.bytes,80);
    else assert.equal(r.bytes,undefined);
  });
}
test('reclamation supports different accepted merges along a consistent first-parent history',()=>{
  const x=merge(),[a,b]=x.items;
  b.merge=b.accepted=oid('base');
  b.head=b.approvedHead=oid('earlier-work');
  b.ancestry.push({commit:b.merge,parents:[oid('old-base'),b.head]});
  assert.equal(planReclamation(x).bytes,80);
});

for(const [kind,times] of Object.entries({
  diagnosticExpiry:[1,2,10,10],diagnosticRollback:[2,3,2,4],
  finalExpiry:[1,2,3,10],finalRollback:[1,2,5,4],valid:[1,2,3,4]
}))test('storage final clock '+kind,()=>{
  const x=fixture();x.plan.expires=10;
  x.source.now=()=>times.shift()??10;
  assert.equal(x.open().admit(request()),kind==='valid');
});
