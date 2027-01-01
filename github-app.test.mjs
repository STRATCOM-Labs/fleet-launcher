import test from 'node:test';
import assert from 'node:assert/strict';
import { bindInstallation } from './github-app.mjs';

const lane={repositoryId:'RepositoryExample',refId:'LedgerExample',journalRefId:'JournalExample'};
const variables={ledger:lane.refId,journal:lane.journalRefId};
const query='query AuthorityView($ledger:ID!,$journal:ID!){ledger:node(id:$ledger){... on Ref{id prefix repository{id isPrivate} target{oid}}} journal:node(id:$journal){... on Ref{id prefix repository{id isPrivate} target{oid}}} rateLimit{remaining cost resetAt}}';
const mutation='mutation LedgerCommit($input:CreateCommitOnBranchInput!){createCommitOnBranch(input:$input){commit{oid} ref{id}}}';
const input=()=>({input:{branch:{id:lane.refId},expectedHeadOid:'a'.repeat(40),
  message:{headline:'Advance task ledger'},fileChanges:{additions:[{path:'ledger.json',contents:'e30='}]}}});

// All provider behavior is in memory. An independently supplied operator
// owns the installation in production. No worker receives a client.
export function syntheticApp(repositoryId,send=async()=>({data:{}})){
  const policy={kind:'installation',appId:21,installationId:36,repositoryId,
    repositoryNumber:77,incarnation:'c'.repeat(64)};
  const facts={...policy,issued:1,expires:250000,authenticated:true,active:true,operatorOnly:true,
    private:true,repositoryCount:1,permissions:{metadata:'read',contents:'write'}};
  const calls=[],transport={send};
  const app={
    inspect(){return facts;},
    view(vars,guard){
      assert.equal(guard(),true);
      calls.push('view');
      return transport.send(query,vars);
    },
    commit(body,guard){
      assert.equal(guard(),true);
      calls.push(body.branch.id);
      return transport.send(mutation,{input:body});
    }
  };
  return {policy,facts,app,calls,transport};
}
function example(){
  const x=syntheticApp(lane.repositoryId);
  let t=1000;
  const device={githubApp:x.app,now:()=>t};
  return {...x,device,clock:n=>t=n,open:()=>bindInstallation(x.policy,lane,device)};
}
test('App permits only exact authority view and conditional commit shapes',async()=>{
  const x=example(),api=x.open();
  assert.ok(api.current());
  await api.graphql(query,variables);
  await api.graphql(mutation,input());
  assert.deepEqual(x.calls,['view',lane.refId]);
});
for(const [kind,change] of Object.entries({
  app:x=>x.facts.appId++,installation:x=>x.facts.installationId++,
  repository:x=>x.facts.repositoryId='AnotherRepository',number:x=>x.facts.repositoryNumber++,
  repositories:x=>x.facts.repositoryCount++,contents:x=>x.facts.permissions.contents='read',
  metadata:x=>x.facts.permissions.metadata='write',broader:x=>x.facts.permissions.issues='read',
  missing:x=>delete x.facts.operatorOnly,worker:x=>x.facts.operatorOnly=false,
  public:x=>x.facts.private=false,withdrawn:x=>x.facts.active=false,auth:x=>x.facts.authenticated=false,
  expired:x=>x.clock(x.facts.expires),future:x=>x.facts.issued=1001,long:x=>x.facts.expires=3600002,
  unknown:x=>x.facts.extra=true,unbound:x=>delete x.device.githubApp,
  fallback:x=>x.device.graphql=()=>assert.fail(),substitution:x=>x.facts.incarnation='a'.repeat(64)
}))test('App rejects '+kind,()=>{
  const x=example();change(x);assert.throws(x.open);assert.deepEqual(x.calls,[]);
});
for(const kind of ['account','repository','mutation','head','path','alias','query','payload','refs','mixed']){
  test('App rejects unapproved wire request '+kind,async()=>{
    const x=example(),v=structuredClone(variables),w=input();
    let doc=mutation,args=w;
    if(kind==='account'){doc='query { viewer { login } }';args={};}
    if(kind==='repository'){doc=query;args={...v,repo:'AnotherRepository'};}
    if(kind==='mutation')doc+=' ';
    if(kind==='head')w.input.expectedHeadOid='0'.repeat(40);
    if(kind==='path')w.input.fileChanges.additions[0].path='assignments.json';
    if(kind==='alias')w.input.branch.id='DifferentLedger';
    if(kind==='query'){doc=query;args={...v,extra:true};}
    if(kind==='payload')w.input.fileChanges.deletions=[];
    if(kind==='refs'){doc=query;args={...v,journal:v.ledger};}
    if(kind==='mixed')w.input.fileChanges.additions.push({...w.input.fileChanges.additions[0]});
    await assert.rejects(x.open().graphql(doc,args));
    assert.deepEqual(x.calls,[]);
  });
}
test('App refuses hidden fields and accessors without reading them',()=>{
  let reads=0;
  const x=example();
  Object.defineProperty(x.facts,'active',{enumerable:true,get(){reads++;return true;}});
  assert.throws(x.open);
  assert.equal(reads,0);
});
for(const kind of ['rollback','expiry','changed','handle','method','lease','missing','twice','late']){
  test('App latches '+kind+' through the physical send and reply',async()=>{
    const x=example();let sends=0;
    x.app.commit=async(body,guard)=>{
      if(kind==='rollback')x.clock(999);
      if(kind==='expiry')x.clock(x.facts.expires);
      if(kind==='changed')x.facts.installationId++;
      if(kind==='handle')x.device.githubApp={...x.app};
      if(kind==='method')x.app.inspect=()=>x.facts;
      if(kind==='lease')x.facts.expires++;
      if(kind!=='missing')guard();
      if(kind==='twice')guard();
      if(kind==='late'){sends++;x.facts.active=false;}
      return {data:{}};
    };
    const api=x.open();
    await assert.rejects(api.graphql(mutation,input()));
    assert.equal(sends,kind==='late'?1:0);
    assert.throws(api.current);
  });
}
test('App cannot recover a lost response by resending or using another route',async()=>{
  const x=example();
  x.transport.send=async()=>{throw Error('uncertain');};
  const api=x.open();
  await assert.rejects(api.graphql(mutation,input()),/^Error: held$/);
  await assert.rejects(api.graphql(mutation,input()));
  assert.deepEqual(x.calls,[lane.refId]);
});
