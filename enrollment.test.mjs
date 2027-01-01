import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readiness, openEnrollment } from './enrollment.mjs';
import { syntheticApp } from './github-app.test.mjs';

const hash=b=>createHash('sha256').update(b).digest('hex');
const profiles=['claude-enterprise','opencode-go'];
function fixture(profile,kind='contents',source=syntheticApp('RepositoryExample')){
  const {policy,app,facts}=source;
  const keyID=hash('machine-key version');
  const permissions={metadata:'read',[kind]:'write'};
  if(kind==='issues'&&!facts.permissions.issues){facts.permissions=permissions;delete app.view;delete app.commit;
    for(const k of ['create','read','comment'])app[k]=()=>assert.fail();
  }
  const principals={owner:hash('owner'),operator:hash('operator'),worker:hash('worker')};
  const gate={...principals,profile,actor:principals.operator,machineScoped:true,provider:'Microsoft Software Key Storage Provider',audience:'https://api.github.com',authenticated:true,
    isolated:true,workerDenied:true,ownerImportOnly:true,signOnly:true,protected:true,
    scoped:true,existingAccess:true,approved:true,issued:99900,expires:180000};
  const plan={profile,kind,...principals,github:policy,audience:gate.audience,key:keyID,
    revision:1,previous:null,action:'enroll',issued:99900,expires:170000};
  const counters={reserve:0,sign:0,exchange:0,commit:0,revoke:0};
  const auth={binding:hash(JSON.stringify(plan)),ticket:hash('exclusive'),current:true,
    issued:99900,expires:160000,ownerImported:true,nonExportable:true,machineScoped:true,appKeyVerified:true,
    versionPinned:true,independent:true,quiet:true,priorFenced:true,retained:true};
  let time=100000;
  const host={
    now:()=>time,preflight:()=>gate,approval:()=>auth,
    async reserve(){counters.reserve++;return true;},
    signer:{keyID,async signAssertion(key,appId,iat,exp,guard){
      counters.sign++;
      assert.equal(guard(),true);
      assert.equal(appId,plan.github.appId);
      assert.equal(key,keyID);
      assert.ok(exp>iat&&exp-iat<=600);
      return Object.freeze({opaque:true});
    }},
    async exchange(request,guard){
      assert.ok(guard());
      counters.exchange++;
      assert.deepEqual(request.permissions,permissions);
      assert.equal(request.repository_ids.length,1);
      assert.equal(request.repository_ids[0],policy.repositoryNumber);
      assert.equal(request.installationId,policy.installationId);
      assert.equal(request.audience,gate.audience);
      return {audience:gate.audience,capability:app};
    },
    async commit(binding,ticket,receipt){counters.commit++;return receipt;},
    async revoke(){counters.revoke++;return true;}
  };
  return {host,gate,plan,auth,facts,source,counters,time:t=>time=t,
    open:()=>openEnrollment(profile,plan,host),pin:()=>auth.binding=hash(JSON.stringify(plan))};
}
export { fixture as enrollmentFixture };
for(const profile of profiles){
  test(profile+' enrollment readiness has no signing, exchange or generation effect',()=>{
    const f=fixture(profile);
    delete f.host.signer;
    assert.deepEqual(readiness(profile,f.host),{state:'ready-for-owner-review'});
    assert.deepEqual(Object.values(f.counters),[0,0,0,0,0]);
    f.gate.worker=f.gate.operator;
    assert.equal(readiness(profile,f.host).state,'held');
  });
  for(const kind of ['contents','issues']){
    test(profile+' enrollment '+kind+' consumes one approval and revokes before further use',async()=>{
      const f=fixture(profile,kind),e=f.open();
      const result=await e.activate();
      assert.deepEqual(result,{state:'enrolled'});
      assert.equal((await e.activate()).state,'held');
      assert.equal(f.counters.sign,1);
      assert.equal(f.counters.exchange,1);
      assert.equal(f.counters.commit,1);
      assert.deepEqual(await e.revoke(),{state:'revoked'});
      assert.equal(f.counters.revoke,1);
      assert.equal((await e.activate()).state,'held');
      assert.equal((await e.startup({})).state,'held');
      assert.equal(JSON.stringify(e),'{}');
    });
  }
  for(const kind of ['principal','worker','caller','scope','provider','expired','audience','issuer','change','unapproved','owner','exportable',
    'key','stale','after-reserve','after-sign','response','broader','repository','installation','reply','lost','missing']){
    test(profile+' enrollment holds '+kind,async()=>{
      const f=fixture(profile),{host,plan,gate,auth,facts,counters}=f;
      if(kind==='principal')gate.operator=gate.worker;
      if(kind==='caller')gate.actor=gate.worker;
      if(kind==='scope')gate.machineScoped=false;
      if(kind==='provider')gate.provider='unsupported';
      if(kind==='worker')gate.workerDenied=false;
      if(kind==='expired')f.time(auth.expires);
      if(kind==='audience'){plan.audience='https://example.invalid';f.pin();}
      if(kind==='issuer')auth.appKeyVerified=false;
      if(kind==='change')plan.github.appId++;
      if(kind==='unapproved')auth.independent=false;
      if(kind==='owner')auth.ownerImported=false;
      if(kind==='exportable')auth.nonExportable=false;
      if(kind==='key')host.signer.keyID+='1';
      if(kind==='stale')gate.issued=100001;
      if(kind==='after-reserve')host.reserve=async()=>{auth.current=false;return true;};
      if(kind==='after-sign'){
        const sign=host.signer.signAssertion;
        host.signer.signAssertion=async(...args)=>{const s=await sign(...args);auth.current=false;return s;};
      }
      if(kind==='response'){
        const original=host.exchange;
        host.exchange=async(...args)=>({...await original(...args),audience:'other'});
      }
      if(kind==='broader')facts.permissions.issues='write';
      if(kind==='repository')facts.repositoryNumber++;
      if(kind==='installation')facts.installationId++;
      if(kind==='reply')host.commit=async()=>false;
      if(kind==='lost')host.exchange=async()=>{throw Error('uncertain');};
      if(kind==='missing')delete host.signer;
      const e=f.open();
      assert.deepEqual(await e.activate(),{state:'held'});
      assert.deepEqual(await e.activate(),{state:'held'});
      if(!['response','broader','repository','installation','reply','lost'].includes(kind))assert.equal(counters.exchange,0);
      if(!['after-sign','response','broader','repository','installation','reply','lost'].includes(kind))assert.equal(counters.sign,0);
    });
  }
  for(const mode of ['renew','rotate','gap','same','different','unfenced','identity','revision']){
    test(profile+' enrollment successor '+mode,async()=>{
      const f=fixture(profile),{plan,auth}=f;
      plan.action=['rotate','same'].includes(mode)?'rotate':'renew';
      plan.revision=mode==='revision'?3:2;
      plan.previous={owner:plan.owner,operator:plan.operator,worker:plan.worker,receipt:hash('last receipt'),revision:1,expires:mode==='gap'?100000:120000,
        key:['rotate','different'].includes(mode)?hash('earlier'):plan.key,
        incarnation:hash('prior lease'),binding:hash('earlier decision'),
        installationId:plan.github.installationId,appId:plan.github.appId,repositoryId:plan.github.repositoryId,
        repositoryNumber:plan.github.repositoryNumber,kind:plan.kind,profile};
      if(mode==='identity')plan.previous.repositoryNumber++;
      if(mode==='unfenced')auth.priorFenced=false;
      f.pin();
      assert.equal((await f.open().activate()).state,['renew','rotate'].includes(mode)?'enrolled':'held');
      assert.equal(f.counters.sign,['renew','rotate'].includes(mode)?1:0);
    });
  }
}

for(const profile of profiles){
  test(profile+' enrollment denies worker readiness and direct activation',async()=>{
    const f=fixture(profile);
    f.gate.actor=f.gate.worker;
    assert.equal(readiness(profile,f.host).state,'held');
    assert.equal((await f.open().activate()).state,'held');
    assert.deepEqual(Object.values(f.counters),[0,0,0,0,0]);
  });
  test(profile+' enrollment uncertain rotation never repeats signing or exchange',async()=>{
    const f=fixture(profile),{plan}=f;
    plan.revision=2;plan.action='rotate';
    plan.previous={owner:plan.owner,operator:plan.operator,worker:plan.worker,receipt:hash('prior receipt'),
      revision:1,expires:130000,key:hash('old key'),incarnation:hash('prior lease'),binding:hash('prior decision'),
      installationId:plan.github.installationId,appId:plan.github.appId,repositoryId:plan.github.repositoryId,
      repositoryNumber:plan.github.repositoryNumber,kind:plan.kind,profile};
    f.pin();
    const seen=new Set();
    f.host.reserve=async binding=>{if(seen.has(binding))return false;seen.add(binding);return true;};
    f.host.commit=async()=>{throw Error('lost');};
    const e=f.open();
    for(const x of [e,e,f.open()])assert.equal((await x.activate()).state,'held');
    assert.equal(f.counters.exchange,1);
    assert.equal(f.counters.sign,1);
  });
}
