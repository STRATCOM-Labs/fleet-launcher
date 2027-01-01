import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { releaseCommand, members, gitTree } from './release.mjs';

const sha=b=>createHash('sha256').update(b).digest('hex');
const bytes=x=>Buffer.from(JSON.stringify(x)+'\n');
const workflow='.github/workflows/ci.yml';
const builds=['22.20.0','22.22.2','24.2.0'];
const profiles=['claude-enterprise','opencode-go'];
const main='1'.repeat(40);
const source=new Map(members.map(n=>[n,readFileSync(new URL(n,import.meta.url))]));
const text=n=>source.get(n).toString();

function fixture(profile=profiles[0]){
  const files=new Map([...source].map(([n,b])=>['source/'+n,Buffer.from(b)]));
  const calls=[];
  const io={
    list(dir){
      const prefix=dir+'/';
      return [...new Set([...files.keys()].filter(k=>k.startsWith(prefix)).map(k=>k.slice(prefix.length).split('/')[0]))];
    },
    read(n){return Buffer.from(files.get(n));},
    create(n,b){assert.ok(!files.has(n));calls.push(n);files.set(n,Buffer.from(b));}
  };
  const meta=releaseCommand(['preview'],io);
  const checks={repository:'STRATCOM-Labs/fleet-launcher',workflow,workflowSHA256:sha(source.get(workflow)),
    event:'push',branch:'main',commit:main,tree:meta.tree,run:87,attempt:1,status:'completed',conclusion:'success',
    jobs:builds.map((node,i)=>({id:900+i,name:'Windows Node '+node,commit:main,conclusion:'success'}))};
  const item={version:meta.version,commit:main,tree:meta.tree,profiles,approved:true,
    archive:meta.archive,manifest:meta.manifest,checks:sha(bytes(checks))};
  const catalog={repository:checks.repository,main,releases:[item]};
  function seal(){
    item.checks=sha(bytes(checks));
    files.set('checks.json',bytes(checks));
    files.set('review.json',bytes(catalog));
    return sha(bytes(catalog));
  }
  const pin=seal();
  const run=(mode='prepare',digest=pin,head=main)=>releaseCommand([mode,profile,head,digest],io);
  return {files,calls,checks,catalog,item,meta,seal,pin,run,io};
}

test('release workflow is pinned, read-only and runs every supported verification job',()=>{
  const yaml=text(workflow);
  assert.match(yaml,/pull_request:\n  push:\n    branches: \[main\]/);
  assert.deepEqual([...yaml.matchAll(/uses: (\S+)/g)].map(m=>m[1]),[
    'actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803',
    'actions/setup-node@249970729cb0ef3589644e2896645e5dc5ba9c38']);
  assert.match(yaml,/permissions:\n  contents: read\n\n/);
  assert.match(yaml,/persist-credentials: false/);
  assert.match(yaml,/package-manager-cache: false/);
  assert.doesNotMatch(yaml,/pull_request_target|write\b|secrets\.|release\.mjs|workflow_dispatch|pwsh|powershell/i);
  assert.deepEqual([...yaml.matchAll(/node: '([^']+)'\n\s+isolation: (\S+)/g)].map(m=>m.slice(1)),
    builds.map(v=>[v,v.startsWith('22.')?'--experimental-test-isolation=none':'--test-isolation=none']));
  assert.ok(yaml.includes('node --permission --allow-fs-read=. --test ${{ matrix.isolation }} isolation.test.mjs'));
  for(const name of members.filter(n=>n.endsWith('.test.mjs')&&n!=='isolation.test.mjs'))
    assert.ok(text('isolation.test.mjs').includes("await import('./"+name+"')"));
});
test('release bootstrap and package have one exact closure',()=>{
  const doc=text('BOOTSTRAP.md');
  assert.equal(sha(doc.split('\n').filter(l=>l.startsWith('> ')).join('\n')),'e33b9f0998879b6e5ed0c512df37150da1c0030c73fc73e25c189ef92bdbeefe');
  assert.equal(members.length,58);
  assert.equal(JSON.parse(text('package.json')).version,'0.12.0');
  for(const name of ['README.md','RELEASE.md'])
    assert.equal(text(name).split('\n')[0],'# Fleet Launcher v0.12.0');
  assert.ok(doc.includes('## Optional backend planning'));
  assert.ok(!members.includes('compose/bootstrap.md'));
  for(const n of members)assert.ok(doc.includes('`'+n+'`'),n);
  assert.deepEqual([...JSON.parse(text('package.json')).files,'package.json'].sort(),members);
  assert.equal(text('.gitattributes'),'* -text\n');
});
test('planner and examples resolve to the exact reviewed package members',async()=>{
  for(const name of ['compose-backend','compose/home.json','compose/work.json']){
    const file=name==='compose-backend'?name+'.mjs':name;
    assert.equal(import.meta.resolve('fleet-launcher/'+name),new URL(file,import.meta.url).href);
    assert.ok(source.has(file));
  }
  const planner=await import('fleet-launcher/compose-backend');
  assert.equal(typeof planner.planBackend,'function');
  assert.equal(typeof planner.createComposeSimulation,'function');
});
test('release refuses missing, extra or changed planner profile content before writing',()=>{
  for(const change of [
    files=>files.delete('source/compose/home.json'),
    files=>files.set('source/compose/extra.json',bytes({})),
    files=>files.set('source/compose/work.json',files.get('source/compose/home.json'))
  ]){
    const f=fixture();
    change(f.files);
    assert.equal(f.run().state,'held');
    assert.deepEqual(f.calls,[]);
  }
});
test('release Git tree uses canonical Git blob headers and ordered tree records',()=>{
  assert.equal(gitTree(new Map([['hello.txt',Buffer.from('hello\n')]])),'aaa96ced2d9a1c8e72c56b253a0e2fe78393feb7');
});
function unpack(buffer){
  const files=new Map();
  let at=0;
  while(buffer.readUInt32LE(at)===0x04034b50){
    assert.equal(buffer.readUInt16LE(at+8),0);
    const size=buffer.readUInt32LE(at+18),start=at+30+buffer.readUInt16LE(at+26);
    const name=buffer.subarray(at+30,start).toString();
    assert.ok(!files.has(name));
    const data=buffer.subarray(start,start+size);
    let crc=0xffffffff;
    for(const byte of data){
      crc^=byte;
      for(let j=0;j<8;j++)crc=(crc>>>1)^((crc&1)?0xedb88320:0);
    }
    assert.equal((~crc)>>>0,buffer.readUInt32LE(at+14));
    files.set(name,data);
    at=start+size;
  }
  assert.equal(buffer.readUInt32LE(at),0x02014b50);
  assert.equal(buffer.readUInt32LE(buffer.length-22),0x06054b50);
  assert.equal(buffer.readUInt32LE(buffer.length-6),at);
  assert.equal(buffer.readUInt16LE(buffer.length-12),members.length);
  return files;
}
for(const profile of profiles){
  test('release '+profile+' reconstructs every byte from the pinned tree',()=>{
    const a=fixture(profile),b=fixture(profile);
    assert.equal(a.run('discover').state,'selected');
    assert.deepEqual(a.calls,[]);
    const one=a.run(),two=b.run();
    assert.equal(one.state,'prepared');
    assert.deepEqual(one,two);
    assert.equal(a.calls.length,4);
    for(const n of a.calls)assert.deepEqual(a.files.get(n),b.files.get(n));
    assert.equal(one.version,'0.12.0');
    const zip=a.files.get('artifacts/fleet-launcher-v0.12.0.zip');
    assert.ok(Buffer.isBuffer(zip));
    assert.deepEqual(unpack(zip),source);
    assert.equal(sha(zip),one.archive);
    assert.equal(a.run('verify').state,'verified');
    assert.equal(a.calls.length,4);
    assert.equal(a.run().state,'held');
  });
  for(const field of ['commit','tree','workflow','workflowSHA256','event','branch','repository','attempt','run',
    'job','identity','conclusion','missing','repeated','unapproved','duplicate','prerelease','newer','profile','changed','extra','old','unknown','substitute']){
    test('release '+profile+' refuses '+field+' before output',()=>{
      const f=fixture(profile),{checks:c,catalog:r,item:i,files}=f;
      if(field==='job')c.jobs[0].conclusion='failure';
      else if(field==='identity')c.jobs[1].commit='2'.repeat(40);
      else if(field==='missing')c.jobs.pop();
      else if(field==='repeated')c.jobs[2].id=c.jobs[0].id;
      else if(field==='unapproved')i.approved=false;
      else if(field==='duplicate')r.releases.push({...i});
      else if(field==='prerelease')i.version+='-rc.1';
      else if(field==='newer')r.releases.push({...i,version:'99.0.0',commit:'2'.repeat(40)});
      else if(field==='profile')i.profiles=[];
      else if(field==='changed')files.set('source/storage.mjs',Buffer.from('changed'));
      else if(field==='extra')files.set('source/.github/workflows/other.yml',Buffer.alloc(1));
      else if(field==='old')r.main='2'.repeat(40);
      else if(field==='unknown')files.delete('source/BOOTSTRAP.md');
      else if(field==='substitute')c.run++;
      else c[field]=typeof c[field]==='number'?0:'wrong';
      const pin=field==='substitute'?(files.set('checks.json',bytes(c)),f.pin):f.seal();
      assert.equal(f.run('prepare',pin).state,'held');
      assert.deepEqual(f.calls,[]);
    });
  }
}
test('release rejects moving approval, unrelated heads, unknown profile and unapproved actions',()=>{
  const f=fixture();
  assert.equal(f.run('prepare','a'.repeat(64)).state,'held');
  assert.equal(f.run('verify',f.pin,'2'.repeat(40)).state,'held');
  assert.equal(f.run('publish').state,'held');
  assert.equal(fixture('other').run().state,'held');
  assert.equal(f.run('verify').state,'held');
  assert.deepEqual(f.calls,[]);
});
test('release verifies all assets independently and refuses a partial output',()=>{
  const f=fixture();
  assert.equal(f.run().state,'prepared');
  for(const k of f.calls){
    const original=f.files.get(k);
    f.files.set(k,Buffer.concat([original,Buffer.from('x')]));
    assert.equal(f.run('verify').state,'held');
    f.files.delete(k);
    assert.equal(f.run('verify').state,'held');
    f.files.set(k,original);
  }
  const g=fixture(),create=g.io.create;
  g.io.create=(k,b)=>{if(g.calls.length)throw Error();create(k,b);};
  assert.equal(g.run().state,'held');
  assert.equal(g.run('verify').state,'held');
  assert.equal(g.run().state,'held');
});

for(const profile of profiles){
  test('release discovery '+profile+' checks the selected run and tolerates older compatible releases',()=>{
    const f=fixture(profile);
    f.catalog.releases.push({...f.item,version:'0.11.0',commit:'4'.repeat(40)});
    f.catalog.releases.unshift({...f.item,version:'0.5.0',commit:'2'.repeat(40)});
    f.catalog.releases.push({...f.item,version:'0.9.0',commit:'3'.repeat(40)});
    const pin=f.seal();
    assert.equal(f.run('discover',pin).version,'0.12.0');
    f.files.delete('checks.json');
    assert.equal(f.run('discover',pin).state,'held');
    assert.deepEqual(f.calls,[]);
  });
  test('release distribution '+profile+' requires fresh independent published asset facts',()=>{
    const f=fixture(profile);
    assert.equal(f.run().state,'prepared');
    const fact={repository:f.checks.repository,release:101,commit:main,review:f.pin,tag:'v'+f.meta.version,
      draft:false,prerelease:false,assets:f.calls.map((k,i)=>({id:i+1,name:k.slice(10),digest:sha(f.files.get(k))}))};
    function confirm(x,pin=sha(bytes(x))){
      f.files.set('published.json',bytes(x));
      return releaseCommand(['confirm',profile,main,f.pin,pin],f.io).state;
    }
    assert.equal(confirm(fact),'confirmed');
    for(const delta of [{draft:true},{prerelease:true},{commit:'2'.repeat(40)},{review:sha('old')},
      {release:0},{tag:'latest'},{repository:'unrelated'},{assets:fact.assets.slice(1)}])
      assert.equal(confirm({...fact,...delta}),'held');
    for(const change of [{id:2},{digest:sha('changed')},{name:'other.zip'}]){
      const x=structuredClone(fact);Object.assign(x.assets[0],change);
      assert.equal(confirm(x),'held');
    }
    assert.equal(confirm(fact,sha('prior')),'held');
    f.files.delete(f.calls[0]);
    assert.equal(confirm(fact),'held');
    assert.equal(f.calls.length,4);
  });
}

test('release includes the protected operator source and keeps managed use on hold',()=>{
  for(const name of ['operator-entry','operator-host']){
    assert.equal(import.meta.resolve('fleet-launcher/'+name),new URL('./'+name+'.mjs',import.meta.url).href);
    assert.ok(source.has(name+'.mjs')&&source.has(name+'.test.mjs'));
  }
  for(const name of ['WindowsEntry.cs','WindowsOperator.cs','WindowsSigner.cs','WindowsSupervisor.cs','WindowsSupervisor.Tests.cs']){
    const f=fixture();
    f.files.delete('source/'+name);
    assert.equal(f.run().state,'held');
    assert.deepEqual(f.calls,[]);
  }
  assert.ok(text('BOOTSTRAP.md').includes('### Protected Windows command'));
  for(const doc of ['README.md','RELEASE.md','BOOTSTRAP.md'])
    assert.ok(text(doc).includes('**Managed operation is on hold.**')&&text(doc).includes('Do not use the managed sources for live work.'),doc);
});

test('release onboarding keeps unapproved readers in documentation and checks every local link',()=>{
  const readme=text('README.md'),doc=text('BOOTSTRAP.md');
  const first=readme.indexOf('## First visit'),request=readme.indexOf('> Resolve main once');
  const approved=readme.indexOf('## Approved setup'),setup=readme.indexOf('#one-request-for-either-machine');
  assert.ok(first>0&&first<request&&request<approved&&approved<setup);
  assert.match(readme.slice(request,approved),/Do not run code, inspect credentials, change settings or launch workers/);
  assert.ok(!readme.includes('> Follow '));
  assert.equal((doc.match(/^> Follow /gm)??[]).length,1);
  for(const name of ['README.md','RELEASE.md','BOOTSTRAP.md']){
    const body=text(name);
    assert.ok(body.includes('v0.10.0 remains on distribution hold'),name);
    assert.match(body,/unreleased/i);
    for(const [,target,anchor] of body.matchAll(/\]\((?:\.\/)?([\w./-]*)(?:#([\w-]+))?\)/g)){
      const file=target||name;
      assert.ok(source.has(file),file);
      if(!anchor)continue;
      const ids=[...text(file).matchAll(/^#{1,6} (.+)$/gm)]
        .map(m=>m[1].toLowerCase().replace(/[^\w -]/g,'').replace(/ /g,'-'));
      assert.ok(ids.includes(anchor),file+'#'+anchor);
    }
  }
  for(const p of profiles)assert.ok(readme.includes('node fleet.mjs preflight '+p+' --demo'));
  assert.ok(doc.includes('RegistrationFence')&&doc.includes('EnrollmentFence'));
});

test('release CI pins the 45 minute verification workflow without additional changes',()=>{
  assert.equal(sha(source.get(workflow)),'cf4aa5c8c84b28b61c06ea3f1dac3957c03297ed7b76147f7839186c03f053d3');
  assert.match(text(workflow),/^    timeout-minutes: 45$/m);
});

for(const profile of profiles){
  test('release distribution hold blocks superseded sources for '+profile,()=>{
    const f=fixture(profile);
    for(const name of ['package.json','README.md','RELEASE.md']){
      f.files.set('source/'+name,Buffer.from(text(name).replace('0.12.0','0.10.0')));
    }
    const meta=releaseCommand(['preview'],f.io);
    assert.equal(meta.state,'preview');
    assert.equal(meta.version,'0.10.0');
    f.checks.tree=meta.tree;
    for(const field of ['tree','version','archive','manifest'])f.item[field]=meta[field];
    const pin=f.seal();
    for(const mode of ['discover','prepare','verify'])assert.equal(f.run(mode,pin).state,'held');
    assert.deepEqual(f.calls,[]);
  });
}

const supervisorSources=new Map([
  ['WindowsSupervisor.cs','3d33dbb8443b8c3d2b51988f6f8da92a52fd13265161651b9d1aace7555edce0'],
  ['WindowsSupervisor.Tests.cs','ef2eb7ffc8dc2a99db701c870a2b909aaa4127a4711de73dbad8405323056743']
]);

test('release supervisor sources match the reviewed pair and remain source only',()=>{
  const pkg=JSON.parse(text('package.json'));
  for(const [name,digest] of supervisorSources){
    assert.ok(members.includes(name)&&pkg.files.includes(name),name);
    assert.equal(sha(source.get(name)),digest);
    assert.ok(!Object.values(pkg.exports).includes('./'+name));
  }
  assert.ok(text('WindowsSupervisor.Tests.cs').startsWith('#if FLEET_WIRE_TESTS\n'));
  assert.ok(!members.some(n=>/\.(?:dll|exe|pfx|pem|key)$/i.test(n)));
});

test('release supervisor adoption requires original approval and independent evidence',()=>{
  const doc=text('BOOTSTRAP.md');
  const prompt=doc.split('\n').filter(l=>l.startsWith('> Follow '));
  assert.equal(prompt.length,1);
  assert.equal(sha(prompt[0]),'e33b9f0998879b6e5ed0c512df37150da1c0030c73fc73e25c189ef92bdbeefe');
  assert.match(doc,/fifty-eight individual files/);
  assert.match(doc,/outside the fifty-eight public files/);
  assert.doesNotMatch(doc,/fifty-four public files/);
  for(const name of ['WindowsSupervisor.Check','WindowsSupervisor.Observe','WindowsSupervisor.Restricted.Run',
    'Evidence.Approved','Evidence.Retained','Evidence.Collect','Lane','Owner','Approval'])
    assert.ok(doc.includes('`'+name+'`'),name);
  for(const name of ['README.md','RELEASE.md','BOOTSTRAP.md']){
    assert.ok(text(name).includes('WindowsSupervisor.cs'),name);
    assert.doesNotMatch(text(name),/uncompiled/i);
  }
});

for(const profile of profiles){
  for(const name of supervisorSources.keys()){
    test('release supervisor '+profile+' rejects a substituted '+name+' before output',()=>{
      const f=fixture(profile);
      f.files.set('source/'+name,Buffer.concat([source.get(name),Buffer.from('\n')]));
      for(const mode of ['discover','prepare','verify'])assert.equal(f.run(mode).state,'held');
      assert.deepEqual(f.calls,[]);
    });
  }
}

test('shared offline modules preserve the native package and keep the Compose runtime separate',()=>{
  const doc=text('BOOTSTRAP.md');
  for(const heading of ['## Select the approved delivery path','## Offline scheduling'])
    assert.equal(doc.split('\n').filter(line=>line===heading).length,1);
  const pkg=JSON.parse(text('package.json'));
  for(const [name,target] of [['bootstrap-profile','bootstrap-profile.mjs'],['fleet-scheduler','fleet-scheduler.mjs']]){
    assert.equal(pkg.exports['./'+name],'./'+target);
    assert.ok(members.includes(target));
    assert.ok(members.includes(name+'.test.mjs'));
  }
  for(const name of ['bootstrap-import.mjs','bootstrap-import.test.mjs','compose-inventory.mjs',
    'compose-host.mjs','compose-entry.mjs','compose-transport.mjs','compose-start-evidence.mjs',
    'compose-attached-guard.mjs','compose-lifecycle.mjs','compose-composition.mjs','compose-custody.mjs',
    'compose-handoff.mjs','compose-identity.mjs','compose-isolation.mjs'])
    assert.ok(!members.includes(name),name);
  assert.ok(members.includes('native-host.mjs')&&members.includes('WindowsSupervisor.cs'));
});
test('release rejects approval for older guidance with the same permanent prompt',()=>{
  const f=fixture();
  const current=f.files.get('source/BOOTSTRAP.md');
  const previous=Buffer.from(text('BOOTSTRAP.md').replace(/\n## Offline scheduling\n[\s\S]*?(?=\n## Operator-only GitHub App access\n)/,''));
  const prompt=b=>b.toString().split('\n').filter(line=>line.startsWith('> '));
  assert.notDeepEqual(previous,current);
  assert.deepEqual(prompt(previous),prompt(current));
  f.files.set('source/BOOTSTRAP.md',previous);
  const old=releaseCommand(['preview'],f.io);
  assert.equal(old.state,'preview');
  assert.notEqual(old.tree,f.meta.tree);
  Object.assign(f.item,{tree:old.tree,archive:old.archive,manifest:old.manifest});
  f.checks.tree=old.tree;
  const stale=f.seal();
  f.files.set('source/BOOTSTRAP.md',current);
  assert.equal(f.run('prepare',stale).state,'held');
  assert.deepEqual(f.calls,[]);
});
