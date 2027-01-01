// Synthetic ports only. No entry, worker, supervisor or package is loaded.
import test,{mock,after} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {lstatSync,readFileSync} from 'node:fs';
import {syncBuiltinESMExports} from 'node:module';
import processes from 'node:child_process';
import net from 'node:net';
import http from 'node:http';
import https from 'node:https';
import tls from 'node:tls';
import dgram from 'node:dgram';
import dns from 'node:dns';

assert.equal(process.permission.has('child'),false);
assert.equal(process.permission.has('worker'),false);
let attempts=0;
function deny(){attempts++;throw Error('denied');}
for(const [target,methods] of [
  [processes,['fork','spawn','spawnSync','exec','execSync','execFile','execFileSync']],
  [processes.ChildProcess.prototype,['spawn']],[net.Socket.prototype,['connect']],
  [net.Server.prototype,['listen']],[http,['request','get']],[https,['request','get']],
  [tls,['connect']],[dns,['lookup','resolve']],[dgram,['createSocket']],[globalThis,['fetch']]
])for(const method of methods)mock.method(target,method,deny);
syncBuiltinESMExports();
after(()=>{mock.restoreAll();syncBuiltinESMExports();assert.equal(attempts,0);});

const {composePreview}=await import('./bootstrap-profile.mjs');
const {simulateImport}=await import('./bootstrap-import.mjs');
const freeze=Object.freeze;
const sha=x=>createHash('sha256').update(x).digest('hex');
const upper=x=>sha(x).toUpperCase();
const json=x=>Buffer.from(JSON.stringify(x)+'\n');
const pin=x=>sha(json(x));
const entry='compose-entry.mjs',inventory='compose-inventory.mjs',home='compose/home.json';
const modules=['claim-ledger.mjs','compose-attached-guard.mjs','compose-backend.mjs',
  'compose-composition.mjs','compose-custody.mjs',entry,'compose-handoff.mjs','compose-host.mjs',
  'compose-identity.mjs','compose-isolation.mjs','compose-lifecycle.mjs','storage.mjs'];
const variant='compose-windows-host/v2';
const runtimes=freeze({
  '22.20.0':'FDDDBF4581E046B8102815D56208D6A248950BB554570B81519A8A5DACFEE95D',
  '22.22.2':'AE1A50511BE58E987483FDBC12125407443926D2D394669ADE2352776E920DD3'
});
// Read separately staged, reviewed sources as bytes. Dynamic imports above
// load only the reviewed selector and the pre-import verifier under test.
const reviewedPins=freeze({
  "claim-ledger.mjs": "7c923cc21536ec8e875abf65665ab5d85506a035d53d16a320474a210da38fde",
  "compose-attached-guard.mjs": "ba3eb3483e8c9a2927f0ccfbc33ac744358c02f7d265c0ab1d693c3005a10717",
  "compose-backend.mjs": "ec6b5ba20ae1f07dc4396840c32a1a1302b8c45775a3995b2df9de844cee2626",
  "compose-composition.mjs": "86c9b09891ca3b695503c5d7fd43a7d7b85975b7a27a529a2214f3ba6c53dfd0",
  "compose-custody.mjs": "93b1fbc27fd8049849dff8e37d06596a31dad748fc95966ae491e1b95c1e706c",
  "compose-entry.mjs": "e90584413fd8fcdcd0e97196c00369097c9311ec19e969c2100038ff004d5b7a",
  "compose-handoff.mjs": "73263ca3a0918d7f3b999c79e6c74a40a94449053039d631d3e9b4f6f75bc100",
  "compose-host.mjs": "1ae7c0aa6820ca74025f8df691295f9098a4975aecd7395e5412289a098765ce",
  "compose-identity.mjs": "561f9d907d86beff17942c768813b95bb3f031661bfffb5baff385c627f168c3",
  "compose-isolation.mjs": "90b314a4a5a5f937db76617c95ca667f8eae6b7db9f545069a441450c1cf26b3",
  "compose-lifecycle.mjs": "7dcce2b85b5537a5373f322f649d612088c98b1c306a52839b5f16a1858fc380",
  "storage.mjs": "118f92a68775289a32d3ed55aa96ded1953d858eade6f62e2fd9a9a9aea2f50e",
  "compose-inventory.mjs": "2f58d1495487ec52833d7d76c676a81742a5ba44d56020f0f99c8f2efc50f43c",
  "compose/home.json": "7af56a48f4b0348d7c19ffb1e6c14b962700b779fd36899d345fa4b961229ea2",
  "BOOTSTRAP.md": "a7187fc0f47043e50ca617ab3e8e80fe1f230d215d61221d2295757a738d714a"
});
const fixtureRoot=new URL('./fixtures/compose-r5/',import.meta.url);
function regular(url,directory){
  const stat=lstatSync(url);
  assert.equal(stat.isSymbolicLink(),false);
  assert.ok(directory?stat.isDirectory():stat.isFile()&&stat.nlink===1);
}
regular(new URL('./fixtures/',import.meta.url),true);
regular(fixtureRoot,true);
regular(new URL('compose/',fixtureRoot),true);
const reviewedBytes=Object.entries(reviewedPins).map(([name,digest])=>{
  const url=new URL(name,fixtureRoot);
  regular(url,false);
  const body=readFileSync(url);
  assert.equal(sha(body),digest,name);
  return [name,body];
});
function fixtureInventory(files,names=modules){
  const lines=names.map(k=>"    '"+k+"':'"+upper(files[k])+"'");
  return Buffer.from([
    '// JS-only v2 source list. The outer approved manifest separately pins this',
    '// inventory. The home profile is authenticated data, never executable code.',
    'export const inventory=Object.freeze({',
    "  variant:'"+variant+"',",
    "  profileDigest:'"+upper(files[home])+"',",
    '  runtimes:Object.freeze({',
    ...Object.entries(runtimes).map(([v,h],i)=>"    '"+v+"':'"+h+"'"+(i?'':',')),
    '  }),','  files:Object.freeze({',lines.join(',\n'),'  })','})',''
  ].join('\n'));
}
const closure=b=>pin([variant,entry,sha(b[entry]),sha(b[inventory]),sha(b['compose-host.mjs'])]);
function provenance(t){
  return pin(['deployment/v2',t.version,t.commit,t.identity,t.checks,t.publication,
    t.profilePin,t.inventoryPin,t.bootstrapPin,t.closure,t.host,t.generation,t.runtime,t.binary,t.issued,t.expires,
    Object.keys(t.ids).sort().map(k=>[k,t.ids[k]])]);
}
function rig(opts={}){
  const b=Object.fromEntries(reviewedBytes.map(([name,body])=>[name,Buffer.from(body)]));
  const original=closure(b);
  opts.change?.(b);
  const files=Object.entries(b);
  const commit=sha('main').slice(0,40),version='1.2.10';
  const a=composePreview(version,commit,files);
  assert.equal(a.state,'preview');
  const source={name:a.name,archive:a.bytes,manifest:a.index,files};
  const r={backend:'compose',profile:'opencode-go',profilePin:sha(b[home]),version,commit,
    tree:a.tree,entry,archive:a.archive,manifest:a.manifest,identity:a.identity,
    checks:sha('approved main checks'),publication:sha('published')};
  const ctl=new AbortController(),signal=ctl.signal;
  const p=freeze({backend:r.backend,profile:r.profile,profilePin:r.profilePin,host:'win32',
    site:'home',provider:'opencode',worker:'linux',network:'none',includedOnly:true,
    fallback:false,main:commit,latest:version,minimum:'1.2.9',approval:pin(r),
    projection:pin([entry,...Object.keys(b).sort()]),issued:20,expires:opts.policyExpires??100,signal});
  const runtime=opts.runtime??'22.20.0';
  const ids=freeze(Object.fromEntries(files.map(([k])=>[k,sha('file identity '+k)])));
  const base={version,commit,identity:a.identity,profilePin:r.profilePin,
    checks:r.checks,publication:r.publication,inventoryPin:reviewedPins[inventory],
    bootstrapPin:reviewedPins['BOOTSTRAP.md'],closure:opts.rebind?closure(b):original,
    host:sha('approved desktop'),generation:3,runtime,binary:runtimes[runtime],ids,issued:30,expires:90};
  const ticket=freeze({...base,provenance:provenance(base)});
  const objects=freeze(Object.fromEntries(files.map(([k,bytes])=>[k,freeze({id:ids[k],bytes})])));
  const x={b,ctl,signal,source,ticket,loads:0,observations:0,samples:0,approved:true,current:true,now:50};
  x.selector={signal,inspect:()=>p,review:()=>json(r),approved:(s,row)=>x.approved&&s===p&&row.identity===a.identity,
    compose:()=>source,current:(s,row,src)=>x.current&&s===p&&src===source,now(){x.samples++;return x.now;}};
  x.simulate=image=>{x.loads++;x.image=image;return true;};
  x.observe=()=>{x.observations++;return x.view;};
  x.view=freeze({ticket,signal,variant,profile:'opencode-go',platform:'win32',arch:'x64',
    target:'linux/amd64',network:'none',delivery:'compose-stdio/v1',inference:'host-mediated',acp:'stdio',
    authenticated:true,signed:true,approved:true,exclusive:true,immutable:true,continuous:true,
    included:true,legacyFenced:true,fallback:false,service:false,directNetwork:false,
    host:ticket.host,generation:3,runtime,binary:runtimes[runtime],provenance:ticket.provenance,
    inventoryPin:ticket.inventoryPin,bootstrapPin:ticket.bootstrapPin,objects,
    simulate:x.simulate});
  x.update=fields=>{x.view=freeze({...x.view,...fields});};
  x.run=()=>simulateImport(freeze({selector:freeze(x.selector),ticket:x.ticket,observe:x.observe,simulate:x.simulate}));
  return x;
}
function replaceTicket(x,fields){
  const t={...x.ticket,...fields};
  x.ticket=freeze({...t,provenance:provenance(t)});
  x.update({ticket:x.ticket,provenance:x.ticket.provenance,
    inventoryPin:x.ticket.inventoryPin,bootstrapPin:x.ticket.bootstrapPin});
}
function denied(x){
  assert.deepEqual(x.run(),{state:'held',executable:false});
  assert.equal(x.loads,0);
}
for(const runtime of Object.keys(runtimes)){
  test('only inert verified image reaches the trusted loader '+runtime,()=>{
    const x=rig({runtime});
    assert.deepEqual(x.run(),{state:'simulated',executable:false});
    assert.equal(x.loads,1);
    assert.ok(Object.isFrozen(x.image)&&Object.isFrozen(x.image.modules));
    assert.deepEqual(Object.keys(x.image).sort(),['entry','identity','modules','signal']);
    assert.equal(x.image.entry,entry);
    assert.equal(x.image.signal,x.signal);
    assert.equal(x.image.identity,x.ticket.identity);
    assert.deepEqual(Object.keys(x.image.modules).sort(),[...modules,inventory].sort());
    for(const k of Object.keys(x.image.modules))assert.equal(x.image.modules[k],x.b[k].toString());
  });
}
for(const [k,v] of Object.entries({variant:'compose-windows-host/v1',profile:'claude-enterprise',
  platform:'linux',arch:'arm64',target:'linux/arm64',network:'host',delivery:'native',acp:'http',
  inference:'direct',authenticated:false,signed:false,approved:false,exclusive:false,immutable:false,
  continuous:false,included:false,legacyFenced:false,fallback:true,service:true,directNetwork:true,
  runtime:'22.22.2',binary:runtimes['22.22.2'],host:sha('other'),generation:4,provenance:sha('foreign'),
  signal:new AbortController().signal,ticket:null,simulate:()=>true,plugin:'external',
  inventoryPin:sha('old inventory'),bootstrapPin:sha('other instructions')})){
  test('reject observation '+k,()=>{const x=rig();x.update({[k]:v});denied(x);});
}
for(const k of ['version','commit','identity','checks','publication','closure','host','generation','profilePin',
  'runtime','binary','issued','expires','provenance','ids','inventoryPin','bootstrapPin']){
  test('substituted protected deployment '+k,()=>{
    const x=rig();
    x.ticket=freeze({...x.ticket,[k]:k==='generation'?4:sha('unrelated')});
    x.update({ticket:x.ticket});denied(x);
  });
}
for(const name of [...modules,inventory,home,'BOOTSTRAP.md']){
  for(const mode of ['missing','other id','other object','bytes']){
    test(mode+' '+name,()=>{
      const x=rig(),objects={...x.view.objects},file=objects[name];
      if(mode==='missing')delete objects[name];
      if(mode==='other id')objects[name]=freeze({...file,id:sha('unrelated')});
      if(mode==='other object')objects[name]=freeze({...file,bytes:Buffer.from(file.bytes)});
      if(mode==='bytes')file.bytes[0]^=1;
      x.update({objects:freeze(objects)});
      denied(x);
    });
  }
}
for(const k of [entry,'compose-host.mjs','compose-handoff.mjs','compose-composition.mjs',home]){
  test('individually repinned '+k+' contradicts inventory',()=>{
    const x=rig({change:b=>{b[k]=Buffer.from('other revision');},rebind:true});
    denied(x);
  });
}
test('internally consistent replacement pair lacks the original joint approval',()=>{
  const x=rig({change:b=>{
    b[entry]=Buffer.from('new entry');b['compose-host.mjs']=Buffer.from('new host');
    b[inventory]=fixtureInventory(b);
  }});
  denied(x);
});
for(const k of ['extra','missing','malformed','trailing code','unknown runtime','other variant']){
  test('reject inventory '+k,()=>{
    const x=rig({change:b=>{
      if(k==='extra')b['plugin.mjs']=Buffer.from('external');
      if(k==='missing')delete b['compose-isolation.mjs'];
      if(k==='malformed')b[inventory]=Buffer.from('malformed');
      if(k==='trailing code')b[inventory]=Buffer.concat([b[inventory],Buffer.from('extra')]);
      if(k==='unknown runtime')b[inventory]=Buffer.from(b[inventory].toString().replace('22.22.2','22.22.3'));
      if(k==='other variant')b[inventory]=Buffer.from(b[inventory].toString().replace('/v2','/v1'));
    },rebind:true});
    denied(x);
  });
}
for(const key of ['inspect','review','approved','compose','current','now']){
  test('synchronous irreversible withdrawal in '+key,()=>{
    const x=rig(),fn=x.selector[key];
    x.selector[key]=(...args)=>{const v=fn(...args);x.ctl.abort();return v;};
    denied(x);
  });
}
for(const k of ['withdraw','replace','alias','rollback','expiry','late bytes','late path','lost approval']){
  test('late change '+k,()=>{
    const x=rig(),original=x.observe;
    x.observe=()=>{
      if(x.observations===1){
        if(k==='withdraw')x.ctl.abort();
        if(k==='replace')x.update({objects:freeze({...x.view.objects})});
        if(k==='alias')x.update({simulate:()=>true});
        if(k==='rollback')x.now=49;
        if(k==='expiry')x.now=90;
        if(k==='late bytes')x.b[entry][0]^=1;
        if(k==='late path')x.source.files[0][1]=Buffer.from('changed');
        if(k==='lost approval')x.update({approved:false});
      }
      return original();
    };
    denied(x);
  });
}
test('loader receives only detached immutable bytes after approval',()=>{
  const x=rig();
  x.simulate=image=>{
    x.loads++;
    const original=x.b[entry].toString();
    x.b[entry].fill(0);
    x.source.files[0][1]=Buffer.from('replacement');
    assert.equal(image.modules[entry],original);
    assert.throws(()=>{image.modules[entry]='replacement';});
    return true;
  };
  x.update({simulate:x.simulate});
  assert.equal(x.run().state,'simulated');
  assert.equal(x.loads,1);
});
test('rejected observation and arbitrary thenable are inert',()=>{
  const x=rig();x.observe=()=>Promise.reject(Error('offline'));denied(x);
  const y=rig();let hits=0;y.observe=()=>({get then(){hits++;return ()=>{};}});
  denied(y);assert.equal(hits,0);
});
test('loader refusal or uncertainty never invokes a fallback',()=>{
  for(const mode of ['throw','promise','hold','withdraw']){
    const x=rig();
    x.simulate=()=>{x.loads++;if(mode==='throw')throw Error('offline');
      if(mode==='promise')return Promise.reject(Error('offline'));
      if(mode==='withdraw')x.ctl.abort();
      return mode!=='hold';};
    x.update({simulate:x.simulate});
    assert.deepEqual(x.run(),{state:'held',executable:false});assert.equal(x.loads,1);
  }
});

for(const [k,v] of Object.entries({version:2,site:'work',backend:'native',profile:'claude-enterprise',
  provider:'other',trust:'live',includedOnly:false,fallback:true,plugin:'external'})){
  test('repinned conflicting home profile '+k,()=>{
    const x=rig({rebind:true,change:b=>{
      const profile=JSON.parse(b[home]);
      profile[k]=v;
      b[home]=Buffer.from(JSON.stringify(profile,null,2)+'\n');
      b[inventory]=fixtureInventory(b);
    }});
    denied(x);
  });
}
test('duplicate profile key with matching digest',()=>{
  const x=rig({rebind:true,change:b=>{
    b[home]=Buffer.from(b[home].toString().replace('{','{"backend":"native",'));
    b[inventory]=fixtureInventory(b);
  }});
  denied(x);
});
for(const k of ['signal','entry','inventory','archive','expiry','backstep']){
  test('final sample '+k,()=>{
    const x=rig(),now=x.selector.now;
    x.selector.now=()=>{
      const n=now();
      if(x.samples===3){
        if(k==='signal')x.ctl.abort();
        if(k==='entry')x.b[entry][0]^=1;
        if(k==='inventory')x.b[inventory][0]^=1;
        if(k==='archive')x.source.archive[0]^=1;
        if(k==='expiry')return 90;
        if(k==='backstep')return 49;
      }
      return n;
    };
    denied(x);assert.equal(x.samples,3);
  });
}
test('aliased physical identities even when deployment fingerprint matches',()=>{
  const x=rig();
  const ids=freeze({...x.ticket.ids,[inventory]:x.ticket.ids[entry]});
  const t={...x.ticket,ids};
  x.ticket=freeze({...t,provenance:provenance(t)});
  const objects=freeze({...x.view.objects,[inventory]:freeze({id:ids[entry],bytes:x.b[inventory]})});
  x.update({objects,ticket:x.ticket,provenance:x.ticket.provenance});
  denied(x);
});
test('failed selector approval cannot be replaced by deployment evidence',()=>{
  const x=rig();x.approved=false;denied(x);
  const y=rig();y.current=false;denied(y);
});
test('never resolve an untrusted plugin or fallback',()=>{
  let reads=0;
  for(const name of ['plugin','native']){
    const x=rig();
    Object.defineProperty(x.selector,name,{get(){reads++;throw Error('forbidden');}});
    denied(x);
  }
  assert.equal(reads,0);
});


const oldInventory='c5aca00b2e63adb8e1ea672758b8622b0f40b3e11f3d525d70ebbb23153c316d';
const oldHost='8ff65f3e7a60a67ff7894a2f590976f5586b9172665b01346a251f2962dd9fdf';
function oldInventoryBytes(b){
  const removed=new Set(['compose-attached-guard.mjs','compose-lifecycle.mjs']);
  const mixed=freeze({...b,'compose-host.mjs':Buffer.from('inert stand-in for superseded host')});
  const text=fixtureInventory(mixed,modules.filter(name=>!removed.has(name))).toString()
    .replace(upper(mixed['compose-host.mjs']),oldHost.toUpperCase());
  const old=Buffer.from(text);
  assert.equal(sha(old),oldInventory);
  return old;
}
test('byte-exact Entry R3 inventory and current Host R7 cannot be combined',()=>{
  const x=rig({change:b=>{b[inventory]=oldInventoryBytes(b);},rebind:true});
  assert.equal(x.ticket.inventoryPin,reviewedPins[inventory]);
  denied(x);
});
test('superseded inventory cannot regain approval through a rewritten deployment proof',()=>{
  const x=rig({change:b=>{b[inventory]=oldInventoryBytes(b);},rebind:true});
  replaceTicket(x,{inventoryPin:oldInventory});
  denied(x);
  assert.equal(x.observations,0);
});
test('an inventory with the new files and the old Host pin is held',()=>{
  const x=rig({change:b=>{
    b[inventory]=Buffer.from(b[inventory].toString().replace(reviewedPins['compose-host.mjs'].toUpperCase(),oldHost.toUpperCase()));
  },rebind:true});
  denied(x);
});
test('the previous deployment proof is insufficient for the current inventory',()=>{
  const x=rig();
  const t=x.ticket;
  const previous=pin(['deployment/v1',t.version,t.commit,t.identity,t.checks,t.publication,
    t.profilePin,t.closure,t.host,t.generation,t.runtime,t.binary,t.issued,t.expires,
    Object.keys(t.ids).sort().map(k=>[k,t.ids[k]])]);
  x.ticket=freeze({...t,provenance:previous});
  x.update({ticket:x.ticket,provenance:previous});
  denied(x);
  assert.equal(x.observations,0);
});
test('the real R4 closure cannot inherit the prior approval window',()=>{
  for(const now of [29,90,91]){
    const x=rig();
    x.now=now;
    denied(x);
  }
  const expired=rig({policyExpires:50});
  denied(expired);
});
test('a later approval check holds when the same snapshot loses current clearance',()=>{
  const x=rig(),observe=x.observe;
  x.observe=()=>{
    if(x.observations===1)x.current=false;
    return observe();
  };
  denied(x);
  assert.equal(x.observations,2);
});
test('clearance changes during the final check cannot be reversed by a restored flag',()=>{
  const x=rig(),current=x.selector.current;
  x.selector.current=(...args)=>{
    if(x.observations===2){
      x.current=false;
      x.ctl.abort();
      x.current=true;
    }
    return current(...args);
  };
  denied(x);
  assert.equal(x.observations,2);
});
test('a repinned bootstrap document cannot replace the original approved instructions',()=>{
  const change=b=>{b['BOOTSTRAP.md']=Buffer.concat([b['BOOTSTRAP.md'],Buffer.from('\nSynthetic added guidance.\n')]);};
  const x=rig({change,rebind:true});
  denied(x);
  const y=rig({change,rebind:true});
  replaceTicket(y,{bootstrapPin:sha(y.b['BOOTSTRAP.md'])});
  denied(y);
  assert.equal(y.observations,0);
});
test('new guard and lifecycle cannot be substituted even with a recomputed inventory',()=>{
  for(const name of ['compose-attached-guard.mjs','compose-lifecycle.mjs']){
    const x=rig({change:b=>{b[name]=Buffer.from('unapproved inert replacement');b[inventory]=fixtureInventory(b);},rebind:true});
    denied(x);
    const y=rig({change:b=>{delete b[name];},rebind:true});
    denied(y);
  }
});

test('the previous exact bootstrap and its approval hold despite an identical permanent prompt',()=>{
  const url=new URL('previous-bootstrap.md',fixtureRoot);
  regular(url,false);
  const old=readFileSync(url);
  assert.equal(sha(old),'0ee73168313a8b4ac8ac0e7b93f0eef8e52222723e89ea56b5ac979d01b33b93');
  const prompt=doc=>doc.toString('utf8').split('\n').filter(line=>line.startsWith('> Follow '));
  const current=reviewedBytes.find(([name])=>name==='BOOTSTRAP.md')[1];
  assert.equal(prompt(old).length,1);
  assert.equal(sha(prompt(old)[0]),'e33b9f0998879b6e5ed0c512df37150da1c0030c73fc73e25c189ef92bdbeefe');
  assert.deepEqual(prompt(old),prompt(current));
  assert.notEqual(sha(old),sha(current));

  const stale=rig();
  replaceTicket(stale,{bootstrapPin:sha(old)});
  denied(stale);
  assert.equal(stale.observations,0);

  const oldBytes=rig({change:b=>{b['BOOTSTRAP.md']=Buffer.from(old);},rebind:true});
  denied(oldBytes);
  const reattested=rig({change:b=>{b['BOOTSTRAP.md']=Buffer.from(old);},rebind:true});
  replaceTicket(reattested,{bootstrapPin:sha(old)});
  denied(reattested);
  assert.equal(reattested.observations,0);
});

test('the frozen merged guide approval holds after the public file count correction',()=>{
  const current=reviewedBytes.find(([name])=>name==='BOOTSTRAP.md')[1];
  const text=current.toString('utf8');
  const currentCount='outside the fifty-eight public files';
  assert.equal(text.split(currentCount).length,2);
  const old=Buffer.from(text.replace(currentCount,'outside the fifty-four public files'));
  assert.equal(sha(old),'e052c89f6f65c542e32e2bcb88cda4583ec567652476851e87cd8a419430fa01');
  const prompt=doc=>doc.toString('utf8').split('\n').filter(line=>line.startsWith('> Follow '));
  assert.equal(prompt(old).length,1);
  assert.deepEqual(prompt(old),prompt(current));

  const oldApproval=rig();
  replaceTicket(oldApproval,{bootstrapPin:sha(old)});
  denied(oldApproval);
  assert.equal(oldApproval.observations,0);

  const oldBytes=rig({change:b=>{b['BOOTSTRAP.md']=Buffer.from(old);},rebind:true});
  denied(oldBytes);
});

const r5JointPin='85512b4cafae472c604b386b41e6547fc7da3d07c955114a53e1942e95549809';
const priorR4Pin='094a33f5b5a3c280667fbdf00a892ad9f5d1da33809e4eac8388c4a031e7eabf';
const priorR7Pin='5decee0359a80c5b988e990720eb27d60b61260d1aac321d79842509cbbbd264';
const priorR4R7JointPin='03cb90dc998815d5cd5126157fa1494f005a8e02a69bd9fc117a36b24ed3c7be';
const hostModule='compose-host.mjs';

function r4InventoryBytes(bytes){
  const r5=bytes.toString('utf8');
  const current=reviewedPins[hostModule].toUpperCase();
  assert.equal(r5.split(current).length,2);
  const r4=Buffer.from(r5.replace(current,priorR7Pin.toUpperCase()));
  assert.equal(sha(r4),priorR4Pin);
  return r4;
}

test('the verified R5 and R8 bytes bind the independent joint pin',()=>{
  const x=rig();
  assert.equal(x.ticket.inventoryPin,reviewedPins[inventory]);
  assert.equal(x.ticket.closure,r5JointPin);
  assert.equal(pin([variant,entry,sha(x.b[entry]),priorR4Pin,priorR7Pin]),priorR4R7JointPin);
  assert.deepEqual(x.run(),{state:'simulated',executable:false});
  assert.equal(x.loads,1);
});

for(const [label,overrides] of [
  ['prior inventory and prior closure',{inventoryPin:priorR4Pin,closure:priorR4R7JointPin}],
  ['prior inventory with current closure',{inventoryPin:priorR4Pin,closure:r5JointPin}],
  ['current inventory with prior closure',{inventoryPin:reviewedPins[inventory],closure:priorR4R7JointPin}]
]){
  test('holds before observation on '+label,()=>{
    const x=rig();
    replaceTicket(x,overrides);
    denied(x);
    assert.equal(x.observations,0);
    assert.equal(x.samples,0);
  });
}

test('exact superseded R4 inventory mixed with exact R8 Host bytes is held',()=>{
  const x=rig({change:b=>{b[inventory]=r4InventoryBytes(b[inventory]);}});
  assert.equal(x.ticket.closure,r5JointPin);
  assert.equal(sha(x.b[hostModule]),reviewedPins[hostModule]);
  denied(x);
});

test('the unchanged R5 inventory cannot validate a different Host',()=>{
  const x=rig({change:b=>{b[hostModule]=Buffer.from('inert substitute host');}});
  assert.equal(x.ticket.closure,r5JointPin);
  assert.equal(sha(x.b[inventory]),reviewedPins[inventory]);
  denied(x);
});

test('superseded exact R4 inventory arriving during the last clock check is held',()=>{
  const x=rig();
  const prior=r4InventoryBytes(x.b[inventory]);
  const now=x.selector.now;
  x.selector.now=()=>{
    const n=now();
    if(x.samples===3)prior.copy(x.b[inventory]);
    return n;
  };
  denied(x);
  assert.equal(x.samples,3);
  assert.equal(sha(x.b[inventory]),priorR4Pin);
});
