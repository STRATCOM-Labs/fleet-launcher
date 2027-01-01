// Synthetic ports only. No entry, worker, supervisor or package is loaded.
import test,{mock,after} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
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
const sharedTripwire=globalThis[Symbol.for('fleet-launcher.test.shared-tripwire')];
let attempts=0;
if(sharedTripwire!==undefined){
  assert.ok(Object.isFrozen(sharedTripwire));
  assert.equal(typeof sharedTripwire.spawn,'function');
  assert.equal(typeof sharedTripwire.connect,'function');
  assert.equal(processes.spawn,sharedTripwire.spawn);
  assert.equal(net.Socket.prototype.connect,sharedTripwire.connect);
}else{
  function deny(){attempts++;throw Error('denied');}
  for(const [target,methods] of [
    [processes,['fork','spawn','spawnSync','exec','execSync','execFile','execFileSync']],
    [processes.ChildProcess.prototype,['spawn']],[net.Socket.prototype,['connect']],
    [net.Server.prototype,['listen']],[http,['request','get']],[https,['request','get']],
    [tls,['connect']],[dns,['lookup','resolve']],[dgram,['createSocket']],[globalThis,['fetch']]
  ])for(const method of methods)mock.method(target,method,deny);
  syncBuiltinESMExports();
  after(()=>{mock.restoreAll();syncBuiltinESMExports();assert.equal(attempts,0);});
}

const {composePreview,preflight}=await import('./bootstrap-profile.mjs');
const sha=x=>createHash('sha256').update(x).digest('hex');
const json=x=>Buffer.from(JSON.stringify(x)+'\n');
const commit=sha('main').slice(0,40);
const version='1.2.10';
const entry='fixture-only.mjs';
const projection=(e,files)=>sha(json([e,...files.map(([k])=>k).sort()]));
function members(){
  return [['BOOTSTRAP.md',Buffer.from('synthetic instructions')],[entry,Buffer.from('inert bytes')],
    ['fixture/data.json',Buffer.from('{}')]];
}
function rig(backend='compose',profile='opencode-go'){
  const compose=backend==='compose';
  const files=members();
  const app=composePreview(version,commit,files);
  const native={state:'confirmed',version,commit,tree:sha('native').slice(0,40),
    archive:sha('native package'),manifest:sha('native inventory')};
  const item=compose?app:native;
  const grant={backend,profile,profilePin:sha('protected policy'),version,commit,tree:item.tree,
    entry:compose?entry:null,archive:item.archive,manifest:item.manifest,
    identity:compose?item.identity:sha(json(['fleet-launcher/native/v1',version,commit,item.tree,item.archive,item.manifest])),
    checks:sha('successful main matrix'),publication:sha('final publication')};
  const policy={backend,profile,profilePin:grant.profilePin,host:'win32',site:profile==='opencode-go'?'home':'work',
    provider:profile==='opencode-go'?'opencode':'anthropic',worker:compose?'linux':'native',
    network:compose?'none':'native',includedOnly:true,fallback:false,main:commit,latest:version,minimum:'1.2.9',
    approval:sha(json(grant)),projection:compose?projection(entry,files):null,issued:99,expires:110};
  const artifact={name:app.name,archive:Buffer.from(app.bytes),manifest:Buffer.from(app.index),files};
  const x={args:[backend,profile],policy,grant,artifact,native,now:100,approved:true,current:true,events:[]};
  const hit=name=>x.events.push(name);
  x.controller=new AbortController();
  policy.signal=x.controller.signal;
  x.io={
    signal:x.controller.signal,
    inspect(){hit('inspect');return Object.freeze({...policy});},
    review(){hit('review');return x.raw??json(grant);},
    approved(snapshot,row){hit('approved');return x.approved&&snapshot.signal===x.controller.signal&&row.commit===snapshot.main;},
    compose(){hit('compose');return artifact;},
    native(){hit('native');return native;},
    current(snapshot,row,source){hit('current');return x.current&&snapshot.signal===x.controller.signal&&source===(compose?artifact:native);},
    now(){return x.now;}
  };
  x.run=()=>preflight(x.args,Object.freeze(x.io));
  x.repin=()=>{policy.approval=sha(json(grant));};
  return x;
}
function held(x){assert.deepEqual(x.run(),{state:'held'});}
for(const [backend,profile] of [['compose','opencode-go'],['native','opencode-go'],['native','claude-enterprise']]){
  test('explicit selection '+backend+' '+profile,()=>{
    const x=rig(backend,profile);
    delete x.io[backend==='compose'?'native':'compose'];
    assert.deepEqual(x.run(),{state:'verified',backend,profile,version,commit,identity:x.grant.identity});
    assert.deepEqual(x.events,['inspect','review','approved',backend,'current']);
  });
  for(const key of ['profilePin','commit','version','profile','backend']){
    test(backend+' '+profile+' pinned mismatch '+key,()=>{
      const x=rig(backend,profile);
      x.grant[key]=key==='version'?'1.2.9':key==='commit'?sha('other').slice(0,40):sha('foreign');
      x.repin();held(x);assert.ok(!x.events.includes(backend));
    });
  }
  for(const change of ['expired','early','floor','withdrawn','pending','missing','clock','rollback','ambiguity']){
    test(backend+' '+profile+' refuses '+change,()=>{
      const x=rig(backend,profile);
      if(change==='expired')x.now=110;
      if(change==='early')x.now=98;
      if(change==='floor')x.policy.minimum='1.3.0';
      if(change==='withdrawn')x.current=false;
      if(change==='pending')x.approved=false;
      if(change==='missing')delete x.io[backend];
      if(change==='clock'||change==='rollback')x.io.current=()=>{x.now=change==='clock'?110:99;return true;};
      if(change==='ambiguity')x.io[backend]=()=>{throw Error('stop');};
      held(x);
      assert.ok(!x.events.includes(backend==='native'?'compose':'native'));
    });
  }
}
for(const [key,value] of Object.entries({host:'linux',site:'work',worker:'win32',network:'bridge',
  provider:'other',includedOnly:false,fallback:true,extra:'script',approval:sha('revoked')})){
  test('scope '+key,()=>{const x=rig();x.policy[key]=value;held(x);assert.ok(!x.events.includes('compose'));});
}
for(const [i,args] of [[],['compose'],['COMPOSE','opencode-go'],['compose','claude-enterprise'],
  ['compose','opencode-go','--profile=other'],['compose','opencode-go\n'],['native','opencode-go'],
  ['compose','../other'],['compose',{}],new Proxy(['compose','opencode-go'],{})].entries()){
  test('reject selector '+i,()=>{const x=rig();x.args=args;held(x);assert.ok(!x.events.includes('compose'));});
}
test('injected profile accessor is never called',()=>{
  const x=rig();let hit=false;
  Object.defineProperty(x.args,'1',{get(){hit=true;return 'opencode-go';}});
  held(x);assert.equal(hit,false);
});
test('alternate profile cannot enter Compose even if all labels agree',()=>held(rig('compose','claude-enterprise')));
test('review duplicate key remains disputed even if pinned',()=>{
  const x=rig();
  x.raw=Buffer.from(json(x.grant).toString().replace('{','{"profile":"other",'));
  x.policy.approval=sha(x.raw);held(x);
});
test('reproducible, separately named and domain bound',()=>{
  const p=composePreview(version,commit,members());
  assert.equal(p.state,'preview');
  assert.equal(p.name,'fleet-launcher-compose-v1.2.10.zip');
  assert.deepEqual(p,composePreview(version,commit,members().reverse()));
  assert.equal(p.bytes.readUInt32LE(),0x04034b50);
  assert.equal(p.bytes.readUInt32LE(p.bytes.length-22),0x06054b50);
  assert.equal(sha(p.bytes),p.archive);
  assert.equal(sha(p.index),p.manifest);
  assert.notEqual(p.identity,composePreview(version,sha('next head').slice(0,40),members()).identity);
  assert.notEqual(p.identity,composePreview('1.2.11',commit,members()).identity);
  assert.notEqual(p.identity,rig('native').grant.identity);
});
for(const k of ['0.10.0','1.2.9-beta','01.1.1','latest','2.3','1.2.10+debug']){
  test('non-adoptable version '+k,()=>{
    assert.equal(composePreview(k,commit,members()).state,'held');
    const x=rig();x.policy.minimum='0.1.0';x.policy.latest=x.grant.version=k;x.repin();held(x);
  });
}
for(const bad of ['../tool.mjs','D:/file','/root','a\\file','con.txt','a/.','d//a','a:b','a./b',
  'file.','a/../b','file\0','File\r','~1','bad name','NUL','aux.xyz','lib/lpt2.txt','bootSTRAP.md',
  'fixture','fixture/data.json/child','fixture/data.json','worker.cs','NATIVE-HOST.MJS','operator-entry.mjs']){
  test('deny path '+JSON.stringify(bad),()=>{
    const files=members();files.push([bad,Buffer.from('x')]);
    assert.deepEqual(composePreview(version,commit,files),{state:'held'});
  });
}
for(const key of ['name','archive','manifest','files','extra','missing','entry','tree','identity','native']){
  test('artifact substitution '+key,()=>{
    const x=rig(key==='native'?'native':'compose');
    if(key==='native')x.native.manifest=sha('swapped');
    if(key==='name')x.artifact.name='fleet-launcher-v1.2.10.zip';
    if(key==='archive'||key==='manifest')x.artifact[key][5]^=1;
    if(key==='files')x.artifact.files[1][1][0]^=1;
    if(key==='extra')x.artifact.files.push(['another.mjs',Buffer.from('x')]);
    if(key==='missing')x.artifact.files.pop();
    if(key==='entry')x.grant.entry='../outside.mjs';
    if(key==='tree')x.grant.tree=sha('wrong').slice(0,40);
    if(key==='identity')x.grant.identity=sha('different');
    x.repin();held(x);
  });
}
test('stale image of an artifact after custody check',()=>{
  const x=rig();x.io.current=()=>{x.artifact.archive[0]^=1;return true;};held(x);
});
test('preflight result carries no executable, client or credentials',()=>{
  const r=rig().run();assert.equal(r.state,'verified');assert.ok(Object.isFrozen(r));
  assert.deepEqual(Object.keys(r),['state','backend','profile','version','commit','identity']);
  assert.equal(attempts,0);
  if(sharedTripwire!==undefined){
    assert.equal(processes.spawn,sharedTripwire.spawn);
    assert.equal(net.Socket.prototype.connect,sharedTripwire.connect);
  }
});

test('approved projection independently binds the relative entry',()=>{
  const x=rig();
  x.artifact.files.push(['alternate.mjs',Buffer.from('inert bytes')]);
  const a=composePreview(version,commit,x.artifact.files);
  x.artifact.archive=a.bytes;x.artifact.manifest=a.index;
  for(const key of ['archive','manifest','identity','tree'])x.grant[key]=a[key];
  x.policy.projection=projection(entry,x.artifact.files);
  x.grant.entry='alternate.mjs';x.repin();held(x);
});
test('unchanged package approval cannot widen the authorized member list',()=>{
  const x=rig();
  x.policy.projection=projection(entry,members().slice(0,2));held(x);
});
test('absent protected profile projection',()=>{
  const x=rig();delete x.policy.projection;held(x);
});
test('buffer coercion hooks cannot substitute approved contents',()=>{
  const x=rig();let calls=0;
  const saved=x.artifact.files[1][1];
  const bad=Buffer.from('unapproved');
  bad.valueOf=()=>{calls++;return saved;};
  x.artifact.files[1][1]=bad;
  held(x);assert.equal(calls,0);
});
test('ambiguous directory casing',()=>{
  const files=members();files.push(['Fixture/second.json',Buffer.from('x')]);
  assert.deepEqual(composePreview(version,commit,files),{state:'held'});
});
for(const k of ['archive','manifest','files','approval','args']){
  test('last sample cannot substitute '+k,()=>{
    const x=rig();const raw=json(x.grant);x.raw=raw;
    let count=0;x.io.now=()=>{
      if(++count===2){
        if(k==='files')x.artifact.files[1][1][0]^=1;
        else if(k==='approval')raw[0]^=1;
        else if(k==='args')x.args[0]='native';
        else x.artifact[k][0]^=1;
      }
      return 100;
    };
    held(x);
  });
}
test('only affirmative synchronous authority can verify',()=>{
  for(const key of ['approved','current']){
    const x=rig();
    x.io[key]=async()=>true;
    held(x);
  }
});
test('compose preview bounds and mutable shared memory',()=>{
  for(const files of [[],new Array(513),members().concat([['x',Buffer.from(new SharedArrayBuffer(1))]])]){
    assert.deepEqual(composePreview(version,commit,files),{state:'held'});
  }
});


for(const [backend,profile] of [['compose','opencode-go'],['native','opencode-go'],['native','claude-enterprise']]){
  for(const restore of [false,true]){
    test('final clock withdrawal '+backend+' '+profile+(restore?' then restoration':''),()=>{
      const x=rig(backend,profile);
      let samples=0;
      x.io.now=()=>{
        if(++samples===2){
          assert.equal(x.events.at(-1),'current');
          x.approved=false;
          x.current=false;
          x.controller.abort();
          if(restore){
            x.approved=true;
            x.current=true;
          }
        }
        return 100;
      };
      const result=x.run();
      assert.equal(samples,2);
      assert.equal(x.controller.signal.aborted,true);
      assert.equal(x.current,restore);
      assert.deepEqual(result,{state:'held'});
      assert.deepEqual(x.events,['inspect','review','approved',backend,'current']);
    });
  }
}

for(const [backend,profile] of [['compose','opencode-go'],['native','opencode-go'],['native','claude-enterprise']]){
  for(const port of ['inspect','start','review','approved',backend,'current','end']){
    test('rejected reply '+backend+' '+profile+' '+port,()=>{
      const x=rig(backend,profile);
      let calls=0,samples=0;
      function reject(){
        calls++;
        return Promise.reject(Error('synthetic unavailable'));
      }
      if(port==='start'||port==='end')x.io.now=()=>++samples===(port==='start'?1:2)?reject():100;
      else x.io[port]=reject;
      held(x);
      assert.equal(calls,1);
      assert.ok(!x.events.includes(backend==='native'?'compose':'native'));
    });
  }
}
for(const port of ['inspect','now','review','approved','compose','current','native']){
  test('never assimilate a thenable from '+port,()=>{
    const x=rig(port==='native'?'native':'compose');
    let reads=0,calls=0;
    x.io[port]=()=>({get then(){reads++;return ()=>{calls++;};}});
    held(x);
    assert.deepEqual([reads,calls],[0,0]);
  });
}
test('discard rejected native promise without invoking overridden then or catch',()=>{
  const x=rig();
  let reads=0;
  x.io.compose=()=>{
    const p=Promise.reject(Error('synthetic unavailable'));
    for(const k of ['then','catch'])Object.defineProperty(p,k,{get(){reads++;throw Error('forbidden');}});
    return p;
  };
  held(x);
  assert.equal(reads,0);
});

for(const denial of ['absent','revoked','snapshot','operator','fake','proxy','accessor','shadow','replaced']){
  test('withdrawal identity '+denial,()=>{
    const x=rig();
    const signal=x.controller.signal;
    let hits=0;
    if(denial==='absent')delete x.io.signal;
    if(denial==='revoked')x.controller.abort();
    if(denial==='snapshot')x.policy.signal=new AbortController().signal;
    if(denial==='operator')x.io.signal=new AbortController().signal;
    if(denial==='fake')x.io.signal=x.policy.signal={aborted:false};
    if(denial==='proxy')x.io.signal=x.policy.signal=new Proxy(signal,{});
    if(denial==='accessor')Object.defineProperty(x.io,'signal',{get(){hits++;return signal;}});
    if(denial==='shadow'){
      Object.defineProperty(signal,'aborted',{get(){hits++;return false;}});
      x.io.current=()=>{x.controller.abort();return true;};
    }
    if(denial==='replaced')x.io.current=()=>{
      x.controller.abort();
      x.controller=new AbortController();
      x.policy.signal=x.controller.signal;
      return true;
    };
    held(x);
    assert.equal(hits,0);
    if(!['shadow','replaced'].includes(denial))assert.ok(!x.events.includes('compose'));
  });
}
test('approval withdrawal before artifact lookup stops at approval',()=>{
  const x=rig();
  x.io.approved=()=>{x.controller.abort();return true;};
  held(x);
  assert.ok(!x.events.includes('compose'));
});
test('withdrawn original signal cannot resume after restoration',()=>{
  const x=rig();let n=0;
  x.io.now=()=>{if(++n===2)x.controller.abort();return 100;};
  held(x);
  held(x);
  assert.equal(x.events.filter(e=>e==='compose').length,1);
});


