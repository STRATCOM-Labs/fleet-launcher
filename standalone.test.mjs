// Entirely in-memory Windows files, console and process events.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { win32 as path } from 'node:path';
import { readFileSync } from 'node:fs';
import { localEntry, workEntry } from './standalone.mjs';

const root='C:\\Program Files\\Fleet Launcher\\Local-v1';
const systemRoot=root;
const digest=value=>createHash('sha256').update(value).digest('hex');
const profiles=['claude-enterprise','opencode-go'];
function fixture(profile,location='system',testLane='alpha'){
  const root=location==='system'?systemRoot:'C:\\Example\\Fleet-Local-v1';
  const files=new Map(), handles=new Map(), calls=[], journal=[];
  let next=1;
  function put(name,data){
    const parent=path.dirname(name);
    if(parent!==name&&!files.has(parent))put(parent);
    const node={data:data===undefined?null:Buffer.from(data),ino:BigInt(next++),dev:1n,nlink:1n};
    files.set(name,node);
    return node;
  }
  function lookup(name){
    if(!files.has(name))throw Object.assign(Error('missing'),{code:'ENOENT'});
    return files.get(name);
  }
  function stat(n){
    return {...n,size:BigInt(n.data?.length??0),isDirectory:()=>n.data===null,
      isFile:()=>n.data!==null,isSymbolicLink:()=>!!n.link};
  }
  const fs={
    lstatSync:name=>stat(lookup(name)),fstatSync:fd=>stat(handles.get(fd)),
    realpathSync:{native:name=>lookup(name).alias??name},
    readdirSync:name=>[...files.keys()].filter(k=>k!==name&&path.dirname(k)===name),
    openSync(name,mode){
      if(mode==='wx'){
        if(files.has(name))throw Object.assign(Error('taken'),{code:'EEXIST'});
        put(name,'');journal.push(name);
      }else assert.equal(mode,'r');
      const fd=next++;handles.set(fd,lookup(name));return fd;
    },
    readSync(fd,buf,offset,length,pos){
      const n=handles.get(fd);
      return n.data.copy(buf,offset,pos,pos+length);
    },
    writeSync(fd,b){handles.get(fd).data=Buffer.from(b);return b.length;},
    fsyncSync(fd){assert.ok(handles.has(fd));},
    closeSync(fd){assert.ok(handles.delete(fd));}
  };
  const entry=profile===profiles[0]?'claude.exe':'opencode.exe';
  const client='C:\\Program Files\\Example\\'+entry;
  const binary=put(client,'synthetic binary bytes');
  const state=root+'\\state';
  const store=put(state);
  const work=root+'\\work\\'+testLane;
  const workspace=put(work);
  const key=n=>n.dev+':'+n.ino;
  const lane={lane:testLane,role:'developer',level:'L2',operation:digest('example operation'),
    workspaceId:key(workspace),config:digest('native-config'),model:'example-small',effort:'standard'};
  const roster={version:1,profile,owner:digest('example owner'),generation:5,client,
    clientId:key(binary),sha256:digest(binary.data),storeId:key(store),lanes:[lane],
    location,rootId:key(lookup(root)),clearanceMs:30000};
  const nativeFor=row=>({supported:true,profile,role:row.role,level:row.level,client:roster.sha256,
    workspaceId:row.workspaceId,config:row.config,model:row.model,effort:row.effort});
  const permit={policy:'',operation:lane.operation,state:'clear',console:digest('console'+testLane),
    parent:440,issued:99900,expires:110000,exclusive:true,legacyClear:true,unreserved:true,
    visible:true,input:true,output:true,attached:false,idle:false,receipt:null,pid:null,
    boot:digest('boot'),bootStart:10000,native:nativeFor(lane),session:null,created:null};
  const io={fs,platform:'win32',parent:440,now:()=>100000,interactive:()=>true,
    packageDir:'C:\\Example\\release',uptime:()=>90,tick:()=>1000,
    nonce:()=>digest('random launch nonce'),
    spawn(file,args,options){
      const child=Object.assign(new EventEmitter(),{pid:810,exitCode:null,signalCode:null});
      calls.push({file,args,options,child});
      queueMicrotask(()=>child.emit('spawn'));
      return child;
    }};
  const args=['open',profile,lane.role,lane.level,lane.lane,''];
  if(location!=='system')args.push(location);
  const writePermit=()=>put(root+'\\'+testLane+'.permit',JSON.stringify(permit));
  function pin(){
    const body=JSON.stringify(roster);
    args[5]=permit.policy=digest(body);
    put(root+'\\roster.json',body);
    put(root+'\\roster.sha256',args[5]);
    writePermit();
  }
  pin();
  function present(origin=true){
    const bytes=lookup(state+'\\'+testLane+'.started').data;
    Object.assign(permit,{state:'present',issued:100000,expires:110000,receipt:digest(bytes),pid:810,attached:true,idle:true,
      session:digest('original-session'+testLane),created:100000});
    const {policy,operation,boot,bootStart,receipt,pid,session,created}=permit;
    const originName=root+'\\'+testLane+'.origin';
    if(origin&&!files.has(originName))put(originName,JSON.stringify({policy,operation,boot,bootStart,
      receipt,pid,session,created}));
    writePermit();
  }
  const run=(argv=args)=>localEntry(argv,io);
  const status=()=>run(['status',...args.slice(1)]);
  return {nativeFor,fs,files,handles,calls,journal,put,lookup,io,client,binary,state,store,work,workspace,
    roster,lane,permit,args,writePermit,pin,present,run,status};
}
function refused(r){
  assert.deepEqual(r,{state:'held'});
  assert.ok(Object.isFrozen(r));
}
for(const profile of profiles){
  test(profile+' local request uses a direct interactive console and no automatic work',async()=>{
    const p=fixture(profile);
    refused(await p.status());
    assert.equal(p.journal.length,0);
    const first=await p.run();
    assert.deepEqual(first,{state:'requested'});
    assert.equal(p.calls.length,1);
    const {file,args,options}=p.calls[0];
    assert.equal(file,p.client);
    assert.deepEqual(args,[]);
    assert.equal(options.stdio,'inherit');
    assert.equal(options.shell,false);
    assert.equal(options.windowsHide,false);
    assert.equal(options.detached,false);
    assert.equal(options.cwd,p.work);
    assert.deepEqual(Object.keys(options.env).sort(),[
      'HOMEDRIVE','HOMEPATH','LOGONSERVER','PATH','SYSTEMDRIVE','SYSTEMROOT','TEMP',
      'TMP','USERDOMAIN','USERNAME','USERPROFILE','WINDIR'
    ]);
    for(const [name,value] of Object.entries(options.env))
      assert.equal(value,name==='SYSTEMDRIVE'?'C:':['WINDIR','SYSTEMROOT'].includes(name)?'C:\\Windows':'');
    assert.equal(p.handles.size,0);
    refused(await p.status());
    refused(await p.run());
    p.present();
    assert.deepEqual(await p.status(),{state:'ready'});
    assert.deepEqual(await p.run(),{state:'skipped'});
    assert.equal(p.calls.length,1);
    p.calls[0].child.exitCode=0;
    p.calls[0].child.emit('exit',0,null);
    refused(await p.run());
    assert.equal(p.calls.length,1);
  });
  test(profile+' clear lane competes once and does not infer a session from a pid',async()=>{
    const p=fixture(profile);
    const result=await Promise.all([p.run(),p.run()]);
    assert.deepEqual(result.map(r=>r.state).sort(),['held','requested']);
    assert.equal(p.calls.length,1);
    refused(await p.run());
    assert.equal(p.calls.length,1);
  });
  test(profile+' invalid selection, script arguments and path overrides cannot reach the client',async()=>{
    for(const [i,value] of [[0,'start'],[1,profiles.find(k=>k!==profile)],[2,'approver'],
      [3,'L2+'],[4,'..'],[4,'other'],[4,'aux'],[5,digest('other')]]){
      const p=fixture(profile),args=[...p.args];args[i]=value;
      refused(await p.run(args));
      assert.equal(p.journal.length+p.calls.length,0);
    }
    const p=fixture(profile);
    for(const extra of ['--print','-p','--model','--prompt','--help','--','--demo'])
      refused(await p.run([...p.args,extra]));
    assert.equal(p.journal.length+p.calls.length,0);
  });
  test(profile+' exact external policy, client and console required before acquisition',async()=>{
    for(const mutate of [
      p=>p.io.platform='linux',p=>p.io.interactive=()=>false,p=>p.io.parent++,
      p=>p.io.now=()=>200000,p=>p.io.now=()=>99899,
      p=>p.put(root+'\\roster.sha256',digest('wrong')),
      p=>p.put(root+'\\roster.json','{}'),
      p=>p.put(p.client,'substitute'),p=>p.put(p.client,p.binary.data),
      p=>p.binary.data=Buffer.from('changed'),p=>p.binary.nlink=2n,
      p=>p.lookup(root).link=true,p=>p.store.alias=p.work,p=>p.put(p.state),
      p=>p.put(p.work),p=>p.put(p.work+'\\unknown','untrusted'),
      p=>p.put(p.state+'\\alpha.claim','unknown'),p=>p.put(p.state+'\\alpha.started','unknown'),
      p=>p.put(p.state+'\\alpha.ended','unknown')
    ]){
      const p=fixture(profile);mutate(p);
      refused(await p.run());
      assert.equal(p.calls.length,0);
    }
  });
  test(profile+' malformed approved mappings stay held without inherited capabilities',async()=>{
    for(const patch of [{client:'client.cmd'},{client:'C:\\Windows\\cmd.exe'},
      {client:'\\\\host\\share\\app.exe'},{client:'C:\\Bin\\..\\claude.exe'},
      {version:2},{generation:0},{owner:null},{sha256:digest('other')},
      {args:['--print']},{env:{}},{command:'other'},{lanes:[]}]){
      const p=fixture(profile);Object.assign(p.roster,patch);p.pin();
      refused(await p.run());assert.equal(p.calls.length,0);
    }
    const p=fixture(profile);
    p.roster.lanes.push({...p.lane});p.pin();
    refused(await p.run());assert.equal(p.calls.length,0);
  });
  test(profile+' original holds, competing owners and stale or partial permits refuse startup',async()=>{
    for(const patch of [{exclusive:false},{legacyClear:false},{unreserved:false},{state:'held'},
      {operation:digest('replacement')},{policy:digest('replacement')},{visible:false},{input:false},
      {output:false},{parent:1},{console:null},{issued:100001},{expires:100000},{expires:190000},
      {attached:true},{idle:true},{unknown:true},{receipt:digest('lost')},{pid:810}]){
      const p=fixture(profile);Object.assign(p.permit,patch);p.writePermit();
      refused(await p.run());
      assert.equal(p.journal.length+p.calls.length,0);
    }
  });
  test(profile+' lost or conflicting independent readiness cannot produce a skip',async()=>{
    for(const patch of [{receipt:digest('other')},{idle:false},{input:false},{output:false},
      {attached:false},{visible:false},{pid:811},{console:digest('other')},{legacyClear:false}]){
      const p=fixture(profile);assert.equal((await p.run()).state,'requested');
      p.present();Object.assign(p.permit,patch);p.writePermit();
      refused(await p.status());refused(await p.run());assert.equal(p.calls.length,1);
    }
  });
  test(profile+' interrupted acquisition remains spent across new invocations',async()=>{
    for(const step of [1,2,3,4]){
      const p=fixture(profile),sync=p.fs.fsyncSync;
      p.fs.fsyncSync=fd=>{if(p.journal.length===step)throw Error('interrupted');sync(fd);};
      refused(await p.run());
      p.fs.fsyncSync=sync;
      const before=p.calls.length;
      refused(await p.run());
      assert.equal(p.calls.length,before);
      assert.equal(before,step===4?1:0);
    }
  });
  test(profile+' replacement after reservation cannot change the approved launch',async()=>{
    for(const change of [
      p=>p.put(p.client,p.binary.data),p=>p.put(p.state+'\\alpha.claim','changed'),
      p=>{p.permit.legacyClear=false;p.writePermit();},p=>p.io.interactive=()=>false,
      p=>p.io.now=()=>200000,p=>p.put(p.state+'\\alpha.started','unknown')
    ]){
      const p=fixture(profile),sync=p.fs.fsyncSync;
      p.fs.fsyncSync=fd=>{sync(fd);if(p.journal.length===3)change(p);};
      refused(await p.run());refused(await p.run());
      assert.equal(p.calls.length,0);
    }
  });
  test(profile+' immediate error or lost startup acknowledgement never resends',async()=>{
    for(const signal of ['throw','error','exit']){
      const p=fixture(profile);
      let attempts=0;
      p.io.spawn=()=>{
        attempts++;
        if(signal==='throw')throw Error('uncertain');
        const c=new EventEmitter();
        queueMicrotask(()=>c.emit(signal,Error('unconfirmed')));
        return c;
      };
      refused(await p.run());refused(await p.run());
      assert.equal(attempts,1);
    }
  });
  test(profile+' each roster lane needs a distinct approved console and operation',async()=>{
    const p=fixture(profile);
    const other=p.put(root+'\\work\\beta');
    const lane={...p.lane,lane:'beta',role:'advisor',operation:digest('second'),
      workspaceId:other.dev+':'+other.ino};
    p.roster.lanes.push(lane);p.pin();
    assert.equal((await p.run()).state,'requested');
    const args=['open',profile,lane.role,lane.level,lane.lane,p.args[5]];
    const permit={...p.permit,native:p.nativeFor(lane),operation:lane.operation};
    p.put(root+'\\beta.permit',JSON.stringify(permit));
    refused(await p.run(args));
    assert.equal(p.calls.length,1);
  });
  test(profile+' console remains interactive and user-driven after simulated spawn',async()=>{
    const p=fixture(profile),request=p.io.spawn;
    const input=new EventEmitter(),output=[];
    p.io.spawn=(file,args,options)=>{
      const child=request(file,args,options);
      if(options.stdio==='inherit')input.on('keypress',key=>output.push(key));
      return child;
    };
    assert.equal((await p.run()).state,'requested');
    assert.deepEqual(output,[]);
    input.emit('keypress','a');
    assert.deepEqual(output,['a']);
    p.present();
    assert.equal((await p.status()).state,'ready');
    input.emit('keypress','b');
    assert.deepEqual(output,['a','b']);
    assert.equal(p.calls.length,1);
  });
}

for(const profile of profiles){
  test(profile+' two separately approved consoles can hold different roster lanes',async()=>{
    const p=fixture(profile);
    const workspace=p.put(root+'\\work\\beta');
    const lane={...p.lane,lane:'beta',role:'advisor',level:'L3',operation:digest('independent'),
      workspaceId:workspace.dev+':'+workspace.ino};
    p.roster.lanes.push(lane);p.pin();
    assert.equal((await p.run()).state,'requested');
    assert.equal(p.calls.length,1);
    p.io.parent=441;
    p.put(root+'\\beta.permit',JSON.stringify({...p.permit,native:p.nativeFor(lane),parent:441,console:digest('other'),
      operation:lane.operation}));
    const args=['open',profile,lane.role,lane.level,lane.lane,p.args[5]];
    assert.equal((await p.run(args)).state,'requested');
    assert.equal(p.calls.length,2);
    assert.notEqual(p.calls[0].options.cwd,p.calls[1].options.cwd);
    refused(await p.run(args));
    assert.equal(p.calls.length,2);
  });
  test(profile+' a backwards clock at the last start boundary holds without an effect',async()=>{
    const p=fixture(profile);
    let read=0;p.io.now=()=>++read===3?99900:100000;
    refused(await p.run());
    assert.equal(p.calls.length,0);
    refused(await p.run());
    assert.equal(p.calls.length,0);
  });
  test(profile+' a malformed or duplicate policy cannot be approved by a matching digest',async()=>{
    const p=fixture(profile);
    const body=JSON.stringify(p.roster).replace('{"version":1','{"version":2,"version":1');
    p.args[5]=p.permit.policy=digest(body);
    p.put(root+'\\roster.json',body);p.put(root+'\\roster.sha256',p.args[5]);p.writePermit();
    refused(await p.run());assert.equal(p.calls.length+p.journal.length,0);
  });
  test(profile+' a replaced lane store and stale approval never confirm the original',async()=>{
    const p=fixture(profile);
    assert.equal((await p.run()).state,'requested');
    p.present();p.permit.issued=99999;p.writePermit();
    refused(await p.status());
    p.present();p.put(p.state);
    refused(await p.status());refused(await p.run());
    assert.equal(p.calls.length,1);
  });
}

for(const profile of profiles){
  for(const action of ['status','open'])for(const drift of ['expired','backstep']){
    test(profile+' '+action+' rejects '+drift+' during final ownership reads',async()=>{
      const p=fixture(profile);
      assert.equal((await p.run()).state,'requested');
      p.present();
      const lstat=p.fs.lstatSync;
      let clock=100005,hit=false;
      p.io.now=()=>clock;
      p.fs.lstatSync=name=>{
        if(name===p.state+'\\alpha.ended'){
          hit=true;
          clock=drift==='expired'?p.permit.expires:100004;
        }
        return lstat(name);
      };
      const r=action==='open'?await p.run():await p.status();
      assert.equal(hit,true);
      refused(r);
      assert.equal(p.calls.length,1);
    });
  }
}

for(const profile of profiles){
  test(profile+' clear checks native defaults and support before exclusive acquisition',async()=>{
    for(const delta of [{supported:false},{profile:'other'},{role:'other'},{level:'L3'},
      {config:digest('replacement')},{client:digest('other')},{workspaceId:'1:999'},
      {model:'different'},{effort:'high'},{effort:null},{args:[]}]){
      const p=fixture(profile);Object.assign(p.permit.native,delta);p.writePermit();
      refused(await p.run());assert.equal(p.calls.length+p.journal.length,0);
    }
    const p=fixture(profile);
    p.lane.effort=null;p.permit.native.effort=null;p.pin();
    assert.equal((await p.run()).state,'requested');
    p.present();assert.equal((await p.status()).state,'ready');
  });
  test(profile+' readiness requires measured original configuration and incarnation',async()=>{
    for(const delta of [{config:digest('other')},{model:'other'},{level:'L1'},
      {role:'different'},{effort:'minimal'},{supported:false}]){
      const p=fixture(profile);
      assert.equal((await p.run()).state,'requested');
      p.present();Object.assign(p.permit.native,delta);p.writePermit();
      refused(await p.status());refused(await p.run());
      assert.equal(p.calls.length,1);
    }
    for(const delta of [{session:digest('other-session')},{session:null},{created:99990},
      {boot:digest('another-boot')},{bootStart:12000}]){
      const p=fixture(profile);
      assert.equal((await p.run()).state,'requested');
      p.present();Object.assign(p.permit,delta);p.writePermit();
      refused(await p.status());refused(await p.run());
      assert.equal(p.calls.length,1);
    }
  });
  test(profile+' old startup cannot be confirmed after restart with fresh observations',async()=>{
    const p=fixture(profile);
    assert.equal((await p.run()).state,'requested');
    p.present();
    p.io.now=()=>200000;p.io.uptime=()=>10;
    Object.assign(p.permit,{issued:199990,expires:210000,bootStart:190000,boot:digest('new-boot')});
    p.writePermit();
    refused(await p.status());refused(await p.run());
    assert.equal(p.calls.length,1);
    const q=fixture(profile);q.io.uptime=()=>1;
    refused(await q.run());assert.equal(q.calls.length,0);
  });
  test(profile+' missing or substituted independent origin cannot establish readiness',async()=>{
    const p=fixture(profile);
    assert.equal((await p.run()).state,'requested');
    p.present(false);refused(await p.status());refused(await p.run());
    p.present();p.put(root+'\\alpha.origin','{}');
    refused(await p.status());assert.equal(p.calls.length,1);
  });
  test(profile+' elapsed time and permit revocation are checked after the final fence',async()=>{
    for(const failure of ['elapsed','revoke','decrease']){
      const p=fixture(profile);
      assert.equal((await p.run()).state,'requested');
      p.present();
      const lstat=p.fs.lstatSync;
      let tick=1000;
      p.io.tick=()=>tick;
      p.fs.lstatSync=name=>{
        if(name===p.state+'\\alpha.ended'){
          if(failure==='revoke'){p.permit.exclusive=false;p.writePermit();}
          else tick=failure==='elapsed'?11000:999;
        }
        return lstat(name);
      };
      refused(await p.status());assert.equal(p.calls.length,1);
    }
  });
  test(profile+' separately pinned adjacent policy has no path input or automatic fallback',async()=>{
    const p=fixture(profile,'adjacent');
    p.roster.clearanceMs=180000;p.permit.expires=220000;p.pin();
    refused(await p.run(p.args.slice(0,6)));
    refused(await p.run([...p.args.slice(0,6),'C:\\Unapproved']));
    assert.equal(p.calls.length,0);
    assert.equal((await p.run()).state,'requested');
    p.present();assert.equal((await p.status()).state,'ready');
    const q=fixture(profile,'adjacent');q.roster.location='system';q.pin();
    refused(await q.run());assert.equal(q.calls.length,0);
    const other=fixture(profile,'adjacent');other.roster.rootId='1:987';other.pin();
    refused(await other.run());assert.equal(other.calls.length,0);
  });
}

function connected(profile,initiallyEmpty=false){
  const p=fixture(profile);
  const channel=profile===profiles[0]?'claude-channel':'opencode-session';
  const policy={version:1,policy:p.args[5],operation:p.lane.operation,config:p.lane.config,boot:p.permit.boot,
    parent:p.io.parent,refId:'REF_example_branch',queue:digest('approved queue'),channel,limit:1,emptyLimit:1,budget:10,
    issued:99950,expires:109000,...(profile===profiles[0]?{selector:'plugin:example@example'}:{})};
  const save=()=>p.put(root+'\\alpha.delivery',JSON.stringify(policy));
  save();
  const link=Object.assign(new EventEmitter(),{connected:true});
  const args=['work',...p.args.slice(1)];
  const requests=[];
  const e={id:digest('first assignment'),revision:1,task:digest('immutable task'),scope:digest('scope'),
    queue:policy.queue,profile,role:p.lane.role,level:p.lane.level,lane:p.lane.lane,
    operation:digest('task operation'),stage:'ready',owner:null,receipt:null};
  let rev=1,history=initiallyEmpty?[]:[{...e}];
  const head=()=>digest('snapshot'+rev).slice(0,40);
  const plan={change:()=>{},ready:true};
  link.send=(q,cb)=>{
    requests.push(q.method);
    const {method,payload:x,version,owner,serial,request}=q;
    let value;
    if(method==='admit')value={owner,channel,approval:x.approval,enabled:true,supported:true,
      exclusive:true,legacyClear:true,authenticated:true,ledger:true,priorClear:true,
      included:true,fallback:false,quota:true,capacity:true,paused:false};
    if(method==='attach'){
      if(plan.ready)p.present();
      value={owner,session:p.permit.session,receipt:p.permit.receipt};
    }
    if(method==='snapshot')value={head:head(),revision:rev,history:structuredClone(history)};
    if(method==='verify'){
      const {refId,head,digest:body,transition}=x;
      const decision=digest(JSON.stringify({refId,owner,head,digest:body,transition}));
      value={refId,owner,head,digest:body,decision,authenticated:true,historyVerified:true,
        legacyFenced:true,exclusive:true,approved:true,clear:true,products:history.length?[digest('one product')]:[]};
    }
    if(method==='authorize')value={current:true,authorized:true,exclusive:true,legacyClear:true,
      authenticated:true,included:true,fallback:false,capacity:true,quota:true,supported:true,
      paused:false,challenge:x.challenge,cost:10};
    if(method==='space')value=true;
    if(method==='compareAndSet'){
      assert.equal(x.branch.id,policy.refId);
      assert.equal(x.expectedHeadOid,head());
      const doc=JSON.parse(Buffer.from(x.fileChanges.additions[0].contents,'base64'));
      assert.equal(doc.revision,rev+1);
      assert.deepEqual(doc.history.slice(0,-1),history);
      history=doc.history;
      Object.assign(e,history.at(-1));rev++;
      value={state:'committed',head:head()};
    }
    if(method==='deliver'){
      assert.equal(x.session,p.permit.session);
      assert.equal(x.entry.operation,e.operation);
      assert.equal(e.stage,'intent');
      value={state:'queued',binding:x.binding};
    }
    if(method==='observe')value={stage:x.stage,binding:x.binding,previous:x.previous,authenticated:true,
      durable:true,independent:true,receipt:digest('proof'+x.stage),result:x.stage==='complete'?digest('result'):null};
    const reply={version,owner,serial,request,value};
    if(method==='extend')reply.value={...x,authenticated:true,approved:true};
    if(method==='wait'){
      reply.value={state:'awake',owner,ms:x.ms};
      if(initiallyEmpty && requests.filter(m=>m==='wait').length===10){
        history.push({...e});rev++;
      }
    }
    plan.change(method,reply);
    cb();
    link.emit('message',reply);
    return true;
  };
  return {p,plan,link,e,requests,policy,args,save,run:()=>workEntry(args,p.io,link)};
}
for(const profile of profiles){
  for(const reuse of [false,true])test(profile+' bound operator loop '+(reuse?'attaches original':'waits for new identity'),async()=>{
    const s=connected(profile);
    if(reuse){assert.equal((await s.p.run()).state,'requested');s.p.present();}
    assert.deepEqual(await s.run(),{state:'bounded',completed:1});
    assert.equal(s.p.calls.length,1);
    assert.equal(s.requests.filter(m=>m==='deliver').length,1);
    assert.equal(s.e.stage,'complete');
    assert.equal(s.link.listenerCount('message'),0);
  });
  test(profile+' refuses missing, disconnected or substituted local authority before startup',async()=>{
    for(const mode of ['unbound','policy','profile','owner','serial','legacyClear','enabled','priorClear',
      'ledger','exclusive','capacity','quota','paused','included','fallback','supported','channel','approval']){
      const s=connected(profile);
      if(mode==='unbound')s.link.connected=false;
      if(mode==='policy')s.p.files.delete(root+'\\alpha.delivery');
      if(mode==='profile'){s.policy.channel=profile===profiles[0]?'opencode-session':'claude-channel';s.save();}
      s.plan.change=(m,r)=>{
        if(m!=='admit')return;
        if(mode==='owner')r.owner=digest('other');
        if(mode==='serial')r.serial++;
        if(Object.hasOwn(r.value,mode))r.value[mode]=!r.value[mode];
      };
      assert.equal((await s.run()).state,'held',mode);
      assert.equal(s.p.calls.length,0);
      assert.ok(!s.requests.includes('deliver'));
    }
  });
  test(profile+' no handoff on missing origin, changed config, changed policy or watcher loss',async()=>{
    for(const mode of ['requested','config','policy','disconnect','reply','clock','session']){
      const s=connected(profile);
      s.plan.ready=mode!=='requested';
      s.plan.change=(m,r)=>{
        if(m==='attach'&&mode==='session')r.value.session=digest('replacement');
        if(m!=='snapshot'||s.e.stage!=='intent')return;
        if(mode==='config'){s.p.permit.native.config=digest('drift');s.p.writePermit();}
        if(mode==='policy'){s.policy.budget++;s.save();}
        if(mode==='disconnect')s.link.emit('disconnect');
        if(mode==='reply')r.request=digest('prior');
        if(mode==='clock')s.p.io.now=()=>109000;
      };
      assert.equal((await s.run()).state,'held',mode);
      assert.equal(s.p.calls.length,1);
      assert.ok(!s.requests.includes('deliver'));
    }
  });
}

for(const profile of profiles){
  test(profile+' permanent bootstrap text selects only the independently configured local profile',async()=>{
    const docs=readFileSync(new URL('./BOOTSTRAP.md',import.meta.url),'utf8');
    const exact="Follow https://github.com/STRATCOM-Labs/fleet-launcher/blob/main/BOOTSTRAP.md for this machine. Resolve main once and verify independent approval for that exact revision. Read the instructions and code at that same revision. Use the existing approved local profile to set up or refresh eligible lanes and continue authorized queue work. Preserve sessions, assignments, receipts and holds. Stop on any missing approval or uncertain state.";
    assert.deepEqual(docs.split('\n').filter(l=>l.startsWith('>')),['> '+exact]);
    assert.ok(docs.includes('## One request for either machine\n\n> '+exact+'\n'));
    const s=connected(profile);
    assert.equal(s.args[1],profile);
    assert.equal((await workEntry([...s.args,exact],s.p.io,s.link)).state,'held');
    assert.equal(s.p.calls.length,0);
    assert.equal((await s.run()).completed,1);
    assert.deepEqual(s.p.calls[0].args,profile===profiles[0]?['--channels','plugin:example@example']:[]);
    assert.equal(s.e.profile,profile);
  });
  test(profile+' real ledger rejects bad evidence, lost intent and lost terminal replies',async()=>{
    for(const mode of ['verify','legacy','branch','intent','complete','intent-conflict','pickup']){
      const s=connected(profile);
      s.plan.change=(m,r)=>{
        if(m==='verify' && mode==='verify')r.value.decision=digest('other');
        if(m==='verify' && mode==='legacy')r.value.legacyFenced=false;
        if(m==='compareAndSet' && mode==='branch')r.value.head='0'.repeat(40);
        if(m==='compareAndSet' && s.e.stage===mode)r.value={state:'unknown'};
        if(m==='compareAndSet' && s.e.stage==='intent' && mode==='intent-conflict')r.value={state:'conflict'};
      };
      assert.equal((await s.run()).state,'held',mode);
      assert.equal(s.requests.filter(m=>m==='deliver').length,['complete','pickup'].includes(mode)?1:0);
      if(['legacy','verify'].includes(mode))assert.equal(s.p.calls.length,0);
    }
  });
  test(profile+' an inherited channel is single-use even if the original call is interrupted',async()=>{
    const s=connected(profile);
    const both=await Promise.all([s.run(),s.run()]);
    assert.equal(both.filter(r=>r.state==='held').length,1);
    assert.equal(s.p.calls.length,1);
    assert.equal(s.requests.filter(m=>m==='admit').length,1);
    assert.equal((await s.run()).state,'held');
    assert.equal(s.requests.filter(m=>m==='deliver').length,1);
  });
}

for(const profile of profiles){
  test(profile+' original session can be busy only during a bound observation interval',async()=>{
    for(const mode of ['initial','during','still-busy']){
      const s=connected(profile);
      s.plan.change=(m,r)=>{
        if((mode==='initial' && m==='attach') || (mode!=='initial' && m==='deliver')){
          s.p.permit.idle=false;s.p.writePermit();
        }
        if(mode==='during' && m==='observe' && r.value.stage==='complete'){
          s.p.permit.idle=true;s.p.writePermit();
        }
      };
      const out=await s.run();
      assert.equal(out.state,mode==='during'?'bounded':'held',mode);
      assert.equal(s.requests.filter(m=>m==='deliver').length,mode==='initial'?0:1);
      if(mode==='still-busy')assert.equal(s.e.stage,'pickup');
    }
  });
}

for(const profile of profiles){
  test(profile+' original session label cannot conceal replacement of all startup evidence',async()=>{
    const s=connected(profile);
    let changed=false;
    s.plan.change=m=>{
      if(m!=='snapshot'||s.e.stage!=='intent'||changed)return;
      changed=true;
      const name=s.p.state+'\\alpha.started';
      const proof=JSON.parse(s.p.lookup(name).data);
      proof.pid++;
      const altered=JSON.stringify(proof);
      s.p.put(name,altered);
      const origin=root+'\\alpha.origin';
      const first=JSON.parse(s.p.lookup(origin).data);
      s.p.put(origin,JSON.stringify({...first,pid:proof.pid,receipt:digest(altered)}));
      Object.assign(s.p.permit,{pid:proof.pid,receipt:digest(altered)});
      s.p.writePermit();
    };
    assert.equal((await s.run()).state,'held');
    assert.ok(changed && !s.requests.includes('deliver'));
  });
}

for(const profile of profiles){
  test(profile+' withdrawal of ledger clearance at the last read fences the intent',async()=>{
    const s=connected(profile);
    let authorized=false;
    s.plan.change=(m,r)=>{
      if(s.e.stage==='intent' && m==='authorize')authorized=true;
      if(authorized && m==='verify')r.value.clear=false;
    };
    assert.equal((await s.run()).state,'held');
    assert.ok(authorized && !s.requests.includes('deliver'));
  });
}

function advanceTime(s,now,elapsed=now-100000){
  s.p.io.now=()=>now;
  s.p.io.tick=()=>1000+elapsed;
  s.p.io.uptime=()=>(now-10000)/1000;
  Object.assign(s.p.permit,{issued:now,expires:now+20000});
  s.p.writePermit();
}
function successor(s,reply,previous,sequence,issued,delta={}){
  const {version,owner,serial,request}=reply;
  const original=digest(JSON.stringify(s.policy));
  const evidence={version,original,previous:previous??original,owner,session:s.p.permit.session,
    sequence,request,issued,expires:issued+300000,...delta};
  const bytes=JSON.stringify(evidence);
  const renewal=digest(bytes);
  s.p.put(root+'\\alpha.renewal-'+owner+'-'+sequence,bytes);
  s.link.emit('message',{version,owner,serial,request,renewal});
  return renewal;
}
for(const profile of profiles){
  test(profile+' final pre-spawn clock carries every sample, including five millisecond regression',async()=>{
    for(const mode of ['backstep','elapsed','valid']){
      const s=connected(profile);
      let samples=0;
      const afterFences=()=>s.p.journal.length===3;
      s.p.io.now=()=>{
        if(!afterFences())return samples?100020:100000;
        samples++;
        return mode==='backstep'&&samples===5?100005:100000+samples*3;
      };
      let ticks=0;
      s.p.io.tick=()=>afterFences()?(++ticks===5&&mode==='elapsed'?1005:1000+ticks*3):(ticks?1020:1000);
      s.plan.change=(m,r)=>{
        if(m==='attach'){
          s.p.permit.created=100017;s.p.permit.issued=100020;
          s.p.writePermit();
          const name=root+'\\alpha.origin';
          const origin=JSON.parse(s.p.lookup(name).data);
          s.p.put(name,JSON.stringify({...origin,created:100017}));
        }
      };
      const out=await s.run();
      assert.equal(s.p.calls.length,mode==='valid'?1:0,mode);
      if(mode==='valid'){
        assert.equal(JSON.parse(s.p.lookup(s.p.state+'\\alpha.started').data).before,100015);
        assert.equal(out.completed,1);
      }else assert.equal(out.state,'held');
    }
  });
  test(profile+' extended terminal observation renews twice under the same owner without a resend',async()=>{
    const s=connected(profile);
    s.plan.change=(m,r)=>{
      if(m!=='observe'||r.value.stage!=='complete')return;
      advanceTime(s,105000);
      const first=successor(s,r,null,1,105000);
      advanceTime(s,390000);
      successor(s,r,first,2,390000);
      advanceTime(s,450000);
    };
    assert.deepEqual(await s.run(),{state:'bounded',completed:1});
    for(const method of ['admit','attach','deliver'])assert.equal(s.requests.filter(m=>m===method).length,1);
    assert.equal(s.requests.filter(m=>m==='compareAndSet').length,4);
  });
  test(profile+' observed approval requires the protected successor, continuity and live overlap',async()=>{
    for(const mode of ['original','previous','owner','session','request','sequence','issued','expires',
      'expired','elapsed','budget','queue','boot','parent','refId','limit','missing','replay','rollback','drift']){
      const s=connected(profile);
      s.plan.change=(m,r)=>{
        if(m!=='observe'||r.value.stage!=='complete')return;
        advanceTime(s,mode==='expired'?109000:105000,mode==='elapsed'?9000:5000);
        const delta={};
        if(['original','previous','owner','session','request'].includes(mode))delta[mode]=digest('wrong');
        if(mode==='sequence')delta.sequence=2;
        if(mode==='issued')delta.issued=106000;
        if(mode==='expires')delta.expires=108000;
        if(['budget','queue','boot','parent','refId','limit'].includes(mode)){
          s.policy[mode]=0;s.save();
        }
        if(mode==='missing'){
          const {version,owner,serial,request}=r;
          s.link.emit('message',{version,owner,serial,request,renewal:digest('missing')});return;
        }
        const first=successor(s,r,null,1,105000,delta);
        if(mode==='replay')successor(s,r,null,1,105000);
        if(mode==='rollback'){advanceTime(s,106000);successor(s,r,first,2,106000,{expires:300000});}
        if(mode==='drift')s.p.put(root+'\\alpha.renewal-'+r.owner+'-1','changed');
      };
      assert.equal((await s.run()).state,'held',mode);
      assert.equal(s.e.stage,'pickup',mode);
      assert.equal(s.requests.filter(m=>m==='deliver').length,1);
    }
  });
}

for(const profile of profiles){
  test(profile+' operator channel retains one watcher across a renewed empty round and ledger append',async()=>{
    for(const mode of ['approve','decline','stale','disconnect']){
      const s=connected(profile,true);
      s.policy.emptyLimit=8;s.save();
      const waits=[];
      let owner,extended;
      s.plan.change=(m,r)=>{
        owner??=r.owner;
        assert.equal(r.owner,owner);
        if(m==='wait'){
          waits.push(r.value.ms);
          const now=100000+waits.reduce((sum,n)=>sum+n,0);
          advanceTime(s,now);
          if(waits.length===5)successor(s,r,null,1,now);
        }
        if(m==='extend'){
          extended=r.value;
          if(mode==='decline')r.value.approved=false;
          if(mode==='stale')r.value.revision++;
          if(mode==='disconnect')s.link.emit('disconnect');
        }
      };
      const result=await s.run();
      assert.equal(result.state,mode==='approve'?'bounded':mode==='decline'?'idle':'held');
      assert.equal(extended.round,1);
      assert.equal(extended.session,s.p.permit.session);
      assert.equal(extended.remaining,10);
      assert.equal(waits.length,mode==='approve'?10:8);
      assert.equal(s.requests.filter(m=>m==='admit').length,1);
      assert.equal(s.requests.filter(m=>m==='deliver').length,mode==='approve'?1:0);
      assert.equal(s.p.calls.length,1);
    }
  });
}

for(const profile of profiles){
  for(const window of ['delivery','console']){
    for(const boundary of ['wall','monotonic','both','valid']){
      test(profile+' final '+window+' window at '+boundary+' boundary',async()=>{
        const s=connected(profile);
        const expires=boundary==='valid'?100016:100015;
        if(window==='delivery'){s.policy.expires=expires;s.save();}
        else{s.p.permit.expires=expires;s.p.writePermit();}
        let walls=0,ticks=0;
        const afterFences=()=>s.p.journal.length===3;
        const instant=(n,slow)=>Math.min(n*3,slow?14:15);
        s.p.io.now=()=>100000+instant(afterFences()?++walls:walls,boundary==='monotonic');
        s.p.io.tick=()=>1000+instant(afterFences()?++ticks:ticks,boundary==='wall');
        const spawn=s.p.io.spawn;
        let observed;
        s.p.io.spawn=(...args)=>{
          observed=[walls,ticks];
          return spawn(...args);
        };
        s.plan.change=m=>{
          if(m!=='attach')return;
          s.p.permit.created=100015;s.p.permit.issued=100015;s.p.writePermit();
          const name=root+'\\alpha.origin';
          const origin=JSON.parse(s.p.lookup(name).data);
          s.p.put(name,JSON.stringify({...origin,created:100015}));
        };
        const out=await s.run();
        if(boundary==='valid'){
          assert.deepEqual(observed,[5,5]);
          assert.equal(s.p.calls.length,1);
          assert.equal(JSON.parse(s.p.lookup(s.p.state+'\\alpha.started').data).before,100015);
          assert.deepEqual(out,{state:'bounded',completed:1});
        }else{
          assert.equal(s.p.calls.length,0);
          assert.equal(out.state,'held');
          assert.deepEqual([walls,ticks],[5,5]);
          assert.equal(s.p.journal.length,3);
          assert.ok(!s.requests.includes('attach')&&!s.requests.includes('deliver'));
        }
      });
    }
  }
}

test('cold work refuses absent, unsupported and guessed Claude selectors before any request',async()=>{
  for(const candidate of [undefined,null,'','server:example','plugin:bad name@example','--unsafe',
    'plugin:example@example other','plugin:name','plugin:name@example/example','plugin:name@@example']){
    const s=connected(profiles[0]);
    if(candidate===undefined)delete s.policy.selector;
    else s.policy.selector=candidate;
    s.save();
    assert.equal((await s.run()).state,'held');
    assert.equal(s.p.calls.length,0);
  }
  const go=connected(profiles[1]);
  go.policy.selector='plugin:example@example';go.save();
  assert.equal((await go.run()).state,'held');
  assert.equal(go.p.calls.length,0);
});
export { fixture };
