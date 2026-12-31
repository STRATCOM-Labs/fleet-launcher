// Entirely in-memory Windows files, console and process events.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { win32 as path } from 'node:path';
import { localEntry } from './standalone.mjs';

const root='C:\\Program Files\\Fleet Launcher\\Local-v1';
const systemRoot=root;
const digest=value=>createHash('sha256').update(value).digest('hex');
const profiles=['claude-enterprise','opencode-go'];
function fixture(profile,location='system'){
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
  const work=root+'\\work\\alpha';
  const workspace=put(work);
  const key=n=>n.dev+':'+n.ino;
  const lane={lane:'alpha',role:'developer',level:'L2',operation:digest('example operation'),
    workspaceId:key(workspace),config:digest('native-config'),model:'example-small',effort:'standard'};
  const roster={version:1,profile,owner:digest('example owner'),generation:5,client,
    clientId:key(binary),sha256:digest(binary.data),storeId:key(store),lanes:[lane],
    location,rootId:key(lookup(root)),clearanceMs:30000};
  const nativeFor=row=>({supported:true,profile,role:row.role,level:row.level,client:roster.sha256,
    workspaceId:row.workspaceId,config:row.config,model:row.model,effort:row.effort});
  const permit={policy:'',operation:lane.operation,state:'clear',console:digest('console'),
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
  const writePermit=()=>put(root+'\\alpha.permit',JSON.stringify(permit));
  function pin(){
    const body=JSON.stringify(roster);
    args[5]=permit.policy=digest(body);
    put(root+'\\roster.json',body);
    put(root+'\\roster.sha256',args[5]);
    writePermit();
  }
  pin();
  function present(origin=true){
    const bytes=lookup(state+'\\alpha.started').data;
    Object.assign(permit,{state:'present',issued:100000,expires:110000,receipt:digest(bytes),pid:810,attached:true,idle:true,
      session:digest('original-session'),created:100000});
    const {policy,operation,boot,bootStart,receipt,pid,session,created}=permit;
    const originName=root+'\\alpha.origin';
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
