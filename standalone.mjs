import { confirmRoute } from './native-observation.mjs';
// Separate Windows entry. Importing this module performs no local operation.
import fs from 'node:fs';
import { win32 as path } from 'node:path';
import { fileURLToPath } from 'node:url';
import { uptime } from 'node:os';
import { isatty } from 'node:tty';
import { createHash, randomBytes } from 'node:crypto';
import { spawn } from 'node:child_process';
import { invocationSpec } from './native-pull.mjs';
import { runLoop, localPort } from './delivery.mjs';

const systemRoot='C:\\Program Files\\Fleet Launcher\\Local-v1';
const clients=new Map([['claude-enterprise','claude.exe'],['opencode-go','opencode.exe']]);
const result=state=>Object.freeze({state});
const hold=result('held');
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const pin=x=>typeof x==='string' && /^[a-f0-9]{64}$/.test(x) && !/^0+$/.test(x);
const positive=x=>Number.isSafeInteger(x)&&x>0;
const fileId=x=>typeof x==='string' && /^[1-9][0-9]{0,20}:[1-9][0-9]{0,20}$/.test(x);
const label=x=>typeof x==='string' && /^[a-z][a-z0-9-]{0,30}$/.test(x) &&
  !/^(con|prn|aux|nul|com[0-9]|lpt[0-9])$/.test(x);
const level=x=>['L1','L2','L3'].includes(x);
function check(ok){if(ok!==true)throw Error('held');}
function keys(o,fields){
  check(o!==null && typeof o==='object' && Object.getPrototypeOf(o)===Object.prototype &&
    Object.keys(o).join(' ')===fields && Object.keys(o).length===fields.split(' ').length);
  return o;
}
function decode(bytes,fields){
  const value=keys(JSON.parse(bytes.toString('utf8')),fields);
  check(bytes.equals(Buffer.from(JSON.stringify(value))));
  return value;
}
function identity(stat){
  const id=stat.dev+':'+stat.ino;
  check(fileId(id));
  return id;
}
function regular(stat){
  check(stat.isFile() && !stat.isSymbolicLink() && stat.nlink===1n);
  return identity(stat);
}

// The operator must independently protect all ancestors and executable bytes
// against replacement. File identity checks alone cannot provide that guarantee.
function checked(disk,name,folder=false,sdk=false){
  check(typeof name==='string' && name.startsWith('C:\\') && name.length<=240);
  let current='C:\\';
  const parts=name.slice(3).split('\\');
  for(const [index,part] of parts.entries()){
    check(((sdk && part==='@opencode') || /^[A-Za-z0-9_][A-Za-z0-9_. -]*$/.test(part)) && !/[. ]$/.test(part) &&
      !/^(con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i.test(part));
    current=path.join(current,part);
    const s=disk.lstatSync(current,{bigint:true});
    check(!s.isSymbolicLink() && disk.realpathSync.native(current)===current);
    if(index===parts.length-1 && !folder)return regular(s);
    check(s.isDirectory());
    if(index===parts.length-1)return identity(s);
  }
  throw Error('held');
}
function read(disk,name,binaryId,sdk=false){
  const id=checked(disk,name,false,sdk);
  if(binaryId)check(id===binaryId);
  const fd=disk.openSync(name,'r');
  try{
    const stat=disk.fstatSync(fd,{bigint:true});
    check(regular(stat)===id && stat.size>0n && stat.size<=(binaryId?2147483648n:65536n));
    const size=Number(stat.size);
    const chunk=Buffer.alloc(Math.min(size,262144));
    const h=createHash('sha256');
    for(let i=0;i<size;){
      const len=Math.min(chunk.length,size-i);
      check(disk.readSync(fd,chunk,0,len,i)===len);
      h.update(chunk.subarray(0,len));
      i+=len;
    }
    const after=disk.fstatSync(fd,{bigint:true});
    check(regular(after)===id && after.size===stat.size && checked(disk,name,false,sdk)===id);
    return binaryId?h.digest('hex'):chunk;
  }finally{disk.closeSync(fd);}
}
function exists(disk,name){
  try{disk.lstatSync(name,{bigint:true});return true;}
  catch(error){if(error.code==='ENOENT')return false;throw error;}
}
function stamp(disk,{store,r:{storeId}},name,bytes){
  check(checked(disk,store,true)===storeId);
  const fd=disk.openSync(name,'wx',0o600);
  try{
    check(disk.writeSync(fd,bytes)===bytes.length);
    disk.fsyncSync(fd);
  }finally{disk.closeSync(fd);}
  check(checked(disk,store,true)===storeId && read(disk,name).equals(bytes));
}

function selection(argv){
  check(Array.isArray(argv) && [6,7].includes(argv.length) && argv.every(v=>typeof v==='string'));
  const [action,profile,role,grade,lane,policy,location='system']=argv;
  check(['system','adjacent'].includes(location));
  check(['open','status'].includes(action) && clients.has(profile) &&
    label(role) && level(grade) && label(lane) && pin(policy));
  return {action,profile,role,grade,lane,policy,location};
}
// Compare nonsecret projections supplied through the original operator policy.
// No client settings, profile directories or provider data are read here.
const option=x=>typeof x==='string' && /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/.test(x);
function mapping(p,r,lane){
  const n=keys(p.native,'supported profile role level client workspaceId config model effort');
  check(n.supported===true && n.profile===r.profile && n.client===r.sha256);
  for(const key of ['role','level','workspaceId','config','model','effort'])check(n[key]===lane[key]);
}

// Compare independently attested boot identity with local uptime. Use both
// elapsed time and wall time so a delayed final read cannot extend a permit.
// Nested policy and ownership checks all share this invocation's most recent
// samples, even if they validate different approval windows.
function tracked(io){
  function track(read){
    let last;
    return ()=>{
      const n=read();
      check(Number.isSafeInteger(n) && (last===undefined || n>=last));
      last=n;
      return n;
    };
  }
  return Object.create(io,{
    now:{value:track(()=>io.now())},tick:{value:track(()=>io.tick())}
  });
}
function checkWindow(p,previous,{now,tick}){
  check(p.issued<=now && now<p.expires);
  if(previous)check(now>=previous.now && tick>=previous.tick &&
    tick-previous.firstTick<previous.remaining);
}
function sample(io,p,previous){
  const seconds=io.uptime(),tick=io.tick(),now=io.now();
  check(Number.isFinite(seconds) && seconds>0 && Number.isSafeInteger(tick) && tick>=0 &&
    positive(now) && positive(p.bootStart) && pin(p.boot) &&
    Math.abs(now-seconds*1000-p.bootStart)<=2000 && p.issued>p.bootStart+2000);
  checkWindow(p,previous,{now,tick});
  return {now,tick,firstTick:previous?.firstTick??tick,remaining:previous?.remaining??(p.expires-now)};
}
const serviceAttachment=Symbol('authenticated service');
const readOnlyAttachment=Symbol('independent attachment');
function visible(io){
  if(!Object.hasOwn(io,readOnlyAttachment))return io.interactive();
  const p=io[readOnlyAttachment];
  return p.state==='present' && (io.parent===p.pid || io[serviceAttachment]===p.pid) && p.attached===true && p.visible===true &&
    p.input===true && p.output===true;
}
function finalCheck(io,ctx,previous=ctx.clock){
  check(sha(read(io.fs,ctx.permitPath))===ctx.permit &&
    read(io.fs,ctx.anchor).equals(Buffer.from(ctx.p.policy)) && visible(io));
  return sample(io,ctx.p,previous);
}
function load(io,q,previous,inFlight=false){
  check(io.platform==='win32' && visible(io));
  return loadEvidence(io,q,previous,inFlight,io.parent);
}
function loadEvidence(io,q,previous,inFlight,parent){
  const disk=io.fs;
  check(io.platform==='win32');
  const root=q.location==='system'?systemRoot:path.join(path.dirname(io.packageDir),'Fleet-Local-v1');
  const store=root+'\\state',anchorPath=root+'\\roster.sha256';
  const anchor=read(disk,anchorPath);
  check(anchor.equals(Buffer.from(q.policy)));
  const bytes=read(disk,root+'\\roster.json');
  check(sha(bytes)===q.policy);
  const r=decode(bytes,'version profile owner generation client clientId sha256 storeId lanes location rootId clearanceMs');
  check(r.version===1 && r.profile===q.profile && pin(r.owner) && positive(r.generation) &&
    fileId(r.clientId) && fileId(r.storeId) && pin(r.sha256));
  check(r.location===q.location && checked(disk,root,true)===r.rootId &&
    positive(r.clearanceMs) && r.clearanceMs<=300000);
  check(typeof r.client==='string' && r.client.startsWith('C:\\') &&
    path.basename(r.client)===clients.get(q.profile));
  check(Array.isArray(r.lanes) && r.lanes.length>0 && r.lanes.length<=64);
  const ids=new Set();
  for(const row of r.lanes){
    keys(row,'lane role level operation workspaceId config model effort');
    check(pin(row.config) && option(row.model) && (row.effort===null || option(row.effort)));
    check(label(row.lane) && label(row.role) && level(row.level) && pin(row.operation) &&
      fileId(row.workspaceId) && row.workspaceId!==r.storeId);
    for(const id of [row.lane,row.operation,row.workspaceId]){
      check(!ids.has(id));ids.add(id);
    }
  }
  const lane=r.lanes.find(x=>x.lane===q.lane);
  check(!!lane && lane.role===q.role && lane.level===q.grade);
  const cwd=root+'\\work\\'+q.lane;
  check(checked(disk,store,true)===r.storeId && checked(disk,cwd,true)===lane.workspaceId);
  check(read(disk,r.client,r.clientId)===r.sha256);
  const permitPath=root+'\\'+q.lane+'.permit',origin=root+'\\'+q.lane+'.origin';
  const permitBytes=read(disk,permitPath);
  if(previous)check(previous.permit===sha(permitBytes));
  const p=decode(permitBytes,'policy operation state console parent issued expires exclusive legacyClear unreserved visible input output attached idle receipt pid boot bootStart native session created');
  mapping(p,r,lane);
  check(p.policy===q.policy && p.operation===lane.operation && pin(p.console) && positive(p.parent));
  check(positive(p.issued) && positive(p.expires) &&
    p.expires-p.issued<=(p.state==='clear'?r.clearanceMs:30000));
  const clock=sample(io,p,previous?.clock);
  for(const k of ['exclusive','legacyClear','unreserved','visible','input','output'])check(p[k]);
  if(p.state==='clear'){
    check(parent===p.parent && p.attached===false && p.idle===false &&
      p.receipt===null && p.pid===null && p.session===null && p.created===null &&
      !exists(disk,origin) && disk.readdirSync(cwd).length===0);
  }else{
    check(p.state==='present' && p.attached===true && (p.idle===true || (inFlight && p.idle===false)) && pin(p.receipt) && positive(p.pid) &&
      pin(p.session) && positive(p.created));
  }
  const base=store+'\\'+q.lane;
  return {r,p,cwd,clock,store,anchor:anchorPath,origin,permitPath,permit:sha(permitBytes),started:base+'.started',ended:base+'.ended',
    fences:[base+'.claim',store+'\\operation-'+p.operation,store+'\\console-'+p.console]};
}

function heldBy(disk,ctx,claim){
  check(checked(disk,ctx.store,true)===ctx.r.storeId);
  for(const name of ctx.fences)check(read(disk,name).equals(claim));
  check(!exists(disk,ctx.ended));
}
function originalProof(io,ctx){
  const {p,started,fences,origin}=ctx;
  const claim=read(io.fs,fences[0]);
  const c=decode(claim,'policy operation console parent boot bootStart nonce');
  check(c.policy===p.policy && c.operation===p.operation && c.boot===p.boot &&
    c.bootStart===p.bootStart && c.console===p.console && c.parent===p.parent && pin(c.nonce));
  const bytes=read(io.fs,started);
  const proof=decode(bytes,'claim pid before requested');
  check(sha(bytes)===p.receipt && proof.claim===sha(claim) && proof.pid===p.pid &&
    positive(proof.before) && positive(proof.requested) && proof.before>p.bootStart &&
    proof.before<=p.created && p.created<=proof.requested && proof.requested<=p.issued);

  // The original, independently observed session is a write-once local fact.
  // Refreshing a permit cannot replace that first independent observation.
  const record=read(io.fs,origin);
  const first=decode(record,'policy operation boot bootStart receipt pid session created');
  for(const key of Object.keys(first))check(first[key]===p[key]);
  return ()=>{
    heldBy(io.fs,ctx,claim);
    check(read(io.fs,origin).equals(record) && read(io.fs,started).equals(bytes));
  };
}
function present(io,q,ctx,inFlight=false){
  const confirm=originalProof(io,ctx);
  const again=load(io,q,ctx,inFlight);
  confirm();
  finalCheck(io,again);
  return result(q.action==='open'?'skipped':'ready');
}
function request(io,q,ctx,confirm,selection=[],stdio='inherit',registration=null){
  const {p,r,cwd,fences,started,ended}=ctx;
  const disk=io.fs;
  check(![...fences,started,ended].some(name=>exists(disk,name)));
  const nonce=io.nonce();
  check(pin(nonce));
  const claim=Buffer.from(JSON.stringify({policy:p.policy,operation:p.operation,
    console:p.console,parent:p.parent,boot:p.boot,bootStart:p.bootStart,nonce}));
  // A partial acquisition is a permanent refusal for this invocation and any
  // successor. The launcher never overwrites, deletes or takes over a record.
  for(const file of fences)stamp(disk,ctx,file,claim);
  const again=load(io,q,ctx);
  heldBy(disk,ctx,claim);
  check(!exists(disk,started) && !exists(disk,ctx.origin));
  let last=finalCheck(io,again);
  // Fill the Windows environment keys explicitly, including empty values.
  const env={__proto__:null,HOMEDRIVE:'',HOMEPATH:'',LOGONSERVER:'',PATH:'',SYSTEMDRIVE:'C:',
    SYSTEMROOT:'C:\\Windows',TEMP:'',TMP:'',USERDOMAIN:'',USERNAME:'',
    USERPROFILE:'',WINDIR:'C:\\Windows'};
  return new Promise(resolve=>{
    let closed=false;
    function stop(){
      if(closed)return;
      closed=true;
      try{stamp(disk,ctx,ended,Buffer.from(sha(claim)));}catch{ /* leave original fences */ }
      resolve(hold);
    }
    if(confirm){
      const {window,clock}=confirm();
      // Compare both deadlines at the same instant used for the startup receipt.
      const remaining=io.startGuard?.();
      last=finalCheck(io,again,last);
      if('startGuard' in io){
        check(positive(remaining) && last.now-clock.now<remaining && last.tick-clock.tick<remaining);
        check(io.startGuard()>0);
      }
      checkWindow(window,clock,last);
    }
    let before=last.now;
    const finalWorkerCheck=refreshWorker=>{
      // Called only by the protected worker launch boundary, after pacing.
      // Re-read the original consent, executable and full console clearance.
      const final=load(io,q,again);
      check(registration()===true);
      const {window,clock}=confirm();
      check(registration()===true);
      heldBy(disk,ctx,claim);
      check(!exists(disk,started)&&!exists(disk,ctx.origin));
      const verified=finalCheck(io,final,last);
      check(refreshWorker()===true);
      last=sample(io,final.p,verified);
      checkWindow(window,clock,last);
      before=last.now;
      return last;
    };
    const child=io.spawn(r.client,selection,{cwd,env,stdio,shell:false,
      windowsHide:false,detached:false},...(registration?[finalWorkerCheck]:[]));
    child.once('error',stop);
    child.once('exit',stop);
    child.once('spawn',()=>{
      try{
        const requested=sample(io,p,last).now;
        check(!closed && positive(child.pid) && child.exitCode===null && child.signalCode===null &&
          positive(requested) && requested>=before && requested<p.expires);
        heldBy(disk,ctx,claim);
        const body=Buffer.from(JSON.stringify({claim:sha(claim),pid:child.pid,before,requested}));
        stamp(disk,ctx,started,body);
        resolve(result('requested'));
      }catch{resolve(hold);}
    });
  });
}

// No ambient defaults here. Tests supply a complete in-memory platform.
// Only the explicit program entry below binds the native process primitive.
export async function localEntry(argv,io){
  try{
    io=tracked(io);
    const q=selection(argv);
    const ctx=load(io,q);
    if(ctx.p.state==='present')return present(io,q,ctx);
    if(q.action!=='open')return hold;
    return await request(io,q,ctx);
  }catch{return hold;}
}

// An existing protected local operator, never a command-line endpoint,
// supplies the inherited channel. It must fence the parent incarnation and
// reject duplicate owners before admitting any request or releasing an effect.
export async function workEntry(argv,io,link){
  let port;
  try{
    io=tracked(io);
    check(argv[0]==='work' && link.connected===true);
    const q=selection(['open',...argv.slice(1)]);
    const first=load(io,q);
    const file=first.permitPath.slice(0,-7)+'.delivery';
    const bytes=read(io.fs,file);
    const claude=q.profile==='claude-enterprise';
    const fields='version policy operation config boot parent refId queue channel limit emptyLimit budget issued expires';
    const names=claude?fields+' selector':fields;
    const generation=io.approvedGeneration??first.r.generation;
    check(positive(generation) && generation>=first.r.generation);
    const handover=generation!==first.r.generation;
    const policy=decode(bytes,handover?names+' watcherGeneration':names);
    if(handover)check(first.p.state==='present' && policy.watcherGeneration===generation);
    if(claude)check(typeof policy.selector==='string' &&
      /^plugin:[a-z0-9][a-z0-9-]{0,62}@[a-z0-9][a-z0-9-]{0,62}$/.test(policy.selector));
    function checkConsole(p){
      if('approvedSelector' in io)check(io.approvedSelector===(policy.selector??null) &&
        io.approvedConsole===p.console && io.approvedParent===p.parent && p.parent===policy.parent);
    }
    checkConsole(first.p);
    const selectionArgs=Object.freeze(claude?['--channels',policy.selector]:[]);
    const {queue,config,boot,refId,limit,emptyLimit,budget,channel}=policy;
    check(policy.version===1 && policy.policy===q.policy && policy.operation===first.p.operation &&
      config===first.p.native.config && boot===first.p.boot && policy.parent===io.parent &&
      positive(io.parent) && pin(queue) && typeof refId==='string' && /^[A-Za-z0-9_+-]{8,240}={0,2}$/.test(refId));
    check(channel===(q.profile==='claude-enterprise'?'claude-channel':'opencode-session') &&
      positive(limit) && limit<=64 && positive(emptyLimit) && emptyLimit<=8 && positive(budget) &&
      positive(policy.issued) && positive(policy.expires) && policy.expires-policy.issued<=300000);
    const nonce=io.nonce();
    check(pin(nonce));
    const approval=sha(bytes),owner=sha(JSON.stringify(['watch/v1',approval,nonce]));
    const incarnation=p=>sha(JSON.stringify([p.policy,p.operation,p.boot,p.bootStart,
      p.console,p.parent,p.receipt,p.pid,p.created,p.session]));
    let original=first.p.state==='present'?incarnation(first.p):null;
    let clock,session=null,issued=first.p.issued;
    let window={...policy,bootStart:first.p.bootStart};
    let previous=approval,sequence=0,record=null;
    function current(inFlight=false){
      const ctx=load(io,q,undefined,inFlight);
      checkConsole(ctx.p);
      check(ctx.p.boot===boot && ctx.p.bootStart===first.p.bootStart &&
        ctx.p.console===first.p.console && ctx.p.operation===policy.operation &&
        ctx.p.native.config===config && io.parent===policy.parent);
      check(ctx.p.issued>=issued);
      issued=ctx.p.issued;
      if(ctx.p.state==='present'){
        const identity=incarnation(ctx.p);
        if(original===null)original=identity;
        check(original===identity);
        present(io,q,ctx,inFlight);
        if(session!==null)check(ctx.p.session===session);
      }else check(original===null && session===null && first.p.state==='clear' && ctx.permit===first.permit);
      check(read(io.fs,file).equals(bytes));
      if(record!==null)check(sha(read(io.fs,record))===previous);
      clock=sample(io,window,clock);
      return Object.freeze({profile:q.profile,role:q.role,level:q.grade,lane:q.lane,
        queue,owner,policy:q.policy,session,config,boot,generation,limit,emptyLimit,budget});
    }
    if(first.p.state==='present')session=first.p.session;
    current();
    // Only the time window can change. The original, independently protected
    // policy stays pinned and the IPC frame must match a second local seal.
    function renew(pinValue,request,inFlight){
      check(session!==null && sequence<32);
      current(inFlight);
      const next=sequence+1;
      const name=file.slice(0,-9)+'.renewal-'+owner+'-'+next;
      const body=read(io.fs,name);
      check(sha(body)===pinValue);
      const r=decode(body,'version original previous owner session sequence request issued expires');
      check(r.version===1 && r.original===approval && r.previous===previous &&
        r.owner===owner && r.session===session && r.sequence===next && r.request===request);
      check(positive(r.issued) && positive(r.expires) && r.issued>window.issued &&
        r.expires>window.expires && r.expires-r.issued<=300000);
      // Sample the old deadline again after verification. Never bridge a gap
      // or restart the monotonic allowance from a fresh wall-clock estimate.
      current(inFlight);
      check(r.issued<=clock.now);
      const remaining=clock.remaining+(r.expires-window.expires);
      check(positive(remaining));
      clock={...clock,remaining};
      window={...window,issued:r.issued,expires:r.expires};
      previous=pinValue;sequence=next;record=name;
      current(inFlight);
      return true;
    }
    io.pinWorker?.(()=>current(false));
    port=localPort(link,owner,refId,current,renew);
    const admit=keys(await port.admit(Object.freeze({approval,channel,owner,binding:current()})),
      'owner channel approval enabled supported exclusive legacyClear authenticated ledger priorClear included fallback quota capacity paused');
    check(admit.owner===owner && admit.channel===channel && admit.approval===approval &&
      admit.fallback===false && admit.paused===false);
    for(const k of ['enabled','supported','exclusive','legacyClear','authenticated','ledger',
      'priorClear','included','quota','capacity'])check(admit[k]);
    const initial=await port.ledger.read();
    check(initial.state==='ok');
    for(const e of initial.entries){
      if(e.lane===q.lane && !['ready','complete'].includes(e.stage)){
        await port.ledger.reconcile(e.operation);
        return hold;
      }
      if(e.stage==='ready' && e.lane===q.lane && e.profile===q.profile)
        check(e.queue===queue && e.role===q.role && e.level===q.grade);
    }
    current();
    if(session===null){
      // Preserve the original exclusive launch. A spawn event alone cannot
      // install an origin or let the consumer proceed.
      check((await request(io,q,first,()=>{
        port.host.binding();
        return {window,clock};
      },selectionArgs)).state==='requested');
    }
    const attached=keys(await port.attach(Object.freeze({owner,approval,session})),'owner session receipt');
    const ctx=load(io,q);
    check(attached.owner===owner && pin(attached.session) && attached.session===ctx.p.session &&
      attached.receipt===ctx.p.receipt && (session===null || session===attached.session));
    session=attached.session;
    current();
    return await runLoop(port.ledger,port.host,true);
  }catch{return hold;}
  finally{port?.close();}
}

if(import.meta.main){
  const interactive=()=>process.execArgv.length===0 &&
    !Object.hasOwn(process.env,'NODE_OPTIONS') && !Object.hasOwn(process.env,'NODE_V8_COVERAGE') &&
    [0,1,2].every(fd=>isatty(fd)) && process.stdin.isTTY===true &&
    process.stdin.readable && !process.stdin.isRaw && !process.stdin.readableLength &&
    process.stdout.isTTY===true && process.stdout.writable &&
    process.stderr.isTTY===true && process.stderr.writable;
  const args=process.argv.slice(2);
  const io={fs,platform:process.platform,parent:process.ppid,
    interactive,packageDir:import.meta.dirname,uptime,now:Date.now,
    tick:()=>Number(process.hrtime.bigint()/1000000n),nonce:()=>randomBytes(32).toString('hex'),spawn};
  const work=args[0]==='work';
  const r=work?await workEntry(args,io,process):await localEntry(args,io);
  // Leave the foreground terminal entirely with its interactive client.
  if(!work && r.state!=='requested')console.log(JSON.stringify(r));
  process.exitCode=r.state==='held'?2:r.state==='requested'?3:0;
}

// Only approved fixed locations. Each reader pins the original file and its
// root, then checks the exact bytes again on subsequent use.
export function operatorRecords(profile,platform=process.platform,disk=fs){
  check(platform==='win32' && clients.has(profile));
  const rootId=checked(disk,systemRoot,true);
  function pinFile(name){
    const file=path.join(systemRoot,name);
    const id=checked(disk,file);
    const original=read(disk,file);
    const value=original.toString('utf8');
    check(original.equals(Buffer.from(value)));
    return ()=>{
      check(checked(disk,systemRoot,true)===rootId && checked(disk,file)===id &&
        read(disk,file).equals(original) && checked(disk,file)===id);
      return value;
    };
  }
  const bytes=pinFile(profile+'.operator');
  const approval=pinFile(profile+'.operator.sha256');
  const hash=approval();
  check(pin(hash) && sha(bytes())===hash);
  return Object.freeze({bytes,approval,witness:lane=>{
    check(label(lane));
    return pinFile(lane+'.witness');
  },successor:(lane,n)=>{
    check(label(lane)&&positive(n)&&n<=32);
    const name=lane+'.witness.'+n;
    checked(disk,systemRoot,true);
    return exists(disk,path.join(systemRoot,name))?pinFile(name):null;
  }});
}

// Protected local records only. File checks complement the already required
// independently controlled permissions and cross-host custody.
// Optional, explicitly enrolled package only. The mandatory independent
// closure pin covers the loader, transitive modules and immutable directory.
async function approvedSDK(pins){
  const root=path.join(path.dirname(import.meta.dirname),'node_modules','@opencode','client');
  const resolveEntry=name=>{
    const location=fileURLToPath(import.meta.resolve(name));
    check(location.startsWith(root+'\\') && /\.(?:mjs|js)$/.test(location));
    return location;
  };
  const entry=resolveEntry('@opencode/client'),service=resolveEntry('@opencode/client/service');
  const manifest=path.join(root,'package.json');
  function verify(){
    for(const [file,expected] of [[manifest,pins.package],[entry,pins.client],[service,pins.service]]){
      check(pin(expected));
      check(read(fs,file,checked(fs,file,false,true),true)===expected);
    }
    check(resolveEntry('@opencode/client')===entry && resolveEntry('@opencode/client/service')===service);
  }
  verify();
  const {Service}=await import('@opencode/client/service');
  verify();
  const {OpenCode}=await import('@opencode/client');
  verify();
  return Object.freeze({Service,OpenCode});
}

export function nativePlatform(){
  const localConsole=()=>process.execArgv.length===0 &&
    !Object.hasOwn(process.env,'NODE_OPTIONS') && !Object.hasOwn(process.env,'NODE_V8_COVERAGE') &&
    [0,1,2].every(fd=>isatty(fd)) && process.stdin.isTTY===true &&
    process.stdin.readable && !process.stdin.isRaw && !process.stdin.readableLength &&
    process.stdout.isTTY===true && process.stdout.writable && process.stderr.isTTY===true && process.stderr.writable;
  return {fs,platform:process.platform,parent:process.ppid,pid:process.pid,sdk:approvedSDK,consoleReady:fds=>fds.every(isatty),
    node:process.execPath,packageDir:import.meta.dirname,interactive:localConsole,uptime,now:Date.now,
    tick:()=>Number(process.hrtime.bigint()/1000000n),nonce:()=>randomBytes(32).toString('hex'),spawn};
}

export function nativeFiles(io){
  check(io.platform==='win32' && positive(io.parent) && positive(io.pid));
  const disk=io.fs;
  const root=checked(disk,systemRoot,true);
  const fixed=name=>{
    check(checked(disk,systemRoot,true)===root);
    return path.join(systemRoot,name);
  };
  const manifest=fixed('native.json'),seal=fixed('native.sha256');
  const bytes=read(disk,manifest);
  const id=checked(disk,manifest),sealId=checked(disk,seal);
  const hash=sha(bytes);
  const text=bytes.toString('utf8');
  check(bytes.equals(Buffer.from(text)));
  function current(){
    check(checked(disk,systemRoot,true)===root && checked(disk,manifest)===id &&
      read(disk,manifest).equals(bytes) && checked(disk,seal)===sealId &&
      read(disk,seal).equals(Buffer.from(hash)));
    return true;
  }
  current();
  const entry=path.join(io.packageDir,'native-host.mjs');
  return Object.freeze({text,current,entry,
    verify(node,members){
      check(path.basename(io.node)==='node.exe' && read(disk,io.node,checked(disk,io.node))===node);
      for(const [name,digest] of Object.entries(members)){
        check(/^[a-z-]+\.mjs$/.test(name) && pin(digest));
        const file=path.join(io.packageDir,name);
        check(read(disk,file,checked(disk,file))===digest);
      }
      current();
    },
    hasPermit(lane){
      check(label(lane));
      return exists(disk,fixed(lane+'.permit'));
    },
    original(lane){
      check(label(lane));
      const p=JSON.parse(read(disk,fixed(lane+'.permit')));
      check(p.state==='present' && p.attached===true);
      return p;
    },
    publish(key,value,confirm){
      check(/^(?:[a-z][a-z0-9-]{0,30}-(?:route|first|lease|confirmed|session)|worker-[1-9][0-9]{0,15}|(?:native|pickup|complete|tool)-[a-f0-9]{64})$/.test(key));
      const file=fixed(key+'.evidence'),bytes=Buffer.from(JSON.stringify(value));
      check(bytes.length>0 && bytes.length<=65536 && !exists(disk,file));
      confirm();
      stamp(disk,{store:systemRoot,r:{storeId:root}},file,bytes);
      confirm();
    },
    available(key){
      check(/^[a-z0-9-]{1,114}$/.test(key));
      return exists(disk,fixed(key+'.evidence'));
    },
    readEvidence(key){
      check(/^[a-z0-9-]{1,114}$/.test(key));
      const data=read(disk,fixed(key+'.evidence'));
      const value=JSON.parse(data.toString('utf8'));
      check(data.equals(Buffer.from(JSON.stringify(value))));
      return value;
    }
  });
}

function permitBinding(ctx,policy,sessionPin){
  check(sessionPin===null || (pin(sessionPin) && ctx.p.state==='present' && ctx.p.session===sessionPin));
  check(ctx.p.console===policy.console && ctx.p.boot===policy.boot &&
    ctx.p.operation===policy.operation && ctx.p.native.config===policy.config);
}

// Enrollment reads the same custody records as local startup. The operator
// has no worker terminal and cannot create or adopt a session here.
export function inspectNativePermit(io,policy,sessionPin,endpoint,prior){
  const q=selection(['open',policy.profile,policy.role,policy.level,policy.lane,policy.policy,'system']);
  const ctx=loadEvidence(io,q,prior,false,endpoint.parent);
  permitBinding(ctx,policy,sessionPin);
  const {p}=ctx;
  const file=ctx.store+'\\'+q.lane+'.native';
  let registration=null;
  if(p.state==='present'){
    const first=decode(read(io.fs,file),'channel boot operation registration');
    check(first.channel===policy.channel && first.boot===policy.boot &&
      first.operation===policy.operation && pin(first.registration));
    registration=first.registration;
    const confirm=originalProof(io,ctx);
    confirm();
    check(read(io.fs,file).equals(Buffer.from(JSON.stringify(first))));
  }else{
    check(endpoint.mode==='startup' &&
      ![file,ctx.started,ctx.ended,...ctx.fences].some(n=>exists(io.fs,n)));
  }
  if(prior)check(prior.registration===registration);
  check(sha(read(io.fs,ctx.permitPath))===ctx.permit &&
    read(io.fs,ctx.anchor).equals(Buffer.from(p.policy)));
  const clock=sample(io,p,ctx.clock);
  return Object.freeze({permit:ctx.permit,registration,issued:p.issued,expires:p.expires,
    session:p.session,receipt:p.receipt,pid:p.pid,created:p.created,clock:Object.freeze(clock)});
}

export function nativeSession(io,policy,fds,sessionPin){
  const stdio=fds.join(',')==='0,1,2'?'inherit':Object.freeze([...fds]);
  if(stdio!=='inherit'){
    check(stdio.length===3 && new Set(stdio).size===3 &&
      stdio.every(n=>Number.isSafeInteger(n)&&n>=3&&n<=255));
    const platform=io;
    io=Object.create(platform,{interactive:{value:()=>platform.consoleReady(stdio)===true}});
  }
  const q=selection(['open',policy.profile,policy.role,policy.level,policy.lane,policy.policy,'system']);
  const trackedIO=tracked(io);
  let prior;
  function verify(ctx){
    permitBinding(ctx,policy,sessionPin);
    const window={...policy,bootStart:ctx.p.bootStart};
    prior=sample(trackedIO,window,prior);
    return {window,clock:prior};
  }
  const ticketPath=ctx=>ctx.store+'\\'+q.lane+'.native';
  return Object.freeze({
    preflight(){
      const ctx=load(trackedIO,q);
      verify(ctx);
      if(ctx.p.state==='present')present(trackedIO,q,ctx);
      else check(![ticketPath(ctx),ctx.started,ctx.ended,...ctx.fences].some(n=>exists(io.fs,n)));
    },
    async start(sessionId,current){
      const command=[io.node,path.join(io.packageDir,'native-host.mjs')];
      const spec=invocationSpec(policy.profile,{sessionId,command});
      const argv=spec.argv;
      check(sha(Buffer.from(spec.prompt))===policy.prompt && sha(Buffer.from(JSON.stringify(spec.server)))===policy.server);
      const binding=sha(Buffer.from(JSON.stringify(['enroll/v1',policy.boot,policy.operation,sessionId??io.nonce()])));
      const ctx=load(trackedIO,q);
      verify(ctx);
      check(current());
      if(ctx.p.state==='present'){
        const original=present(trackedIO,q,ctx);
        const first=decode(read(io.fs,ticketPath(ctx)),'channel boot operation registration');
        check(first.channel===policy.channel && first.boot===policy.boot && first.operation===policy.operation &&
          pin(first.registration) && current());
        return original;
      }
      check(ctx.p.state==='clear' && !exists(io.fs,ticketPath(ctx)) && pin(binding));
      const file=ticketPath(ctx),bytes=Buffer.from(JSON.stringify({channel:policy.channel,
        boot:policy.boot,operation:policy.operation,registration:binding}));
      stamp(io.fs,ctx,file,bytes);
      const original=checked(io.fs,file);
      const registered=()=>checked(io.fs,file)===original&&read(io.fs,file).equals(bytes)&&checked(io.fs,file)===original;
      return request(trackedIO,q,ctx,()=>{
        check(current());
        return verify(ctx);
      },argv,stdio,registered);
    },
    attached(busy=false,route,observedParent=io.parent){
      // A stdio server is not an interactive terminal. Only an independently
      // confirmed, already attached native parent may enter this read path.
      const permit=JSON.parse(read(io.fs,systemRoot+'\\'+q.lane+'.permit'));
      check(permit.state==='present' && permit.visible===true &&
        permit.input===true && permit.output===true && permit.attached===true);
      const stampPath=systemRoot+'\\state\\'+q.lane+'.native';
      const first=decode(read(io.fs,stampPath),'channel boot operation registration');
      check(confirmRoute(route,q.profile,first.registration,permit,observedParent));
      const observer=Object.create(trackedIO,{[readOnlyAttachment]:{value:permit},
        [serviceAttachment]:{value:permit.pid}});
      const ctx=load(observer,q,undefined,busy);
      check(ctx.p.state==='present' && ctx.p.pid===route.client && ctx.permit===sha(Buffer.from(JSON.stringify(permit))));
      present(observer,q,ctx,busy);
      verify(ctx);
      const ticket=decode(read(io.fs,ticketPath(ctx)),'channel boot operation registration');
      check(ticket.channel===policy.channel && ticket.boot===policy.boot && ticket.operation===policy.operation &&
        pin(ticket.registration) && ticket.registration===first.registration &&
        confirmRoute(route,q.profile,ticket.registration,ctx.p,observedParent));
      return Object.freeze({session:ctx.p.session,receipt:ctx.p.receipt,registration:ticket.registration,
        issuer:ctx.p.parent,created:ctx.p.created});
    },
    hasReservation(key){
      check(pin(key));
      return exists(io.fs,systemRoot+'\\state\\pull-'+key);
    },
    reserved(key,value){
      check(pin(key)&&pin(value));
      return read(io.fs,systemRoot+'\\state\\pull-'+key).equals(Buffer.from(value));
    },
    reserve(key,value){
      check(pin(key)&&pin(value));
      const store=systemRoot+'\\state';
      const r=JSON.parse(read(io.fs,systemRoot+'\\roster.json'));
      check(sha(Buffer.from(JSON.stringify(r)))===policy.policy);
      stamp(io.fs,{store,r},store+'\\pull-'+key,Buffer.from(value));
    }
  });
}
