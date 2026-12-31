// Read-only checks on an independently enforced, durable allocation table.
// The original authority alone reserves work. No space is released here.
import { win32 as path } from 'node:path';
import { isProxy } from 'node:util/types';
import { createHash } from 'node:crypto';

const freeze=Object.freeze;
const held=freeze({state:'held'});
const positive=x=>Number.isSafeInteger(x)&&x>0;
const natural=x=>Number.isSafeInteger(x)&&x>=0;
const pin=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x)&&!/^0+$/.test(x);
const oid=x=>typeof x==='string'&&/^[a-f0-9]{40}$/.test(x)&&!/^0+$/.test(x);
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
function check(x){if(x!==true)throw Error('held');}
function unique(set,x){check(!set.has(x));set.add(x);}
function record(x,keys){
  const names=keys.split(' ');
  check(x!==null && typeof x==='object' && !isProxy(x) && Object.getPrototypeOf(x)===Object.prototype &&
    Reflect.ownKeys(x).length===names.length && names.every(k=>Object.hasOwn(x,k)));
  return x;
}
function list(x,max=256){check(Array.isArray(x)&&x.length>0&&x.length<=max);return x;}
function snapshot(raw){
  let nodes=0;
  function copy(x,depth){
    check(++nodes<=65536 && depth<=10);
    if(typeof x==='string'){check(x.length<=1024);return x;}
    if(typeof x==='boolean'||natural(x))return x;
    check(x!==null&&typeof x==='object'&&!isProxy(x));
    const array=Array.isArray(x),keys=Object.keys(x);
    check(Object.getPrototypeOf(x)===(array?Array.prototype:Object.prototype) &&
      keys.length<=4096 && Reflect.ownKeys(x).length===keys.length+(array?1:0) &&
      (!array||keys.length===x.length));
    const entries=keys.map((k,i)=>{
      const d=Object.getOwnPropertyDescriptor(x,k);
      check(k!=='__proto__'&&k.length<=64&&Object.hasOwn(d,'value')&&(!array||k===String(i)));
      return [k,copy(d.value,depth+1)];
    });
    return freeze(array?entries.map(e=>e[1]):Object.fromEntries(entries));
  }
  return copy(raw,0);
}

// Volatile fixed-category diagnostics. Nothing in this buffer is an input to
// admission, a receipt or a recovery decision. No payloads or paths.
export function createDiagnostics(options,now){
  const {bytes,entries,retentionMs}=record(snapshot(options),'bytes entries retentionMs');
  check(positive(bytes)&&bytes>=2&&bytes<=1048576&&positive(entries)&&entries<=1024&&
    positive(retentionMs)&&retentionMs<=86400000&&typeof now==='function');
  const log=[];
  let prior=0;
  function trim(){
    const t=now();
    check(positive(t)&&t>=prior);
    prior=t;
    while(log.length && t-log[0].at>=retentionMs)log.shift();
    return t;
  }
  return freeze({
    note(code){
      try{
        const at=trim();
        if(!['admitted','verified','held'].includes(code))return false;
        const row=freeze({at,code});
        if(Buffer.byteLength(JSON.stringify([row]))>bytes)return false;
        log.push(row);
        while(log.length>entries||Buffer.byteLength(JSON.stringify(log))>bytes)log.shift();
        return true;
      }catch{log.length=0;return false;}
    },
    read(){try{trim();}catch{log.length=0;}return freeze([...log]);}
  });
}

// Destinations are existing directories from protected policy, never issue
// text or command-line paths. Confirm every component around statfs.
function measure(fs,target,volume){
  const dir=target.directory;
  check(typeof dir==='string' && /^[A-Z]:\\[^\\]/.test(dir) && dir===path.normalize(dir));
  const parts=dir.slice(3).split('\\');
  check(parts.length<=32 && parts.every(p=>/^[A-Za-z0-9_-][A-Za-z0-9 _.-]{0,119}$/.test(p)&&
    !/[. ]$/.test(p)&&!/^(?:con|prn|aux|nul|com\d|lpt\d)(?:\.|$)/i.test(p)));
  function walk(){
    const chain=[];
    let name=dir.slice(0,3);
    for(const part of ['',...parts]){
      if(part)name=path.join(name,part);
      const s=fs.lstatSync(name,{bigint:true});
      check(s.isDirectory()&&!s.isSymbolicLink()&&typeof s.dev==='bigint'&&s.dev>0n&&
        typeof s.ino==='bigint'&&s.ino>0n&&String(s.dev)===volume.device&&
        fs.realpathSync.native(name)===name);
      chain.push(String(s.ino));
    }
    check(chain.at(-1)===target.object);
    return hash(chain);
  }
  const chain=walk();
  const {bavail,bsize}=fs.statfsSync(dir,{bigint:true});
  check(typeof bavail==='bigint'&&bavail>=0n&&typeof bsize==='bigint'&&bsize>0n&&walk()===chain);
  return {chain,available:bavail*bsize};
}

const jobKeys='operation task scope id revision queue lane profile role level';
function inspect(plan,request,approval,disk){
  const q=record(request,'head entry'),e=record(q.entry,jobKeys+' stage owner receipt');
  check(oid(q.head)&&e.stage==='claimed'&&pin(e.owner)&&pin(e.receipt));
  const p=record(plan,'version epoch authenticated disjoint durable complete legacyFenced issued expires volumes jobs');
  check(p.version===1&&pin(p.epoch));
  for(const key of ['authenticated','disjoint','durable','complete','legacyFenced'])check(p[key]===true);
  const devices=new Set(),volumes=new Map(),jobs=new Set(),objects=new Set(),chains=[];
  for(const v of list(p.volumes,64)){
    record(v,'volume device headroom other grants');
    check(pin(v.volume)&&!volumes.has(v.volume)&&typeof v.device==='string'&&/^[1-9]\d{0,19}$/.test(v.device));
    unique(devices,v.device);
    check(positive(v.headroom)&&natural(v.other));
    const grants=new Map();
    let end=0;
    for(const g of list(v.grants)){
      record(g,'operation offset bytes');
      check(pin(g.operation)&&!grants.has(g.operation)&&natural(g.offset)&&g.offset>=end&&positive(g.bytes));
      end=g.offset+g.bytes;
      check(positive(end));
      grants.set(g.operation,g.bytes);
    }
    // Include unused gaps in the reserved envelope. Other commitments include
    // outstanding and uncertain work outside these preallocated ranges.
    const required=end+v.other+v.headroom;
    check(positive(required));
    volumes.set(v.volume,{v,grants,required:BigInt(required)});
  }
  for(const job of list(p.jobs)){
    record(job,'approval '+jobKeys+' targets');
    check([job.approval,job.operation,job.task,job.scope,job.id,job.queue].every(pin)&&positive(job.revision));
    unique(jobs,job.operation);
    const selected=job.operation===e.operation;
    if(selected)check(job.approval===approval&&jobKeys.split(' ').every(k=>job[k]===e[k]));
    const peaks=new Map();
    for(const t of list(job.targets,32)){
      record(t,'directory volume object peak');
      check(pin(t.volume)&&typeof t.object==='string'&&/^[1-9]\d{0,19}$/.test(t.object)&&positive(t.peak));
      unique(objects,t.volume+'/'+t.object);
      const v=volumes.get(t.volume);
      const peak=(peaks.get(t.volume)??0)+t.peak;
      check(!!v&&positive(peak)&&peak<=v.grants.get(job.operation));
      peaks.set(t.volume,peak);
      if(selected){
        const {chain,available}=measure(disk,t,v.v);
        check(available>=v.required);
        chains.push(chain);
      }
    }
    for(const v of volumes.values())check(v.grants.has(job.operation)===peaks.has(v.v.volume));
  }
  check(jobs.has(e.operation));
  for(const v of volumes.values())for(const op of v.grants.keys())check(jobs.has(op));
  return hash(chains);
}

const guards=new WeakMap();
export function verifiedGuard(g,approval){check(pin(approval)&&guards.get(g)===approval);return g;}
export function createSpaceGuard(source,approval,limits={bytes:4096,entries:64,retentionMs:60000}){
  const {read,fs,now,proof:certify}=source;
  check(pin(approval)&&typeof read==='function'&&typeof now==='function'&&!!fs);
  const log=createDiagnostics(limits,clock);
  function clock(){
    try{
      const t=now();
      check(positive(t)&&t>=prior);
      prior=t;
      return t;
    }catch{failed=true;throw Error('clock');}
  }
  const seen=new Set();
  let original=null,current=null,failed=false,prior=0,cohort=null;
  function verify(input,first){
    try{
      check(!failed && source.fs===fs&&source.read===read&&source.now===now);
      const q=snapshot(input);
      const plan=snapshot(read()),seal=hash(plan);
      check(cohort===null||cohort===seal);
      // Only a separate, independently enforced allocation may back this
      // table. All participating launchers must see the same allocation root.
      check(typeof certify==='function' && certify===source.proof);
      const allocation=record(snapshot(certify()),'epoch table issuer authenticated enforced exclusive restartSafe');
      check(allocation.epoch===plan.epoch && allocation.table===seal && pin(allocation.issuer) &&
        allocation.authenticated===true && allocation.enforced===true &&
        allocation.exclusive===true && allocation.restartSafe===true);
      const start=clock();
      check(positive(plan.issued)&&positive(plan.expires)&&positive(start)&&start>=prior&&
        start>=plan.issued&&start<plan.expires);
      const proof=hash([q,allocation,inspect(plan,q,approval,fs)]);
      check(hash(snapshot(read()))===seal && hash(snapshot(certify()))===hash(allocation) &&
        source.fs===fs && source.read===read && source.proof===certify && source.now===now);
      const time=clock();
      check(positive(time)&&time>=start&&time<plan.expires);
      prior=time;
      if(first){
        unique(seen,q.entry.operation);
        current=proof;cohort=seal;original=q;
      }else check(current===proof);
      log.note(first?'admitted':'verified');
      // Diagnostics sample the same monotonic floor even if the buffer is full.
      check(!failed && clock()<plan.expires && source.now===now);
      return true;
    }catch{failed=true;log.note('held');return false;}
  }
  // An intent changes the receipt and stage, never the admitted job or owner.
  function dispatch(input){
    try{
      const e=record(snapshot(input),jobKeys+' stage owner receipt');
      check(e.stage==='intent'&&pin(e.receipt)&&original!==null&&
        e.owner===original.entry.owner&&jobKeys.split(' ').every(k=>e[k]===original.entry[k]));
      return verify(original,false);
    }catch{failed=true;return false;}
  }
  const guard=freeze({dispatch,admit:q=>verify(q,true),check:q=>verify(q,false),diagnostics:log.read});
  guards.set(guard,approval);
  return guard;
}

const expected=freeze({managed:true,disposable:true,exclusive:true,published:true,clean:true,fullyScanned:true,
  claimsReleased:true,dirty:false,untracked:false,ignored:false,locked:false,active:false,
  ambiguous:false,shared:false,linked:false,protected:false,backup:false,history:false,receipts:false,evidence:false});
function ancestry(x,tip){
  if(x.verified!==true||x.head!==x.approvedHead||x.merge!==x.accepted)return false;
  const seen=new Set();
  let next=tip;
  for(const node of list(x.ancestry,256)){
    record(node,'commit parents');
    if(node.commit!==next||seen.has(next))return false;
    seen.add(next);
    const parents=list(node.parents,2);
    if(!parents.every(p=>oid(p)&&!seen.has(p))||new Set(parents).size!==parents.length)return false;
    if(next===x.merge)return node===x.ancestry.at(-1)&&parents.length===2&&parents[1]===x.head;
    next=parents[0];
  }
  return false;
}

// Pure report over independently authenticated Git and inventory facts.
// There is deliberately no filesystem, Git, removal or execution adapter.
export function planReclamation(input){
  try{
    const p=record(snapshot(input),'version authenticated complete repository target tip items');
    check(p.version===1&&p.authenticated===true&&p.complete===true&&pin(p.repository)&&oid(p.tip));
    check(typeof p.target==='string'&&/^refs\/heads\/[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*$/.test(p.target));
    const ids=new Set(),objects=new Set(),commits=new Map();
    let bytes=0;
    check(Array.isArray(p.items)&&p.items.length<=256);
    const items=p.items.map(row=>{
      const x=record(row,'kind identity volume object owner bytes branch head merge approvedHead accepted verified ancestry facts');
      check([x.identity,x.volume,x.object,x.owner].every(pin)&&[x.head,x.merge,x.approvedHead,x.accepted].every(oid)&&natural(x.bytes));
      unique(ids,x.identity);unique(objects,x.volume+'/'+x.object);
      const reasons=[];
      const kind=['worktree','artifact'].includes(x.kind)?x.kind:'unsupported';
      if(kind==='unsupported')reasons.push('kind');
      if(x.branch!==p.target)reasons.push('branch');
      for(const node of list(x.ancestry,256)){
        const parents=hash(node.parents);
        check(!commits.has(node.commit)||commits.get(node.commit)===parents);
        commits.set(node.commit,parents);
      }
      const verified=ancestry(x,p.tip);
      if(!verified)reasons.push('merge');
      record(x.facts,Object.keys(expected).join(' '));
      for(const [key,value] of Object.entries(expected))if(x.facts[key]!==value)reasons.push(key);
      const estimate=reasons.length?0:x.bytes;
      bytes+=estimate;check(natural(bytes));
      return freeze({kind,identity:x.identity,owner:x.owner,volume:x.volume,object:x.object,
        head:x.head,merge:x.merge,accepted:x.accepted,ancestry:verified?x.ancestry:freeze([]),
        bytes:estimate,reasons:freeze(reasons)});
    });
    return freeze({state:'plan',repository:p.repository,target:p.target,tip:p.tip,bytes,items:freeze(items)});
  }catch{return held;}
}
