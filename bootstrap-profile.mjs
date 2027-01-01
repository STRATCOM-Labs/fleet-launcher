// Offline selection only. No imports from either runtime and no activation.
import {createHash} from 'node:crypto';
import {isPromise,isProxy,isSharedArrayBuffer} from 'node:util/types';

const held=Object.freeze({state:'held'});
const sha=b=>createHash('sha256').update(b).digest('hex');
const json=x=>Buffer.from(JSON.stringify(x)+'\n');
const pin=(s,n=64)=>typeof s==='string'&&s.length===n&&!/[^0-9a-f]/.test(s)&&!/^(0)+$/.test(s);
const positive=n=>Number.isSafeInteger(n)&&n>0;
const maxBytes=32*1024*1024;
function check(ok){if(!ok)throw Error('held');}

// Out-of-contract asynchronous replies cannot authorize selection. Drain only
// genuine promises, bypassing instance methods and arbitrary thenables.
const settle=Function.prototype.call.bind(Promise.prototype.then);
const discard=()=>undefined;
function sync(value){
  if(isPromise(value)){
    settle(value,discard,discard);
    throw Error('held');
  }
  return value;
}

// The existing operator must authenticate the same one-shot signal in both
// the protected policy and the frozen port. Abort synchronously before any
// custody or approval change. A later grant requires a fresh inspection.
const revoked=Function.prototype.call.bind(
  Object.getOwnPropertyDescriptor(AbortSignal.prototype,'aborted').get);
function plain(x){
  check(x&&typeof x==='object'&&!isProxy(x)&&Object.getPrototypeOf(x)===Object.prototype);
}
function data(x,k){
  const d=Object.getOwnPropertyDescriptor(x,k);
  check(d?.enumerable&&Object.hasOwn(d,'value'));
  return d.value;
}
function exact(x,fields){
  plain(x);
  const keys=fields.split(' ');
  check(Reflect.ownKeys(x).length===keys.length);
  for(const k of keys)data(x,k);
  return x;
}
function array(x,min,max=min){
  check(!isProxy(x)&&Array.isArray(x)&&Object.getPrototypeOf(x)===Array.prototype);
  check(x.length>=min&&x.length<=max&&Reflect.ownKeys(x).length===x.length+1);
  for(let i=0;i<x.length;i++)data(x,i);
  return x;
}
const typed=Object.getPrototypeOf(Uint8Array.prototype);
const field=(x,k)=>Object.getOwnPropertyDescriptor(typed,k).get.call(x);
function bytes(x,limit){
  check(!isProxy(x)&&Buffer.isBuffer(x)&&Object.getPrototypeOf(x)===Buffer.prototype);
  // Read the underlying byte range without invoking a supplied conversion hook.
  const b=field(x,'buffer'),n=field(x,'byteLength');
  check(n>0&&n<=limit&&!isSharedArrayBuffer(b));
  return Buffer.from(new Uint8Array(b,field(x,'byteOffset'),n));
}
function parts(v){
  check(typeof v==='string'&&v.length<=23&&/^(0|[1-9]\d{0,6})\.(0|[1-9]\d{0,6})\.(0|[1-9]\d{0,6})$/.test(v));
  return v.split('.').map(Number);
}
function versionAtLeast(v,floor){
  const a=parts(v),b=parts(floor);
  check(v!=='0.10.0');
  return (a[0]-b[0]||a[1]-b[1]||a[2]-b[2])>=0;
}
function pathParts(name){
  check(typeof name==='string'&&name.length<=200);
  const parts=name.split('/');
  check(parts.length<=12);
  for(const p of parts){
    check(/^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,95}$/.test(p)&&!p.endsWith('.'));
    check(!/^(con|prn|aux|nul|com\d|lpt\d)(\.|$)/i.test(p));
  }
  check(!/\.(cs|dll|exe|ps1|cmd|bat)$/i.test(name));
  check(!/^(native-.*|operator-entry|operator-host)\.mjs$/i.test(parts.at(-1)));
  return parts;
}
function sources(input){
  const directories=new Map(),files=new Map(),seen=new Set();
  let total=0;
  for(const pair of array(input,2,512)){
    const [name,body]=array(pair,2);
    const components=pathParts(name);
    let prefix='';
    for(const segment of components.slice(0,-1)){
      prefix=prefix?prefix+'/'+segment:segment;
      const key=prefix.toLowerCase();
      check(!seen.has(key)&&(!directories.has(key)||directories.get(key)===prefix));
      directories.set(key,prefix);
    }
    const key=name.toLowerCase();
    check(!seen.has(key)&&!directories.has(key));
    seen.add(key);
    const copy=bytes(body,maxBytes-total);
    total+=copy.length;
    files.set(name,copy);
  }
  check(files.has('BOOTSTRAP.md'));
  return new Map([...files.keys()].sort().map(k=>[k,files.get(k)]));
}

// SHA-1 identifies Git objects. Independent SHA-256 pins cover every distribution byte.
function object(kind,data){
  return createHash('sha1').update(kind+' '+data.length+'\0').update(data).digest();
}
function gitTree(files){
  function tree(prefix){
    const records=new Map();
    for(const [name,data] of files){
      if(!name.startsWith(prefix))continue;
      const path=name.slice(prefix.length),slash=path.indexOf('/');
      const key=slash<0?path:path.slice(0,slash+1);
      if(records.has(key))continue;
      const mode=slash<0?'100644 ':'40000 ';
      const hash=slash<0?object('blob',data):tree(prefix+key);
      records.set(key,Buffer.concat([Buffer.from(mode+key.replace(/\/$/,'')+'\0'),hash]));
    }
    return object('tree',Buffer.concat([...records.keys()].sort().map(k=>records.get(k))));
  }
  return tree('').toString('hex');
}

// Stored ZIP entries, fixed 1980-01-01 timestamp, ASCII paths, no links or extra fields.
const table=Uint32Array.from({length:256},(_,c)=>{
  for(let i=0;i<8;i++)c=(c>>>1)^((c&1)?0xedb88320:0);
  return c;
});
function zip(files){
  const local=[],central=[];
  let offset=0;
  for(const [name,data] of files){
    let crc=0xffffffff;
    for(const byte of data)crc=(crc>>>8)^table[(crc^byte)&255];
    const path=Buffer.from(name),header=Buffer.alloc(30);
    header.writeUInt32LE(0x04034b50);
    header.writeUInt16LE(20,4);
    header.writeUInt16LE(33,12);
    header.writeUInt32LE((~crc)>>>0,14);
    header.writeUInt32LE(data.length,18);
    header.writeUInt32LE(data.length,22);
    header.writeUInt16LE(path.length,26);
    local.push(header,path,data);
    const index=Buffer.alloc(46);
    index.writeUInt32LE(0x02014b50);
    index.writeUInt16LE(20,4);
    header.copy(index,6,4);
    index.writeUInt32LE(offset,42);
    central.push(index,path);
    offset+=header.length+path.length+data.length;
  }
  const end=Buffer.alloc(22),directory=Buffer.concat(central);
  end.writeUInt32LE(0x06054b50);
  end.writeUInt16LE(files.size,8);
  end.writeUInt16LE(files.size,10);
  end.writeUInt32LE(directory.length,12);
  end.writeUInt32LE(offset,16);
  return Buffer.concat([...local,directory,end]);
}

function identity(backend,{version,commit,tree,archive,manifest}){
  return sha(json(['fleet-launcher/'+backend+'/v1',version,commit,tree,archive,manifest]));
}
// The projection comes from a separately approved source list. This helper
// neither discovers members nor signs, publishes or extracts anything.
function project(version,commit,files){
  check(pin(commit,40)&&versionAtLeast(version,'0.0.0'));
  const index=Buffer.from([...files].map(([n,b])=>sha(b)+'  '+n+'\n').join(''));
  const bytes=zip(files);
  const meta={version,commit,tree:gitTree(files),archive:sha(bytes),manifest:sha(index)};
  return Object.freeze({state:'preview',...meta,identity:identity('compose',meta),
    bytes,index,name:'fleet-launcher-compose-v'+version+'.zip'});
}
export function composePreview(version,commit,files){
  try{return project(version,commit,sources(files));}catch{return held;}
}

function select(args,p,signal){
  const [backend,profile]=array(args,2);
  check(backend==='native'||backend==='compose');
  check(profile==='opencode-go'||(backend==='native'&&profile==='claude-enterprise'));
  exact(p,'backend profile profilePin host site provider worker network includedOnly fallback main latest minimum approval projection issued expires signal');
  check(p.signal===signal);
  check(Object.isFrozen(p)&&p.backend===backend&&p.profile===profile&&pin(p.profilePin));
  const home=profile==='opencode-go',compose=backend==='compose';
  check(p.host==='win32'&&p.site===(home?'home':'work')&&p.provider===(home?'opencode':'anthropic'));
  check(p.worker===(compose?'linux':'native')&&p.network===(compose?'none':'native'));
  check(p.includedOnly===true&&p.fallback===false&&pin(p.main,40)&&pin(p.approval));
  check(compose?pin(p.projection):p.projection===null);
  check(positive(p.issued)&&positive(p.expires)&&versionAtLeast(p.latest,p.minimum));
}
function review(p,raw){
  check(sha(raw)===p.approval);
  const fields='backend profile profilePin version commit tree entry archive manifest identity checks publication';
  const r=exact(JSON.parse(raw.toString('utf8')),fields);
  check(Object.keys(r).join(' ')===fields&&json(r).equals(raw));
  check(r.backend===p.backend&&r.profile===p.profile&&r.profilePin===p.profilePin);
  check(r.version===p.latest&&r.commit===p.main&&pin(r.tree,40));
  check(pin(r.archive)&&pin(r.manifest)&&pin(r.checks)&&pin(r.publication));
  check(r.identity===identity(r.backend,r));
  if(r.backend==='compose'){
    pathParts(r.entry);
    check(r.entry.endsWith('.mjs')&&!r.entry.endsWith('.test.mjs'));
  }else check(r.entry===null);
  return Object.freeze(r);
}
function match(p,r,source){
  if(r.backend==='native'){
    exact(source,'state commit version tree archive manifest');
    check(source.state==='confirmed');
    for(const key of ['commit','version','tree','archive','manifest'])check(source[key]===r[key]);
  }else{
    exact(source,'name archive manifest files');
    const files=sources(source.files);
    check(files.has(r.entry)&&sha(json([r.entry,...files.keys()]))===p.projection);
    const a=project(r.version,r.commit,files);
    check(a.name===source.name&&a.identity===r.identity);
    check(a.bytes.equals(bytes(source.archive,a.bytes.length)));
    check(a.index.equals(bytes(source.manifest,a.index.length)));
  }
}

// Test seam for the existing trusted operator only. No callbacks are accepted
// from arguments, archive contents, review JSON or the worker.
export function preflight(args,io){
  try{
    plain(io);
    check(Object.isFrozen(io));
    const request=array(args,2).slice();
    const [backend,profile]=request;
    check(backend==='native'||backend==='compose');
    for(const k of ['inspect','review','approved',backend,'current','now']){
      const fn=data(io,k);
      check(typeof fn==='function'&&!isProxy(fn));
    }
    const signal=sync(data(io,'signal'));
    check(!isProxy(signal)&&Object.getPrototypeOf(signal)===AbortSignal.prototype&&!revoked(signal));
    const p=sync(io.inspect());
    select(request,p,signal);
    check(!revoked(signal));
    const start=sync(io.now());
    check(positive(start)&&p.issued<=start&&start<p.expires);
    check(!revoked(signal));
    const raw=sync(io.review());
    const r=review(p,bytes(raw,8192));
    check(!revoked(signal)&&sync(io.approved(p,r))===true&&!revoked(signal));
    const source=sync(io[backend]());
    match(p,r,source);
    check(!revoked(signal)&&sync(io.current(p,r,source))===true&&!revoked(signal));
    const end=sync(io.now());
    check(positive(end)&&start<=end&&end<p.expires);
    select(args,p,signal);
    check(sha(bytes(raw,8192))===p.approval);
    match(p,r,source);
    const result=Object.freeze({state:'verified',backend,profile,version:r.version,commit:r.commit,identity:r.identity});
    // No clock, custody callback or artifact read after this intrinsic guard.
    return revoked(signal)?held:result;
  }catch{return held;}
}
