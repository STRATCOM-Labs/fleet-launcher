// Trusted bootstrap code. This draft cannot import a candidate or run a worker.
// The original operator supplies the sealed ticket, observations and inert loader.
// The ticket and its pins must come from outside the distribution being checked.
import {createHash} from 'node:crypto';
import {isPromise,isProxy,isSharedArrayBuffer} from 'node:util/types';
import {preflight,composePreview} from './bootstrap-profile.mjs';

const freeze=Object.freeze;
const held=freeze({state:'held',executable:false});
const simulated=freeze({state:'simulated',executable:false});
const sha=x=>createHash('sha256').update(x).digest('hex');
const digest=x=>sha(JSON.stringify(x)+'\n');
const pin=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x)&&!/^0+$/.test(x);
const positive=x=>Number.isSafeInteger(x)&&x>0;
const aborted=Function.prototype.call.bind(Object.getOwnPropertyDescriptor(AbortSignal.prototype,'aborted').get);
const then=Function.prototype.call.bind(Promise.prototype.then);
const discard=()=>undefined;
function check(ok){if(ok!==true)throw Error('held');}
function sync(x){
  if(isPromise(x)){then(x,discard,discard);throw Error('held');}
  check(!isProxy(x));
  return x;
}
function data(x,k){
  const d=Object.getOwnPropertyDescriptor(x,k);
  check(d?.enumerable===true&&Object.hasOwn(d,'value'));
  return sync(d.value);
}
function exact(x,keys){
  sync(x);
  check(x!==null&&typeof x==='object'&&Object.getPrototypeOf(x)===Object.prototype&&Object.isFrozen(x));
  check(Reflect.ownKeys(x).length===keys.length);
  for(const key of keys)data(x,key);
  return x;
}
function list(x,length){
  sync(x);
  check(Array.isArray(x)&&Object.getPrototypeOf(x)===Array.prototype&&x.length===length);
  check(Reflect.ownKeys(x).length===length+1);
  for(let i=0;i<length;i++)data(x,i);
  return x;
}
const typed=Object.getPrototypeOf(Uint8Array.prototype);
const field=(b,k)=>Object.getOwnPropertyDescriptor(typed,k).get.call(b);
function copy(b,limit){
  sync(b);
  check(Buffer.isBuffer(b)&&Object.getPrototypeOf(b)===Buffer.prototype);
  const buffer=field(b,'buffer'),length=field(b,'byteLength');
  check(!isSharedArrayBuffer(buffer)&&length>0&&length<=limit);
  return Buffer.from(new Uint8Array(buffer,field(b,'byteOffset'),length));
}

const variant='compose-windows-host/v2';
const entry='compose-entry.mjs',inventory='compose-inventory.mjs',profile='compose/home.json';
const runtimePins=freeze({
  '22.20.0':'FDDDBF4581E046B8102815D56208D6A248950BB554570B81519A8A5DACFEE95D',
  '22.22.2':'AE1A50511BE58E987483FDBC12125407443926D2D394669ADE2352776E920DD3'
});
// Entry R3 / Host R4 schema. The same operator authenticates their joint pin
// independently of the files and the selector's release approval.
const dependencies=['claim-ledger.mjs','compose-backend.mjs','compose-composition.mjs',
  'compose-custody.mjs',entry,'compose-handoff.mjs','compose-host.mjs',
  'compose-identity.mjs','compose-isolation.mjs','storage.mjs'];
const members=[...dependencies,inventory,profile,'BOOTSTRAP.md'].sort();
const required=freeze({variant,profile:'opencode-go',platform:'win32',arch:'x64',target:'linux/amd64',
  network:'none',delivery:'compose-stdio/v1',inference:'host-mediated',acp:'stdio',authenticated:true,
  signed:true,approved:true,exclusive:true,immutable:true,continuous:true,included:true,
  legacyFenced:true,fallback:false,service:false,directNetwork:false});
const facts=Object.keys(required).concat('ticket signal host generation runtime binary provenance objects simulate'.split(' '));

function validateTicket(t){
  exact(t,'version commit identity profilePin checks publication closure host generation runtime binary ids issued expires provenance'.split(' '));
  check(typeof t.runtime==='string'&&Object.hasOwn(runtimePins,t.runtime)&&t.binary===runtimePins[t.runtime]);
  check(typeof t.version==='string'&&typeof t.commit==='string'&&positive(t.generation));
  check(positive(t.issued)&&positive(t.expires)&&t.issued<t.expires);
  for(const key of ['identity','profilePin','checks','publication','closure','host','provenance'])check(pin(t[key]));
  exact(t.ids,members);
  const bindings=members.map(n=>[n,t.ids[n]]);
  const ids=new Set();
  for(const [,id] of bindings){check(pin(id)&&!ids.has(id));ids.add(id);}
  check(t.provenance===digest(['deployment/v1',t.version,t.commit,t.identity,t.checks,t.publication,
    t.profilePin,t.closure,t.host,t.generation,t.runtime,t.binary,t.issued,t.expires,bindings]));
}

function observe(port,first){
  const {selector,ticket:t,simulate}=port;
  check(!aborted(selector.signal));
  const live=exact(port.observe(),facts);
  for(const [k,v] of Object.entries(required))check(live[k]===v);
  check(live.ticket===t&&live.simulate===simulate&&live.signal===selector.signal);
  for(const k of ['host','generation','runtime','binary','provenance'])check(live[k]===t[k]);
  if(first)for(const k of facts)check(live[k]===first[k]);
  const objects=exact(live.objects,members);
  for(const name of members){
    const file=exact(objects[name],['id','bytes']);
    check(file.id===t.ids[name]);
  }
  check(!aborted(selector.signal));
  return live;
}

// Compare the entire inert inventory encoding, including its envelope. Treat
// even a harmless format change as requiring explicit interface review.
function checkInventory(text,hashes){
  const rows=(names,values)=>names.map(k=>"    '"+k+"':'"+values[k].toUpperCase()+"'").join(',\n');
  const expected=[
    '// JS-only v2 source list. The outer approved manifest separately pins this',
    '// inventory. The home profile is authenticated data, never executable code.',
    'export const inventory=Object.freeze({',
    "  variant:'"+variant+"',",
    "  profileDigest:'"+hashes[profile].toUpperCase()+"',",
    '  runtimes:Object.freeze({',rows(Object.keys(runtimePins),runtimePins),'  }),',
    '  files:Object.freeze({',rows(dependencies,hashes),'  })','})',''
  ].join('\n');
  check(text===expected);
}

function checkHome(b){
  check(b.length<=65536);
  const p=JSON.parse(b.toString('utf8'));
  check(Buffer.from(JSON.stringify(p,null,2)+'\n').equals(b));
  exact(freeze(p),'version site backend profile provider image trust includedOnly fallback roles'.split(' '));
  check(p.version===1&&p.site==='home'&&p.backend==='compose'&&p.profile===required.profile&&
    p.provider==='opencode'&&p.trust==='synthetic'&&p.includedOnly===true&&p.fallback===false);
  // Existing planner and custody checks still own role eligibility and image use.
}

function image(t,signal,source,objects){
  // Never reopen a member by path. Retain the same operator-bound byte objects
  // as the selector and reconstruct the selected archive from independent copies.
  sync(source);
  const files=list(data(source,'files'),members.length);
  const seen=new Set(),buffers=new Set(),copies=[],hashes=Object.create(null),modules=Object.create(null);
  let remaining=32*1024*1024;
  for(const pair of files){
    const [name,body]=list(pair,2);
    check(members.includes(name)&&!seen.has(name)&&!buffers.has(body)&&objects[name].bytes===body);
    seen.add(name);buffers.add(body);
    const b=copy(body,remaining);
    remaining-=b.length;
    copies.push([name,b]);
    hashes[name]=sha(b);
    if(name===profile)checkHome(b);
    if(name.endsWith('.mjs')){
      const text=b.toString('utf8');
      check(Buffer.from(text).equals(b));
      modules[name]=text;
    }
  }
  const a=composePreview(t.version,t.commit,copies);
  check(a.state==='preview'&&a.identity===t.identity&&a.name===data(source,'name'));
  check(a.bytes.equals(copy(data(source,'archive'),a.bytes.length)));
  check(a.index.equals(copy(data(source,'manifest'),a.index.length)));
  check(hashes[profile]===t.profilePin);
  checkInventory(modules[inventory],hashes);
  check(t.closure===digest([variant,entry,hashes[entry],hashes[inventory],hashes['compose-host.mjs']]));
  return freeze({entry,identity:t.identity,modules:freeze(modules),signal});
}

// Only the already authenticated operator can furnish this port. Observe must
// independently attest the original physical identities, protected handles,
// path confinement and joint deployment. Abort before any authority changes.
// simulate consumes a closed set of strings without file, package or URL lookup.
export function simulateImport(port){
  try{
    check(arguments.length===1);
    const {selector:s,ticket:t,simulate}=exact(port,['selector','ticket','observe','simulate']);
    exact(s,'signal inspect review approved compose current now'.split(' '));
    for(const f of [port.observe,simulate,s.inspect,s.review,s.approved,s.compose,s.current,s.now])check(typeof f==='function');
    const signal=s.signal;
    check(Object.getPrototypeOf(signal)===AbortSignal.prototype&&!aborted(signal));
    validateTicket(t);
    const live=observe(port);
    let source,policy,raw,last=0;
    function now(){
      const n=sync(s.now());
      check(positive(n)&&n>=last&&n>=t.issued&&n<t.expires&&!aborted(signal));
      last=n;
      return n;
    }
    const selected=preflight(['compose','opencode-go'],freeze({
      signal,now,inspect:()=>s.inspect(),review:()=>raw=s.review(),compose:()=>s.compose(),
      approved(p,r){
        check(r.entry===entry);
        for(const k of ['identity','checks','publication','version','commit','profilePin'])check(r[k]===t[k]);
        return s.approved(p,r);
      },
      current(p,r,a){policy=p;source=a;return s.current(p,r,a);}
    }));
    check(selected.state==='verified'&&selected.identity===t.identity);
    observe(port,live);
    check(now()<policy.expires&&sha(copy(raw,8192))===policy.approval);
    const verified=image(t,signal,source,live.objects);
    check(!aborted(signal));
    const ok=sync(simulate(verified));
    return ok===true&&!aborted(signal)?simulated:held;
  }catch{return held;}
}
