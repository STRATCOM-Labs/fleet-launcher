// Offline, manual release tooling. No network, Git client, execution or publication.
import { createHash } from 'node:crypto';
import { lstatSync, readFileSync, readdirSync, writeFileSync, realpathSync } from 'node:fs';
import { join, resolve, parse } from 'node:path';

export const members=Object.freeze([
  ".gitattributes",
  ".github/workflows/ci.yml",
  "BOOTSTRAP.md",
  "README.md",
  "RELEASE.md",
  "WindowsEntry.cs",
  "WindowsOperator.cs",
  "WindowsSigner.cs",
  "WindowsSupervisor.Tests.cs",
  "WindowsSupervisor.cs",
  "authority.mjs",
  "authority.test.mjs",
  "bootstrap-profile.mjs",
  "bootstrap-profile.test.mjs",
  "built-in-operator.mjs",
  "built-in-operator.test.mjs",
  "claim-ledger.mjs",
  "claim-ledger.test.mjs",
  "compose-backend.mjs",
  "compose-backend.test.mjs",
  "compose/home.json",
  "compose/work.json",
  "delivery.mjs",
  "delivery.test.mjs",
  "enrollment.mjs",
  "enrollment.test.mjs",
  "fleet-scheduler.mjs",
  "fleet-scheduler.test.mjs",
  "fleet.mjs",
  "fleet.test.mjs",
  "github-app.mjs",
  "github-app.test.mjs",
  "isolation.test.mjs",
  "native-host.mjs",
  "native-host.test.mjs",
  "native-observation.mjs",
  "native-observation.test.mjs",
  "native-pull.mjs",
  "native-pull.test.mjs",
  "operator-authority.mjs",
  "operator-authority.test.mjs",
  "operator-entry.mjs",
  "operator-entry.test.mjs",
  "operator-host.mjs",
  "operator-host.test.mjs",
  "operator-issues.mjs",
  "operator-issues.test.mjs",
  "operator.mjs",
  "operator.test.mjs",
  "package.json",
  "queue.mjs",
  "queue.test.mjs",
  "release.mjs",
  "release.test.mjs",
  "standalone.mjs",
  "standalone.test.mjs",
  "storage.mjs",
  "storage.test.mjs"
]);
const repository='STRATCOM-Labs/fleet-launcher';
const workflow='.github/workflows/ci.yml';
const matrix=['22.20.0','22.22.2','24.2.0'];
const profiles=['claude-enterprise','opencode-go'];
const sha=b=>createHash('sha256').update(b).digest('hex');
const bytes=x=>Buffer.from(JSON.stringify(x)+'\n');
const check=b=>{if(!b)throw Error('held');};
const id=x=>Number.isSafeInteger(x)&&x>0;
const hex=(x,n=64)=>typeof x==='string' && x.length===n && /^[a-f0-9]+$/.test(x) && !/^0+$/.test(x);
function exact(value,keys){
  check(value && Object.getPrototypeOf(value)===Object.prototype &&
    Object.keys(value).sort().join(' ')===keys.split(' ').sort().join(' '));
  return value;
}
function json(input,fields){
  check(Buffer.isBuffer(input)&&input.length<=262144);
  const x=exact(JSON.parse(input.toString()),fields);
  check(bytes(x).equals(input));
  return x;
}
function number(v){
  check(typeof v==='string'&&/^(0|[1-9]\d{0,6})\.(0|[1-9]\d{0,6})\.(0|[1-9]\d{0,6})$/.test(v));
  return v.split('.').map(Number);
}
function newest(a,b){
  const x=number(a.version),y=number(b.version);
  return y[0]-x[0]||y[1]-x[1]||y[2]-x[2];
}
function select(io,profile,head,pin){
  check(profiles.includes(profile)&&hex(head,40)&&hex(pin));
  const raw=io.read('review.json');
  check(sha(raw)===pin);
  const catalog=json(raw,'repository main releases');
  check(catalog.repository===repository && catalog.main===head && Array.isArray(catalog.releases) &&
    catalog.releases.length>0&&catalog.releases.length<=256);
  const versions=new Set(),commits=new Set();
  for(const row of catalog.releases){
    exact(row,'version commit tree profiles approved archive manifest checks');
    number(row.version);
    check(!versions.has(row.version)&&!commits.has(row.commit)&&hex(row.commit,40)&&hex(row.tree,40));
    versions.add(row.version);commits.add(row.commit);
    check(row.approved===true && [row.archive,row.manifest,row.checks].every(v=>hex(v)) &&
      Array.isArray(row.profiles)&&row.profiles.length>0&&new Set(row.profiles).size===row.profiles.length &&
      row.profiles.every(p=>profiles.includes(p)));
  }
  const pick=catalog.releases.filter(r=>r.profiles.includes(profile)).sort(newest)[0];
  // A catalog entry cannot lift the v0.10.0 distribution hold.
  check(pick?.commit===head && pick.version!=='0.10.0');
  return pick;
}
function verifyCI(raw,pick,source){
  check(sha(raw)===pick.checks);
  const c=json(raw,'repository workflow workflowSHA256 event branch commit tree run attempt status conclusion jobs');
  check(c.repository===repository && c.workflow===workflow && c.workflowSHA256===sha(source.get(workflow)) &&
    c.event==='push'&&c.branch==='main'&&c.commit===pick.commit&&c.tree===pick.tree&&id(c.run)&&id(c.attempt)&&
    c.status==='completed'&&c.conclusion==='success'&&Array.isArray(c.jobs)&&c.jobs.length===matrix.length);
  const seen=new Set();
  for(const [index,j] of c.jobs.entries()){
    exact(j,'id name commit conclusion');
    check(id(j.id)&&!seen.has(j.id)&&j.name==='Windows Node '+matrix[index]&&
      j.commit===c.commit&&j.conclusion==='success');
    seen.add(j.id);
  }
  return c;
}

// SHA-1 identifies Git objects. Independent SHA-256 pins cover every distribution byte.
function object(kind,data){
  return createHash('sha1').update(kind+' '+data.length+'\0').update(data).digest();
}
export function gitTree(files){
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

function directory(io,dir,entries){
  const names=io.list(dir);
  check(Array.isArray(names)&&JSON.stringify([...names].sort())===JSON.stringify([...entries].sort()));
}
function assemble(io){
  directory(io,'source',[...members.filter(n=>!n.includes('/')),'.github','compose']);
  directory(io,'source/compose',['home.json','work.json']);
  directory(io,'source/.github',['workflows']);
  directory(io,'source/.github/workflows',['ci.yml']);
  const source=new Map();
  for(const n of members){
    const data=io.read('source/'+n);
    check(Buffer.isBuffer(data)&&data.length>0&&data.length<=1048576);
    source.set(n,Buffer.from(data));
  }
  const pkg=JSON.parse(source.get('package.json').toString());
  number(pkg.version);
  check(pkg.name==='fleet-launcher'&&JSON.stringify([...pkg.files,'package.json'].sort())===JSON.stringify(members)&&
    source.get('RELEASE.md').toString().startsWith('# Fleet Launcher v'+pkg.version+'\n'));
  const archive=zip(source);
  const manifest=Buffer.from([...source].map(([n,b])=>sha(b)+'  '+n+'\n').join(''));
  const meta={version:pkg.version,tree:gitTree(source),archive:sha(archive),manifest:sha(manifest)};
  return {source,archive,manifest,meta};
}

function confirmPublication(raw,published,review,pick,assets){
  check(hex(published)&&sha(raw)===published);
  const x=json(raw,'repository release commit review tag draft prerelease assets');
  check(x.repository===repository && id(x.release) && x.commit===pick.commit && x.review===review &&
    x.tag==='v'+pick.version && x.draft===false && x.prerelease===false &&
    Array.isArray(x.assets)&&x.assets.length===assets.size);
  const ids=new Set(),names=new Set();
  for(const a of x.assets){
    exact(a,'id name digest');
    check(id(a.id)&&!ids.has(a.id)&&assets.has(a.name)&&!names.has(a.name)&&sha(assets.get(a.name))===a.digest);
    ids.add(a.id);names.add(a.name);
  }
}

export function releaseCommand(args,io){
  try{
    const [mode,profile,head,pin]=args;
    if(mode==='preview'){
      check(args.length===1);
      return Object.freeze({state:'preview',...assemble(io).meta});
    }
    check(mode==='confirm'?args.length===5:args.length===4&&['discover','prepare','verify'].includes(mode));
    const [major,minor]=number(process.versions.node);
    check(matrix.includes(process.versions.node)||major>24||(major===24&&minor>=2));
    const pick=select(io,profile,head,pin);
    const {source,archive,manifest,meta}=assemble(io);
    check(Object.keys(meta).every(k=>meta[k]===pick[k]));
    const ci=verifyCI(io.read('checks.json'),pick,source);
    if(mode==='discover')return Object.freeze({state:'selected',version:pick.version,commit:pick.commit,tree:pick.tree});
    const archiveName='fleet-launcher-v'+meta.version+'.zip';
    const assets=new Map([
      [archiveName,archive],['SHA256SUMS',manifest],['RELEASE.md',source.get('RELEASE.md')],
      ['PROVENANCE.json',bytes({repository,commit:head,...meta,archiveName,
        notes:sha(source.get('RELEASE.md')),review:pin,checks:pick.checks,ci})]
    ]);
    if(mode==='prepare'){
      directory(io,'artifacts',[]);
      for(const [name,b] of assets)io.create('artifacts/'+name,Buffer.from(b));
    }
    directory(io,'artifacts',assets.keys());
    for(const [name,b] of assets)check(b.equals(io.read('artifacts/'+name)));
    if(mode==='confirm')confirmPublication(io.read('published.json'),args[4],pin,pick,assets);
    const state=mode==='confirm'?'confirmed':mode==='prepare'?'prepared':'verified';
    return Object.freeze({state,commit:head,...meta});
  }catch{return Object.freeze({state:'held'});}
}

// Only explicit command execution reads the staging directory. No extraction,
// overwrites, remote requests, credentials, publication or implicit install.
function local(){
  const root=resolve('.');
  function safe(name,dir){
    const path=join(root,name);
    let cursor=parse(path).root;
    for(const part of path.slice(cursor.length).split(/[/\\]/)){
      cursor=join(cursor,part);
      const s=lstatSync(cursor);
      check(!s.isSymbolicLink()&&realpathSync.native(cursor)===cursor);
      if(dir||cursor!==path)check(s.isDirectory());
      else check(s.isFile()&&s.nlink===1&&s.size<=40*1024*1024);
    }
    return path;
  }
  return {
    list:n=>readdirSync(safe(n,true)),
    read:n=>readFileSync(safe(n,false)),
    create(n,b){
      const [dir,file]=n.split('/');
      check(dir==='artifacts'&&n===dir+'/'+file);
      writeFileSync(join(safe(dir,true),file),b,{flag:'wx'});
    }
  };
}
if(import.meta.main){
  const result=releaseCommand(process.argv.slice(2),local());
  process.stdout.write(JSON.stringify(result)+'\n');
  if(result.state==='held')process.exitCode=1;
}
