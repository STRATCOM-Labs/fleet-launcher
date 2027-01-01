// Run alone. Install the process tripwire before loading either the launcher
// or its entire injected-port regression suite, including recovery paths.
import { test, after, mock } from 'node:test';
import assert from 'node:assert/strict';
import processes from 'node:child_process';
import net from 'node:net';
import dgram from 'node:dgram';
import http from 'node:http';
import https from 'node:https';
import tls from 'node:tls';
import dns from 'node:dns';
import { syncBuiltinESMExports } from 'node:module';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';

assert.equal(process.permission.has('child'),false);
assert.equal(process.permission.has('worker'),false);
const old=process.env.PATH;
process.env.PATH='';
let attempts=0;
function deny(){attempts++;throw Error('process denied');}
const sentinel=mock.method(processes,'spawn',deny);
for(const name of ['spawnSync','exec','execSync','execFile','execFileSync','fork'])
  mock.method(processes,name,deny);
mock.method(processes.ChildProcess.prototype,'spawn',deny);
let contacts=0;
function denyContact(){contacts++;throw Error('contact denied');}
for(const [target,methods] of [[net.Socket.prototype,['connect']],[net.Server.prototype,['listen']],
  [dgram,['createSocket']],[http,['request','get']],[https,['request','get']],
  [tls,['connect']],[dns,['lookup','resolve']],[globalThis,['fetch']]])
  for(const name of methods)mock.method(target,name,denyContact);
syncBuiltinESMExports();

after(()=>{
  mock.restoreAll();
  syncBuiltinESMExports();
  if(old===undefined) delete process.env.PATH;
  else process.env.PATH=old;
  assert.equal(attempts,1,'unexpected process attempt');
  assert.equal(contacts,0,'unexpected network attempt');
});

// The positive control calls only the replacement with no command or arguments.
assert.equal(processes.spawn,sentinel);
assert.throws(()=>sentinel(),/process denied/);
assert.equal(attempts,1);
assert.equal(process.connected,undefined);
assert.equal(process.send,undefined);
const code=['operator-entry.mjs','operator-host.mjs','enrollment.mjs','operator-issues.mjs','github-app.mjs','release.mjs','storage.mjs','queue.mjs','delivery.mjs','compose-backend.mjs','bootstrap-profile.mjs','fleet-scheduler.mjs','claim-ledger.mjs','operator.mjs','authority.mjs','built-in-operator.mjs','native-host.mjs','native-observation.mjs','native-pull.mjs'].map(n=>readFileSync(new URL(n,import.meta.url),'utf8')).join('\n');
assert.doesNotMatch(code,/child_process|worker_threads|\bpwsh\b|powershell|cmd\.exe|process\.getBuiltinModule|\bimport\s*\(/i);
// Admit literal, reviewed module edges only. Pin the source bytes separately
// so text matching never authenticates the contents of a module.
const fleetEager=['node:crypto','node:util/types','./storage.mjs','./storage.mjs',
  './queue.mjs','./queue.mjs'];
const fleetLazy=['./standalone.mjs','./compose-cli.mjs','./compose-operator.mjs','./compose-access.mjs'];
function verifyModuleImports(source,expectedEager,expectedLazy){
  let remainder=source.replace(/^[ \t]*\/\/[^\r\n]*/gm,'');
  const eager=[],lazy=[];
  remainder=remainder.replace(/^(?:import[ \t]+(?:[^'"\r\n;]+?[ \t]+from[ \t]+)?|export[ \t]+(?:\*|\{[^}\r\n]*\})[ \t]+from[ \t]+)(['"])([^'"\r\n]+)\1[ \t]*;?[ \t]*$/gm,
    (_line,_quote,target)=>{eager.push(target);return '';});
  remainder=remainder.replace(/(?<![\w$.-])import\('([^']+)'\)/g,
    (_expression,target)=>{lazy.push(target);return '';});
  assert.deepEqual(eager,expectedEager);
  assert.deepEqual(lazy,expectedLazy);
  assert.doesNotMatch(remainder.replace(/\bimport\.meta\.main\b/g,''),/(?<![\w$-])import\b/);
  assert.doesNotMatch(source,/child_process|worker_threads|\bpwsh\b|powershell|cmd\.exe|process\.getBuiltinModule|\b(?:eval|Function|require)\s*\(/i);
}

function pinnedSource(name,digest){
  const bytes=readFileSync(new URL(name,import.meta.url));
  assert.equal(createHash('sha256').update(bytes).digest('hex').toUpperCase(),digest,name);
  return bytes.toString('utf8');
}
const fleetSource=pinnedSource('fleet.mjs','A62E07267C39D7D3DFE9DF9EAA68759CC0B739D7A3E1525F514412B9B597D398');
verifyModuleImports(fleetSource,fleetEager,fleetLazy);

// The complete Compose source assembly is required for this audit. Its reviewed
// members stay separate from the 58-member native package inventory.
const composeSources=[
  ["claim-ledger.mjs","7C923CC21536EC8E875ABF65665AB5D85506A035D53D16A320474A210DA38FDE",["node:crypto","node:util/types"],[]],
  ["compose-attached-guard.mjs","BA3EB3483E8C9A2927F0CCFBC33AC744358C02F7D265C0AB1D693C3005A10717",["node:util/types","./compose-lifecycle.mjs"],[]],
  ["compose-backend.mjs","EC6B5BA20AE1F07DC4396840C32A1A1302B8C45775A3995B2DF9DE844CEE2626",["node:crypto","node:util/types","./claim-ledger.mjs","./storage.mjs"],[]],
  ["compose-composition.mjs","86C9B09891CA3B695503C5D7FD43A7D7B85975B7A27A529A2214F3BA6C53DFD0",["node:util/types","./compose-custody.mjs","./compose-isolation.mjs","./compose-handoff.mjs"],[]],
  ["compose-custody.mjs","93B1FBC27FD8049849DFF8E37D06596A31DAD748FC95966AE491E1B95C1E706C",["node:util/types","./storage.mjs"],[]],
  ["compose-entry.mjs","E90584413FD8FCDCD0E97196C00369097C9311EC19E969C2100038FF004D5B7A",["node:util/types","./compose-inventory.mjs"],["./compose-host.mjs"]],
  ["compose-handoff.mjs","73263CA3A0918D7F3B999C79E6C74A40A94449053039D631D3E9B4F6F75BC100",["./compose-identity.mjs","node:crypto","node:util/types","./compose-isolation.mjs","./claim-ledger.mjs","./storage.mjs"],[]],
  ["compose-host.mjs","1AE7C0AA6820CA74025F8DF691295F9098A4975AECD7395E5412289A098765CE",["./compose-identity.mjs","node:crypto","node:util/types","./compose-composition.mjs","./compose-attached-guard.mjs","./claim-ledger.mjs"],[]],
  ["compose-identity.mjs","561F9D907D86BEFF17942C768813B95BB3F031661BFFFB5BAFF385C627F168C3",["node:crypto","node:util/types"],[]],
  ["compose-isolation.mjs","90B314A4A5A5F937DB76617C95CA667F8EAE6B7DB9F545069A441450C1CF26B3",["./compose-identity.mjs","node:crypto","node:util/types","./compose-backend.mjs","./claim-ledger.mjs","./storage.mjs"],[]],
  ["compose-lifecycle.mjs","7DCCE2B85B5537A5373F322F649D612088C98B1C306A52839B5F16A1858FC380",["node:crypto","node:util","node:util/types"],[]],
  ["storage.mjs","118F92A68775289A32D3ED55AA96DED1953D858EADE6F62E2FD9A9A9AEA2F50E",["node:path","node:util/types","node:crypto"],[]],
  ["compose-inventory.mjs","2F58D1495487EC52833D7D76C676A81742A5BA44D56020F0F99C8F2EFC50F43C",[],[]],
  ["queue.mjs","2EC7D5D9545A06D676B222B2C4C768841B07D9C2F3F40D9F48A9EF84192A28A5",["node:crypto","node:util/types"],[]],
  ["bootstrap-profile.mjs","581D0FEFE1903D00D3C9DA42F24E1BAA1586D8888071C3D27CB999B3BD4E8C75",["node:crypto","node:util/types"],[]],
  ["bootstrap-import.mjs","D69D65357EAFE0754B2B465454060F3E6B342C1C1005A14731E60C0133902B12",["node:crypto","node:util/types","./bootstrap-profile.mjs"],[]],
  ["compose-cli.mjs","D1D8F6A17C0F5C0C3F28A25F075CD06BCF7CD7D13C7B50FB09F60C3A348F5447",["node:util/types","./compose-command.mjs"],[]],
  ["compose-operator.mjs","83B2AE4530982D9BE4B145169FD5F68B5F9A3B54647250A15A0A941799987F2D",["node:util/types"],[]],
  ["compose-access.mjs","9D77922E26DB7D5225CE7D424C689FA8A47A88DA7CE58DC0499E3D567C080E87",["node:util/types","./compose-go-provider.mjs","./compose-mediation.mjs"],[]],
  ["compose-command.mjs","EE002FB8E778FF9EEB99D4DCB5EF0CE03E484EF51CD7EC252A06811A711110AD",["node:events","node:util/types","./bootstrap-import.mjs"],[]],
  ["compose-mediation.mjs","3047534AAE7CE1ED9DBFCEF024D1FBF5EE57216F2BF0EDC59262D55430092202",["node:buffer","node:events","node:util/types","./compose-transport.mjs"],[]],
  ["compose-transport.mjs","1384A1C763967D3666B778284C3242250595658099C9ECC92CA2752D99F1EC8C",["node:buffer","node:events","node:util/types"],[]],
  ["compose-go-provider.mjs","63466546700DECCDD3A8D41B0FC915AAF2DF90703ACEAB4C89107E1CCADBB18C",["node:buffer","node:crypto","node:events","node:util/types"],[]],
  ["compose-boundary.mjs","75F3E7A0693DE74995065CC272FFA2EB23A863064C8D2BDBE846B9836404A1F6",["node:crypto","node:util/types","./claim-ledger.mjs"],[]]
];
const composeData=[
  ["compose/home.json","7AF56A48F4B0348D7C19FFB1E6C14B962700B779FD36899D345FA4B961229EA2"],
  ["BOOTSTRAP.md","A7187FC0F47043E50CA617AB3E8E80FE1F230D215D61221D2295757A738D714A"]
];
const composeNames=new Set(composeSources.map(([name])=>name));
for(const [name,pin,eager,lazy] of composeSources){
  for(const path of [...eager,...lazy]){
    if(path.startsWith('./')) assert.ok(composeNames.has(path.slice(2)),name+' imports '+path);
  }
  verifyModuleImports(pinnedSource(name,pin),eager,lazy);
}
for(const [name,pin] of composeData) pinnedSource(name,pin);

const local=readFileSync(new URL('./standalone.mjs',import.meta.url),'utf8');
assert.deepEqual([...local.matchAll(/from '([^']+)'/g)].map(m=>m[1]),
  ['./native-observation.mjs','node:fs','node:path','node:url','node:os','node:tty','node:crypto','node:child_process','./native-pull.mjs','./delivery.mjs']);
const fixedSDK=["import('@opencode/client/service')","import('@opencode/client')"];
assert.deepEqual([...local.matchAll(/\bimport\s*\([^)]*\)/g)].map(m=>m[0]),fixedSDK);
assert.doesNotMatch(fixedSDK.reduce((s,entry)=>s.replace(entry,''),local),/worker_threads|\bpwsh\b|powershell|cmd\.exe|process\.getBuiltinModule|\bimport\s*\(|\bexec(File|Sync)?\s*\(/i);
assert.equal((local.match(/\bspawn\s*\(/g)??[]).length,1);
assert.match(local,/io\.spawn\(r\.client,selection,\{cwd,env,stdio,shell:false/);
const adapter=readFileSync(new URL('./operator-authority.mjs',import.meta.url),'utf8');
assert.doesNotMatch(adapter,/worker_threads|\bpwsh\b|powershell|cmd\.exe|process\.getBuiltinModule|\bimport\s*\(|\bexec(File|Sync)?\s*\(/i);
assert.match(adapter,/shell: false/);
assert.equal((adapter.match(/\bspawn\s*\(/g)??[]).length,1);
await import('./github-app.test.mjs');
await import('./release.test.mjs');
await import('./storage.test.mjs');
await import('./fleet.test.mjs');
await import('./queue.test.mjs');
await import('./claim-ledger.test.mjs');
await import('./compose-backend.test.mjs');
await import('./delivery.test.mjs');
await import('./standalone.test.mjs');
await import('./operator.test.mjs');
await import('./authority.test.mjs');
await import('./operator-authority.test.mjs');
await import('./built-in-operator.test.mjs');
await import('./native-pull.test.mjs');
await import('./native-observation.test.mjs');
await import('./native-host.test.mjs');
await import('./operator-issues.test.mjs');
await import('./enrollment.test.mjs');
await import('./operator-host.test.mjs');
await import('./operator-entry.test.mjs');
await import('./fleet-scheduler.test.mjs');
const sharedTripwire=Symbol.for('fleet-launcher.test.shared-tripwire');
assert.equal(Object.hasOwn(globalThis,sharedTripwire),false);
Object.defineProperty(globalThis,sharedTripwire,{
  value:Object.freeze({spawn:sentinel,connect:net.Socket.prototype.connect}),configurable:true
});
try{
  await import('./bootstrap-profile.test.mjs');
}finally{
  delete globalThis[sharedTripwire];
}
assert.equal(processes.spawn,sentinel);

test('Fleet import audit refuses extra, computed and disguised module loads',()=>{
  const source=readFileSync(new URL('./fleet.mjs',import.meta.url),'utf8');
  verifyModuleImports(source,fleetEager,fleetLazy);
  for(const extra of [
    "import './unapproved.mjs';",
    "export {value} from './unapproved.mjs';",
    "import('./unapproved.mjs');",
    "import(target);",
    "import /* split token */ ('./compose-cli.mjs');",
    "import('./compose-cli.mjs' + suffix);",
    "import('./compose-cli.mjs');"
  ]) assert.throws(()=>verifyModuleImports(source+'\n'+extra,fleetEager,fleetLazy),{name:'AssertionError'});
});

test('overlapping public Compose calls do not prepare a second boundary or select work',async()=>{
  const {cli}=await import('./fleet.mjs');
  const {signal}=new AbortController(),profile='opencode-go',generation=1;
  const host='1'.repeat(64),principal='2'.repeat(64);
  const ticket=Object.freeze({host,generation,issued:10,expires:50});
  const deployment=Object.freeze({profile,host,principal,generation,signal,ticket});
  const argv=['compose',profile],held={state:'held',executable:false,exitCode:2};
  let overlap,observations=0,preparations=0,effects=0;
  const forbidden=()=>{effects++;throw Error('test boundary allows no effects');};
  const boundary=Object.freeze({
    deployment,
    observe(original,context,selection){
      observations++;
      assert.equal(original,deployment);
      assert.equal(context,null);
      assert.equal(selection,null);
      overlap??=cli(argv,boundary);
      return Object.freeze({deployment,context,selection,principal,generation,signal,now:20,expires:40,
        authenticated:true,original:true,exclusive:true,storage:true,entitled:true,priorClear:true,
        includedOnly:true,paidOverflowDisabled:true,fallback:false});
    },
    prepare(capture){preparations++;assert.equal(typeof capture,'function');return null;},
    bind:forbidden,select:forbidden,ticket:forbidden,receipts:forbidden
  });
  assert.deepEqual(await cli(argv,boundary),held);
  assert.ok(overlap);
  assert.deepEqual(await overlap,held);
  assert.equal(observations,2);
  assert.equal(preparations,1);
  assert.equal(effects,0);
  assert.equal(processes.spawn,sentinel);
  assert.equal(attempts,1);
  assert.equal(contacts,0);
});

test('only the blocked sentinel was reached across all CLI and injected calls',()=>{
  assert.equal(process.env.PATH,'');
  assert.equal(attempts,1);
});
