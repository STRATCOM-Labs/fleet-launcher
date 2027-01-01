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
const code=['operator-entry.mjs','operator-host.mjs','enrollment.mjs','operator-issues.mjs','github-app.mjs','release.mjs','storage.mjs','fleet.mjs','queue.mjs','delivery.mjs','compose-backend.mjs','claim-ledger.mjs','operator.mjs','authority.mjs','built-in-operator.mjs','native-host.mjs','native-observation.mjs','native-pull.mjs'].map(n=>readFileSync(new URL(n,import.meta.url),'utf8')).join('\n');
assert.doesNotMatch(code,/child_process|worker_threads|\bpwsh\b|powershell|cmd\.exe|process\.getBuiltinModule|\bimport\s*\(/i);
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
test('only the blocked sentinel was reached across all CLI and injected calls',()=>{
  assert.equal(process.env.PATH,'');
  assert.equal(attempts,1);
});
