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
const code=['fleet.mjs','queue.mjs','delivery.mjs','claim-ledger.mjs'].map(n=>readFileSync(new URL(n,import.meta.url),'utf8')).join('\n');
assert.doesNotMatch(code,/child_process|worker_threads|\bpwsh\b|powershell|cmd\.exe|process\.getBuiltinModule|\bimport\s*\(/i);
const local=readFileSync(new URL('./standalone.mjs',import.meta.url),'utf8');
assert.deepEqual([...local.matchAll(/from '([^']+)'/g)].map(m=>m[1]),
  ['node:fs','node:path','node:os','node:tty','node:crypto','node:child_process','./delivery.mjs']);
assert.doesNotMatch(local,/worker_threads|\bpwsh\b|powershell|cmd\.exe|process\.getBuiltinModule|\bimport\s*\(|\bexec(File|Sync)?\s*\(/i);
assert.equal((local.match(/\bspawn\s*\(/g)??[]).length,1);
assert.match(local,/io\.spawn\(r\.client,\[\],\{cwd,env,stdio:'inherit',shell:false/);
await import('./fleet.test.mjs');
await import('./queue.test.mjs');
await import('./claim-ledger.test.mjs');
await import('./delivery.test.mjs');
await import('./standalone.test.mjs');
test('only the blocked sentinel was reached across all CLI and injected calls',()=>{
  assert.equal(process.env.PATH,'');
  assert.equal(attempts,1);
});
