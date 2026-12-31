// Run alone. Install the process tripwire before loading either the launcher
// or its entire injected-port regression suite, including recovery paths.
import { test, after, mock } from 'node:test';
import assert from 'node:assert/strict';
import processes from 'node:child_process';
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
syncBuiltinESMExports();

after(()=>{
  mock.restoreAll();
  syncBuiltinESMExports();
  if(old===undefined) delete process.env.PATH;
  else process.env.PATH=old;
  assert.equal(attempts,1,'unexpected process attempt');
});

// The positive control calls only the replacement with no command or arguments.
assert.equal(processes.spawn,sentinel);
assert.throws(()=>sentinel(),/process denied/);
assert.equal(attempts,1);
const code=['fleet.mjs','queue.mjs'].map(n=>readFileSync(new URL(n,import.meta.url),'utf8')).join('\n');
assert.doesNotMatch(code,/child_process|worker_threads|\bpwsh\b|powershell|cmd\.exe|process\.getBuiltinModule|\bimport\s*\(/i);
await import('./fleet.test.mjs');
await import('./queue.test.mjs');
test('only the blocked sentinel was reached across all CLI and injected calls',()=>{
  assert.equal(process.env.PATH,'');
  assert.equal(attempts,1);
});
