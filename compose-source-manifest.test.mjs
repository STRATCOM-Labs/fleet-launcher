import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import { lstatSync, readFileSync } from 'node:fs';
import { test } from 'node:test';
import { composeSourceMembers, verifyComposeSourceManifest } from './compose-source-manifest.mjs';

// Review staging supplies the 77 approved files under this test-only directory.
const fixtureRoot = new URL('./fixtures/compose-source/', import.meta.url);
const { core, compose, projection } = composeSourceMembers;
const names = [...core, ...compose].sort();
const digest = value => createHash('sha256').update(value).digest('hex').toUpperCase();
const held = { state: 'held', executable: false };

function fixtureBytes(name) {
  let directory = new URL('./fixtures/', import.meta.url);
  assert.ok(lstatSync(directory).isDirectory());
  directory = fixtureRoot;
  assert.ok(lstatSync(directory).isDirectory());
  const parts = name.split('/');
  for (const part of parts.slice(0, -1)) {
    directory = new URL(part + '/', directory);
    assert.ok(lstatSync(directory).isDirectory());
  }
  const file = new URL(parts.at(-1), directory);
  const stat = lstatSync(file);
  assert.ok(stat.isFile() && stat.nlink === 1);
  return readFileSync(file);
}

function fixture() {
  return names.map(name => ({ name, base64: fixtureBytes(name).toString('base64') }));
}

function replace(rows, name, value) {
  return rows.map(row => row.name === name ? value : row);
}

test('the 58 native files and 19 Compose files produce the reviewed manifest in any order', () => {
  const rows = fixture();
  const result = verifyComposeSourceManifest(rows);
  assert.equal(result.state, 'verified');
  assert.equal(result.executable, false);
  assert.ok(Object.isFrozen(result));
  assert.deepEqual(verifyComposeSourceManifest(rows.toReversed()), result);
  assert.equal(core.length, 58);
  assert.equal(compose.length, 19);
  assert.equal(new Set(names).size, 77);
  assert.equal(result.coreDigest, 'A04CB930FB267B62DDF09A6C928495BC6D3B3BBDB437ACD3F8587354731B68C6');
  assert.equal(result.composeDigest, 'C5CE75EDB4C31DB1FEB6F2CD58B6F9BE1265BFB7BB0564F5896533F012B7D102');
  assert.equal(result.manifestDigest, '5E002BB018EA497C2517B5108D1A54B281E3C32F148EB369271EDE48058A024D');
  assert.equal(digest(result.sha256sums), result.manifestDigest);
  const actual = result.sha256sums.trimEnd().split('\n').map(line => line.slice(66));
  assert.deepEqual(actual, names);
  for (const members of Object.values(composeSourceMembers)) assert.ok(Object.isFrozen(members));
  assert.ok(Object.isFrozen(composeSourceMembers));
});

test('the existing R5 projection, R8 host and permanent prompt retain their exact identities', () => {
  const result = verifyComposeSourceManifest(fixture());
  assert.equal(projection.length, 15);
  assert.ok(projection.every(name => names.includes(name)));
  assert.equal(result.projectionDigest, '27C4C7CC0007AACED41D696FF2ED495EE589D5D8BBEFD55D50541B14174766C3');
  assert.equal(result.closureDigest, '85512B4CAFAE472C604B386B41E6547FC7DA3D07C955114A53E1942E95549809');
  assert.equal(digest(fixtureBytes('compose-host.mjs')), '1AE7C0AA6820CA74025F8DF691295F9098A4975AECD7395E5412289A098765CE');
  assert.equal(digest(fixtureBytes('fleet.mjs')), 'A62E07267C39D7D3DFE9DF9EAA68759CC0B739D7A3E1525F514412B9B597D398');
  const prompt = fixtureBytes('BOOTSTRAP.md').toString('utf8').split('\n').filter(line => line.startsWith('> Follow '));
  assert.equal(prompt.length, 1);
  assert.equal(digest(prompt[0]), 'E33B9F0998879B6E5ED0C512DF37150DA1C0030C73FC73E25C189EF92BDBEEFE');
});

test('missing, duplicate, extra, case-alias and traversal paths hold', () => {
  const rows = fixture();
  const coreMember = rows.find(row => row.name === 'fleet.mjs');
  const composeMember = rows.find(row => row.name === 'compose-host.mjs');
  for (const row of [coreMember, composeMember]) {
    assert.deepEqual(verifyComposeSourceManifest(rows.filter(x => x !== row)), held);
    assert.deepEqual(verifyComposeSourceManifest([...rows, row]), held);
  }
  assert.deepEqual(verifyComposeSourceManifest(replace(rows, coreMember.name, composeMember)), held);
  for (const name of ['FLEET.MJS', './fleet.mjs', '../fleet.mjs', 'unlisted.mjs']) {
    assert.deepEqual(verifyComposeSourceManifest(replace(rows, coreMember.name, { ...coreMember, name })), held);
  }
});

test('replaced bytes and noncanonical encodings hold in either group', () => {
  const rows = fixture();
  for (const name of ['compose-host.mjs', 'compose-inventory.mjs', 'fleet.mjs', 'BOOTSTRAP.md', 'isolation.test.mjs']) {
    const row = rows.find(item => item.name === name);
    const changed = Buffer.from(row.base64, 'base64');
    changed[0] ^= 1;
    assert.deepEqual(verifyComposeSourceManifest(replace(rows, name, { name, base64: changed.toString('base64') })), held);
    assert.deepEqual(verifyComposeSourceManifest(replace(rows, name, { ...row, base64: row.base64 + '\n' })), held);
  }
});

test('accessor and proxy inputs hold without invoking foreign code', () => {
  const rows = fixture();
  let calls = 0;
  const accessor = { name: rows[0].name, get base64() { calls++; return rows[0].base64; } };
  const proxy = new Proxy(rows[0], { ownKeys() { calls++; return []; } });
  assert.deepEqual(verifyComposeSourceManifest(replace(rows, rows[0].name, accessor)), held);
  assert.deepEqual(verifyComposeSourceManifest(replace(rows, rows[0].name, proxy)), held);
  const indexed = rows.slice();
  Object.defineProperty(indexed, 0, { get() { calls++; return rows[0]; } });
  assert.deepEqual(verifyComposeSourceManifest(indexed), held);
  assert.deepEqual(verifyComposeSourceManifest(new Proxy(rows, { get() { calls++; return undefined; } })), held);
  assert.equal(calls, 0);
});
