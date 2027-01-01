import assert from 'node:assert/strict'
import {Buffer} from 'node:buffer'
import {createHash} from 'node:crypto'
import {test} from 'node:test'
import {verifyComposePipeline} from './compose-pipeline.mjs'

const freeze = Object.freeze
const baseline = 'fb170a8044151d6855522fa76e66908e6681b543'
const sha = bytes => createHash('sha256').update(bytes).digest('hex').toUpperCase()
const encoded = text => Buffer.from(text).toString('base64')
const source = {
  'BOOTSTRAP.md': '# Synthetic guide\n',
  'claim-ledger.mjs': 'export const ledger = 1\n',
  'compose-attached-guard.mjs': "import {lifecycle} from './compose-lifecycle.mjs'\nexport const guard = lifecycle\n",
  'compose-backend.mjs': "import {ledger} from './claim-ledger.mjs'\nexport const backend = ledger\n",
  'compose-composition.mjs': "import {custody} from './compose-custody.mjs'\nimport {handoff} from './compose-handoff.mjs'\nimport {isolation} from './compose-isolation.mjs'\nexport const composition = custody + handoff + isolation\n",
  'compose-custody.mjs': "import {storage} from './storage.mjs'\nexport const custody = storage\n",
  'compose-entry.mjs': "import {inventory} from './compose-inventory.mjs'\nexport async function inspect(){return [inventory,await import('./compose-host.mjs')]}\n",
  'compose-handoff.mjs': "import {identity} from './compose-identity.mjs'\nexport const handoff = identity\n",
  'compose-host.mjs': "import {guard} from './compose-attached-guard.mjs'\nimport {composition} from './compose-composition.mjs'\nexport const host = guard + composition\n",
  'compose-identity.mjs': 'export const identity = 1\n',
  'compose-inventory.mjs': 'export const inventory = {}\n',
  'compose-isolation.mjs': "import {backend} from './compose-backend.mjs'\nexport const isolation = backend\n",
  'compose-lifecycle.mjs': 'export const lifecycle = 1\n',
  'compose/home.json': '{"synthetic":true}\n',
  'storage.mjs': 'export const storage = 1\n'
}

const bootstrap = freeze({
  'bootstrap-import.mjs': 'export const loader = 1\n',
  'bootstrap-profile.mjs': 'export const selector = 1\n'
})
const sourceBootstrap = freeze(Object.entries(bootstrap).map(([name, text]) => freeze({name, base64: encoded(text)})))
const expectedBootstrap = freeze(Object.entries(bootstrap).map(([name, text]) => freeze({name, sha256: sha(text)})))

function input(contents = source) {
  return freeze({baseline, bootstrap: sourceBootstrap, files: freeze(Object.entries(contents)
    .map(([name, text]) => freeze({name, base64: encoded(text)})))})
}

function expected(contents = source) {
  return freeze({baseline, bootstrap: expectedBootstrap, entries: freeze(Object.entries(contents)
    .map(([name, text]) => freeze({name, sha256: sha(text)}))),
    manifestDigest: 'A'.repeat(64), closureDigest: 'B'.repeat(64)})
}

function issues(result, code) {
  return result.discrepancies.filter(issue => issue.code === code)
}

test('reproducibly renders the ordered inventory and manifest from immutable source bytes', () => {
  const snapshot = input()
  const first = verifyComposePipeline(snapshot, expected())
  assert.equal(first.state, 'held')
  assert.equal(first.executable, false)
  assert.deepEqual(first, verifyComposePipeline(snapshot, expected()))
  const {candidate} = first
  assert.ok(Object.isFrozen(candidate) && Object.isFrozen(candidate.entries))
  assert.deepEqual(candidate.entries.map(row => row.name), Object.keys(source))
  assert.equal(candidate.inventoryDigest, sha(candidate.inventory))
  assert.equal(candidate.manifestDigest, sha(candidate.manifest))
  assert.equal(candidate.closureDigest, sha(JSON.stringify([
    'compose-windows-host/v2', 'compose-entry.mjs', sha(source['compose-entry.mjs']).toLowerCase(),
    candidate.inventoryDigest.toLowerCase(), sha(source['compose-host.mjs']).toLowerCase()
  ]) + '\n'))
  assert.equal(candidate.entries.find(row => row.name === 'compose-inventory.mjs').sha256,
    candidate.inventoryDigest)
  assert.equal(candidate.manifest, candidate.entries.map(row =>
    row.sha256.toLowerCase() + '  ' + row.name + '\n').join(''))
  assert.match(candidate.inventory, /'22\.20\.0'/)
  assert.match(candidate.inventory, /'22\.22\.2'/)
  assert.equal(issues(first, 'inventory-bytes').length, 1)
  assert.deepEqual(issues(first, 'unreachable-module'), [])
})

test('coherent synthetic pins cannot substitute the frozen R5 inventory, R8 host or guide', () => {
  const result = verifyComposePipeline(input(), expected())
  assert.equal(result.state, 'held')
  for (const name of ['compose-inventory.mjs', 'compose-host.mjs', 'BOOTSTRAP.md']) {
    assert.ok(issues(result, 'frozen-pin').some(issue => issue.name === name))
    assert.ok(issues(result, 'expected-frozen-pin').some(issue => issue.name === name))
  }
})

test('reports exact missing, extra and duplicate membership', () => {
  const {files} = input()
  const extra = freeze({name: 'extra.mjs', base64: encoded('export const extra = true\n')})
  const changed = freeze({baseline, bootstrap: sourceBootstrap, files: freeze([
    ...files.filter(row => row.name !== 'compose-custody.mjs'), files[0], extra
  ])})
  const result = verifyComposePipeline(changed, expected())
  assert.equal(result.state, 'held')
  assert.equal(result.candidate, null)
  assert.deepEqual(issues(result, 'missing-member').map(issue => issue.name), ['compose-custody.mjs'])
  assert.deepEqual(issues(result, 'extra-member').map(issue => issue.name), ['extra.mjs'])
  assert.deepEqual(issues(result, 'duplicate-member').map(issue => issue.name), ['BOOTSTRAP.md'])
})

test('holds reordered inputs while producing the same review candidate', () => {
  const ordered = input()
  const shuffled = freeze({...ordered, files: freeze([...ordered.files].reverse())})
  const result = verifyComposePipeline(shuffled, expected())
  assert.equal(result.state, 'held')
  assert.ok(issues(result, 'member-order').some(issue => issue.side === 'source'))
  assert.deepEqual(result.candidate, verifyComposePipeline(ordered, expected()).candidate)
  const reversed = freeze({...expected(), entries: freeze([...expected().entries].reverse())})
  assert.ok(issues(verifyComposePipeline(ordered, reversed), 'member-order')
    .some(issue => issue.side === 'expected'))
})

test('compares bytes against independent pins without normalizing line endings', () => {
  const file = 'compose-lifecycle.mjs'
  const replacement = source[file].replace(/\n/g, '\r\n')
  const result = verifyComposePipeline(input({...source, [file]: replacement}), expected())
  assert.deepEqual(issues(result, 'pin-mismatch').find(issue => issue.name === file), {
    code: 'pin-mismatch', name: file, expected: sha(source[file]), actual: sha(replacement)
  })
  assert.notEqual(result.candidate.inventoryDigest,
    verifyComposePipeline(input(), expected()).candidate.inventoryDigest)
})

test('reports foreign imports and unreachable runtime members', () => {
  const changed = {...source,
    'compose-host.mjs': "import {guard} from './compose-attached-guard.mjs'\nimport './foreign.mjs'\n"}
  const result = verifyComposePipeline(input(changed), expected())
  assert.ok(issues(result, 'unsupported-import').some(issue => issue.name === 'compose-host.mjs' && issue.line === 2))
  assert.ok(issues(result, 'unreachable-module').some(issue => issue.name === 'compose-composition.mjs'))
  assert.ok(issues(result, 'unreachable-module').some(issue => issue.name === 'storage.mjs'))
})

test('rejects computed import and unexpected built-ins without invoking modules', () => {
  const changed = {...source,
    'compose-entry.mjs': source['compose-entry.mjs'] + "import('node:child_process')\nimport('./' + 'foreign.mjs')\n"}
  const result = verifyComposePipeline(input(changed), expected())
  assert.deepEqual(issues(result, 'unsupported-import').map(issue => issue.line), [3, 4])
})

test('rejects mutable envelopes and noncanonical byte strings without invoking getters', () => {
  assert.equal(issues(verifyComposePipeline({...input()}, expected()), 'invalid-input').length, 1)
  let calls = 0
  const getBytes = freeze({
    name: 'BOOTSTRAP.md',
    get base64() { calls += 1; return encoded(source['BOOTSTRAP.md']) }
  })
  const {files} = input()
  const withAccessor = freeze({baseline, bootstrap: sourceBootstrap, files: freeze([getBytes, ...files.slice(1)])})
  assert.equal(issues(verifyComposePipeline(withAccessor, expected()), 'invalid-member').length, 1)
  assert.equal(calls, 0)
  const noncanonical = freeze({name: 'BOOTSTRAP.md', base64: 'YR=='})
  const withNoncanonical = freeze({baseline, bootstrap: sourceBootstrap, files: freeze([noncanonical, ...files.slice(1)])})
  assert.equal(issues(verifyComposePipeline(withNoncanonical, expected()), 'invalid-bytes').length, 1)
})

test('reports stale baselines and compares independent manifest and closure pins', () => {
  const stale = '1'.repeat(40)
  const result = verifyComposePipeline(freeze({...input(), baseline: stale}),
    freeze({...expected(), baseline: stale}))
  assert.deepEqual(issues(result, 'baseline-mismatch').map(issue => issue.side), ['source', 'expected'])
  assert.deepEqual(issues(result, 'manifest-pin').map(issue => issue.actual), [result.candidate.manifestDigest])
  assert.deepEqual(issues(result, 'closure-pin').map(issue => issue.actual), [result.candidate.closureDigest])
})

test('inventory bytes are compared independently of the deterministic candidate', () => {
  const draft = verifyComposePipeline(input(), expected()).candidate
  const complete = {...source, 'compose-inventory.mjs': draft.inventory}
  const reviewed = freeze({...expected(complete), manifestDigest: draft.manifestDigest,
    closureDigest: draft.closureDigest})
  const result = verifyComposePipeline(input(complete), reviewed)
  assert.deepEqual(result.candidate, draft)
  assert.deepEqual(issues(result, 'inventory-bytes'), [])
  assert.deepEqual(issues(result, 'manifest-pin'), [])
  assert.deepEqual(issues(result, 'closure-pin'), [])
  assert.deepEqual(issues(result, 'pin-mismatch'), [])
  assert.equal(result.state, 'held')
})

test('the frozen R4/R7 importer pin is a negative control and outside Entry membership', () => {
  const legacy = 'B7B25F6E6674E3E7B7CEBFDC63FD3C1619B90317FB6DF9289AA79D30EB4AD9E8'
  const expectedControls = freeze([
    freeze({name: 'bootstrap-import.mjs', sha256: legacy}), expectedBootstrap[1]
  ])
  const pinned = freeze({...expected(), bootstrap: expectedControls})
  const result = verifyComposePipeline(input(), pinned)
  assert.deepEqual(issues(result, 'expected-stale-loader'), [{
    code: 'expected-stale-loader', name: 'bootstrap-import.mjs',
    expected: 'D69D65357EAFE0754B2B465454060F3E6B342C1C1005A14731E60C0133902B12', actual: legacy
  }])
  assert.deepEqual(result.candidate.bootstrap, expectedBootstrap)
  assert.ok(!result.candidate.manifest.includes('bootstrap-import.mjs'))
})
