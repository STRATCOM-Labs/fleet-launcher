// Offline comparison of one frozen Compose source assembly. A match is a
// byte-level result. Review, runtime checks and protected loading are separate.
import {Buffer} from 'node:buffer'
import {createHash} from 'node:crypto'
import {isProxy} from 'node:util/types'

const freeze = Object.freeze
const baseline = 'fb170a8044151d6855522fa76e66908e6681b543'
const variant = 'compose-windows-host/v2'
const entry = 'compose-entry.mjs'
const inventory = 'compose-inventory.mjs'
const host = 'compose-host.mjs'
const profile = 'compose/home.json'
const guide = 'BOOTSTRAP.md'
const dependencies = freeze([
  'claim-ledger.mjs', 'compose-attached-guard.mjs', 'compose-backend.mjs',
  'compose-composition.mjs', 'compose-custody.mjs', entry, 'compose-handoff.mjs',
  host, 'compose-identity.mjs', 'compose-isolation.mjs', 'compose-lifecycle.mjs', 'storage.mjs'
])
const members = freeze([...dependencies, inventory, profile, guide].sort())
const moduleNames = freeze([...dependencies, inventory].sort())
const frozenPins = freeze({
  [guide]: 'A7187FC0F47043E50CA617AB3E8E80FE1F230D215D61221D2295757A738D714A',
  [host]: '1AE7C0AA6820CA74025F8DF691295F9098A4975AECD7395E5412289A098765CE',
  [inventory]: '2F58D1495487EC52833D7D76C676A81742A5BA44D56020F0F99C8F2EFC50F43C',
  [profile]: '7AF56A48F4B0348D7C19FFB1E6C14B962700B779FD36899D345FA4B961229EA2'
})
const runtimes = freeze({
  '22.20.0': 'FDDDBF4581E046B8102815D56208D6A248950BB554570B81519A8A5DACFEE95D',
  '22.22.2': 'AE1A50511BE58E987483FDBC12125407443926D2D394669ADE2352776E920DD3'
})
const bootstrapMembers = freeze(['bootstrap-import.mjs', 'bootstrap-profile.mjs'])
const bootstrapPins = freeze({
  'bootstrap-import.mjs': 'D69D65357EAFE0754B2B465454060F3E6B342C1C1005A14731E60C0133902B12',
  'bootstrap-profile.mjs': '581D0FEFE1903D00D3C9DA42F24E1BAA1586D8888071C3D27CB999B3BD4E8C75'
})
const oldImporter = 'B7B25F6E6674E3E7B7CEBFDC63FD3C1619B90317FB6DF9289AA79D30EB4AD9E8'
const builtins = new Set(['node:crypto', 'node:path', 'node:util', 'node:util/types'])
const maxBytes = 32 * 1024 * 1024
const sha = bytes => createHash('sha256').update(bytes).digest('hex').toUpperCase()
const pin = value => typeof value === 'string' && /^[a-fA-F0-9]{64}$/.test(value) && !/^0+$/.test(value)
const oid = value => typeof value === 'string' && /^[a-f0-9]{40}$/.test(value) && !/^0+$/.test(value)

function check(condition) {
  if (condition !== true) throw Error('invalid data')
}

function field(object, key) {
  const descriptor = Object.getOwnPropertyDescriptor(object, key)
  check(descriptor?.enumerable === true && Object.hasOwn(descriptor, 'value') && !isProxy(descriptor.value))
  return descriptor.value
}

function record(input, names) {
  check(input !== null && typeof input === 'object' && !isProxy(input) &&
    Object.getPrototypeOf(input) === Object.prototype && Object.isFrozen(input) &&
    Reflect.ownKeys(input).length === names.length)
  return Object.fromEntries(names.map(name => [name, field(input, name)]))
}

function list(input) {
  check(Array.isArray(input) && !isProxy(input) && Object.getPrototypeOf(input) === Array.prototype &&
    Object.isFrozen(input) && input.length <= 64 && Reflect.ownKeys(input).length === input.length + 1)
  return Array.from({length: input.length}, (_, index) => field(input, String(index)))
}

function memberName(value) {
  return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._/-]{0,95}$/.test(value) &&
    value.split('/').every(part => part && part !== '.' && part !== '..')
}

function inventoryText(hashes) {
  const rows = (names, fact) => names.map(name => "    '" + name + "':'" + fact(name) + "'").join(',\n')
  return [
    '// JS-only v2 source list. The outer approved manifest separately pins this',
    '// inventory. The home profile is authenticated data, never executable code.',
    'export const inventory=Object.freeze({',
    "  variant:'" + variant + "',",
    "  profileDigest:'" + hashes.get(profile) + "',",
    '  runtimes:Object.freeze({', rows(Object.keys(runtimes), name => runtimes[name]), '  }),',
    '  files:Object.freeze({', rows(dependencies, name => hashes.get(name)), '  })', '})', ''
  ].join('\n')
}

function makeCandidate(hashes, bootstrap) {
  if (!members.filter(name => name !== inventory).every(name => hashes.has(name))) return null
  const text = inventoryText(hashes)
  const inventoryDigest = sha(text)
  const entries = freeze(members.map(name => freeze({
    name, sha256: name === inventory ? inventoryDigest : hashes.get(name)
  })))
  const manifest = entries.map(({name, sha256}) => sha256.toLowerCase() + '  ' + name + '\n').join('')
  const closure = [variant, entry, hashes.get(entry).toLowerCase(),
    inventoryDigest.toLowerCase(), hashes.get(host).toLowerCase()]
  return freeze({
    baseline, entries, inventory: text, inventoryDigest, manifest, manifestDigest: sha(manifest),
    closureDigest: sha(JSON.stringify(closure) + '\n'), bootstrap
  })
}

// These are the import forms of the frozen JS closure. The independent pins
// and exact R5 inventory also bind the full bytes, including every other line.
function imports(name, text, report) {
  const edges = new Set()
  const lines = text.split(/\r?\n/)
  function add(specifier, line) {
    if (builtins.has(specifier)) return
    if (typeof specifier === 'string' && specifier.startsWith('./') &&
      moduleNames.includes(specifier.slice(2))) edges.add(specifier.slice(2))
    else report('unsupported-import', {name, line})
  }
  for (const [index, raw] of lines.entries()) {
    const line = raw.trim()
    if (!line || /^(?:\/\/|\/\*|\*)/.test(line)) continue
    const number = index + 1
    if (/^import\s+(?!\s*\()|^export\s+(?:\{|\*)[^\n]*\bfrom\b/.test(line)) {
      const match = /^(?:import|export)\s+(?:[\w{}*,\s]+\s+from\s+)?(['"])([A-Za-z0-9._/:-]+)\1\s*;?\s*(?:\/\/.*)?$/.exec(line)
      add(match?.[2], number)
      continue
    }
    const calls = [...line.matchAll(/\bimport\s*\(/g)]
    const staticCalls = [...line.matchAll(/\bimport\s*\(\s*(['"])([A-Za-z0-9._/:-]+)\1\s*\)/g)]
    if (calls.length !== staticCalls.length || /\brequire\s*\(/.test(line)) {
      report('unsupported-import', {name, line: number})
    }
    for (const match of staticCalls) add(match[2], number)
  }
  return edges
}

function checkClosure(texts, report) {
  const edges = new Map()
  for (const name of moduleNames) {
    if (texts.has(name)) edges.set(name, imports(name, texts.get(name), report))
  }
  if (edges.size !== moduleNames.length) return
  const frontier = [entry]
  const seen = new Set()
  while (frontier.length) {
    const module = frontier.pop()
    if (seen.has(module)) continue
    seen.add(module)
    frontier.push(...edges.get(module))
  }
  for (const name of moduleNames) {
    if (!seen.has(name)) report('unreachable-module', {name})
  }
}

function collect(rows, side, report, orderedMembers = members) {
  const supplied = new Set()
  const hashes = new Map()
  const texts = new Map()
  const order = []
  let remaining = maxBytes
  let ambiguous = false
  for (const [index, row] of rows.entries()) {
    let member
    try {
      member = record(row, ['name', side === 'source' ? 'base64' : 'sha256'])
      check(memberName(member.name))
    } catch {
      report('invalid-member', {side, index})
      ambiguous = true
      continue
    }
    const {name} = member
    order.push(name)
    if (supplied.has(name)) {
      report('duplicate-member', {side, index, name})
      ambiguous = true
      continue
    }
    supplied.add(name)
    if (!orderedMembers.includes(name)) {
      report('extra-member', {side, index, name})
      continue
    }
    if (side === 'expected') {
      if (pin(member.sha256)) hashes.set(name, member.sha256.toUpperCase())
      else report('invalid-pin', {side, name})
      continue
    }
    const {base64} = member
    if (typeof base64 !== 'string' || base64.length === 0 || base64.length % 4 !== 0 ||
      base64.length > 4 * Math.ceil(remaining / 3)) {
      report('invalid-bytes', {name})
      continue
    }
    const bytes = Buffer.from(base64, 'base64')
    if (bytes.length > remaining || bytes.toString('base64') !== base64) {
      report('invalid-bytes', {name})
      continue
    }
    remaining -= bytes.length
    const text = bytes.toString('utf8')
    if (!Buffer.from(text, 'utf8').equals(bytes)) {
      report('invalid-utf8', {name})
      continue
    }
    hashes.set(name, sha(bytes))
    texts.set(name, text)
  }

  for (const name of orderedMembers) {
    if (!supplied.has(name)) report('missing-member', {side, name})
  }
  const suppliedOrder = order.filter(name => orderedMembers.includes(name))
  const expectedOrder = orderedMembers.filter(name => supplied.has(name))
  const mismatch = suppliedOrder.findIndex((name, index) => name !== expectedOrder[index])
  if (mismatch !== -1) report('member-order', {
    side, index: mismatch, expected: expectedOrder[mismatch] ?? null, actual: suppliedOrder[mismatch]
  })
  return {hashes, texts, ambiguous}
}

// Inputs are frozen plain records and frozen dense arrays in ASCII path order.
// source.files contains {name, base64} with canonical base64 for immutable bytes.
// expected.entries contains independent {name, sha256} records. Each input's
// bootstrap array contains the corresponding loader and selector records.
// Those two external members never enter Entry's package manifest. The
// manifest and closure pins must come from the same external review.
export function verifyComposePipeline(source, expected) {
  const discrepancies = []
  const report = (code, fields) => discrepancies.push(freeze({code, ...fields}))
  let candidate = null
  function result() {
    return freeze({
      state: discrepancies.length ? 'held' : 'matched', executable: false,
      candidate, discrepancies: freeze(discrepancies)
    })
  }
  let supplied, pinned, files, entries, bootstrapFiles, bootstrapEntries
  try {
    supplied = record(source, ['baseline', 'files', 'bootstrap'])
    files = list(supplied.files)
    bootstrapFiles = list(supplied.bootstrap)
  } catch {
    report('invalid-input', {side: 'source'})
  }
  try {
    pinned = record(expected, ['baseline', 'entries', 'bootstrap', 'manifestDigest', 'closureDigest'])
    entries = list(pinned.entries)
    bootstrapEntries = list(pinned.bootstrap)
  } catch {
    report('invalid-input', {side: 'expected'})
  }
  if (!files || !entries || !bootstrapFiles || !bootstrapEntries) return result()

  for (const [side, value] of [['source', supplied.baseline], ['expected', pinned.baseline]]) {
    if (value !== baseline) report('baseline-mismatch', {
      side, expected: baseline, actual: oid(value) ? value : null
    })
  }
  const actual = collect(files, 'source', report)
  const independent = collect(entries, 'expected', report)
  for (const name of members) {
    const found = actual.hashes.get(name)
    const needed = independent.hashes.get(name)
    const frozen = frozenPins[name]
    if (frozen && found && frozen !== found) report('frozen-pin', {name, expected: frozen, actual: found})
    if (frozen && needed && frozen !== needed) report('expected-frozen-pin', {name, expected: frozen, actual: needed})
    if (found && needed && found !== needed) report('pin-mismatch', {name, expected: needed, actual: found})
  }

  const bootstrap = collect(bootstrapFiles, 'source', report, bootstrapMembers)
  const expectedBootstrap = collect(bootstrapEntries, 'expected', report, bootstrapMembers)
  for (const name of bootstrapMembers) {
    const found = bootstrap.hashes.get(name)
    const needed = expectedBootstrap.hashes.get(name)
    const selected = bootstrapPins[name]
    if (found && found !== selected) report(found === oldImporter ? 'stale-loader' : 'bootstrap-pin',
      {name, expected: selected, actual: found})
    if (needed && needed !== selected) report(needed === oldImporter ? 'expected-stale-loader' : 'expected-bootstrap-pin',
      {name, expected: selected, actual: needed})
    if (found && needed && found !== needed) report('pin-mismatch', {name, expected: needed, actual: found})
  }
  const controls = freeze(bootstrapMembers.filter(name => bootstrap.hashes.has(name)).map(name =>
    freeze({name, sha256: bootstrap.hashes.get(name)})))

  checkClosure(actual.texts, report)
  if (!actual.ambiguous && !bootstrap.ambiguous) candidate = makeCandidate(actual.hashes, controls)
  if (candidate && actual.texts.has(inventory) && actual.texts.get(inventory) !== candidate.inventory) {
    report('inventory-bytes', {name: inventory, expected: candidate.inventoryDigest, actual: actual.hashes.get(inventory)})
  }
  for (const [code, independentPin, observed] of [
    ['manifest-pin', pinned.manifestDigest, candidate?.manifestDigest],
    ['closure-pin', pinned.closureDigest, candidate?.closureDigest]
  ]) {
    if (!pin(independentPin) || (observed && independentPin.toUpperCase() !== observed)) {
      report(code, {expected: pin(independentPin) ? independentPin.toUpperCase() : null, actual: observed ?? null})
    }
  }
  return result()
}
