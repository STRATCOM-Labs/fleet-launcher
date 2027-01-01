// An offline registry for frozen Runner R4. Only the existing independent
// approval and protected in-process loader can provision this entry.
import {Buffer} from 'node:buffer'
import {createHash} from 'node:crypto'
import process from 'node:process'
import {isPromise, isProxy} from 'node:util/types'

const freeze = Object.freeze
const baseline = 'fb170a8044151d6855522fa76e66908e6681b543'
const manifestPin = '27C4C7CC0007AACED41D696FF2ED495EE589D5D8BBEFD55D50541B14174766C3'
const closurePin = '85512B4CAFAE472C604B386B41E6547FC7DA3D07C955114A53E1942E95549809'
const runtimePins = freeze({
  '22.20.0': 'FDDDBF4581E046B8102815D56208D6A248950BB554570B81519A8A5DACFEE95D',
  '22.22.2': 'AE1A50511BE58E987483FDBC12125407443926D2D394669ADE2352776E920DD3'
})
const pipelineName = 'compose-pipeline.mjs'
const runnerName = 'compose-pipeline-runner.mjs'
const assertionName = 'compose-cli-path.assert.mjs'
const wiringName = 'compose-cli-path-fixtures.mjs'
const entryFixture = 'compose-entry-path.test.mjs'
const commandFixture = 'compose-command-path.test.mjs'
const pathFixtures = 'compose-entry-path-fixtures.mjs'
const inventoryFixture = 'compose-inventory.test.mjs'
const hostFixture = 'compose-host.test.mjs'
const attachedFixture = 'compose-attached-guard.test.mjs'
const lifecycleFixture = 'compose-lifecycle.test.mjs'
const bootstrapFixture = 'bootstrap-import.test.mjs'
const historicalName = 'historical/bootstrap-import.mjs'
const historicalSelector = 'historical/bootstrap-profile.mjs'
const accessName = 'compose-access.mjs'
const fleetName = 'fleet.mjs'
const boundaryName = 'compose-boundary.mjs'
const runtimeNames = freeze(Object.keys(runtimePins))
const suites = freeze(['inventory', 'entry', 'host', 'attached-guard', 'lifecycle', 'bootstrap', 'cli-provider'])
const releaseNames = freeze([
  'BOOTSTRAP.md', 'claim-ledger.mjs', 'compose-attached-guard.mjs', 'compose-backend.mjs',
  'compose-composition.mjs', 'compose-custody.mjs', 'compose-entry.mjs',
  'compose-handoff.mjs', 'compose-host.mjs', 'compose-identity.mjs', 'compose-inventory.mjs',
  'compose-isolation.mjs', 'compose-lifecycle.mjs', 'compose/home.json', 'storage.mjs'
])
const bootstrapNames = freeze(['bootstrap-import.mjs', 'bootstrap-profile.mjs'])
const fixedAssembly = freeze({
  loader: 'D69D65357EAFE0754B2B465454060F3E6B342C1C1005A14731E60C0133902B12',
  historicalLoader: '1106E600DF90FCF3717CF28040E71BA1843792EC1C50310539BCB4B2574D083F',
  selector: '581D0FEFE1903D00D3C9DA42F24E1BAA1586D8888071C3D27CB999B3BD4E8C75',
  cli: 'D1D8F6A17C0F5C0C3F28A25F075CD06BCF7CD7D13C7B50FB09F60C3A348F5447',
  command: 'EE002FB8E778FF9EEB99D4DCB5EF0CE03E484EF51CD7EC252A06811A711110AD',
  mediation: '3047534AAE7CE1ED9DBFCEF024D1FBF5EE57216F2BF0EDC59262D55430092202',
  operator: '83B2AE4530982D9BE4B145169FD5F68B5F9A3B54647250A15A0A941799987F2D',
  access: '9D77922E26DB7D5225CE7D424C689FA8A47A88DA7CE58DC0499E3D567C080E87',
  goProvider: '63466546700DECCDD3A8D41B0FC915AAF2DF90703ACEAB4C89107E1CCADBB18C',
  entryPath: 'E54D5B97F47404C0995066D5A14BD9D5B869C071C42B719ED0C4EB3AD5E12AA5',
  commandPath: '3A86B793D28FC08BF4DAE2027C54C7F3B6928497322EEFCAD1B57F1AF87119DC',
  pathFixtures: 'ABF99DD12E6C7A3A1F5F054800F20BC21CADDDDE27EEBB02FCFF4C31260EE602',
  pipeline: '91501895F0AFD04FD65ADB7AAD6465446E3455E577A36B4E5DAC15F6088C8F25'
})
const fixedBoundary = '75F3E7A0693DE74995065CC272FFA2EB23A863064C8D2BDBE846B9836404A1F6'
const fixedFleet = 'A62E07267C39D7D3DFE9DF9EAA68759CC0B739D7A3E1525F514412B9B597D398'
const selectedWiring = '9E8AD67E73CBA02AB4A08045A4C00C6939065F4AC09CDC4805FA67CF1DDB5972'
const selectedAssertion = '5005F72BFAFC8F21217ABC266733EBFDFCF43713DE46812950AE39CB88B08875'
const offlineInputDigest = 'C7DBECE68BE42BE03FC0B9F1554B1937939B75C713BECD48CCD417DB89CD2D58'
const fixturePins = freeze({
  [inventoryFixture]: 'B558C5F3C7321C812164528E584656BA0B1F0552815DCC2A4C4D1C27ABFD116F',
  [hostFixture]: '74F301FAC973B2BC3077E3C5E74292CB5552E882686D2F2B85A5DE2C8B78D3E0',
  [attachedFixture]: '5A5DC08223DD52BE11F47FC3D0DD031CE4F1A5AD77478B3B522172A4E67E46C5',
  [lifecycleFixture]: '1E989A614D8E6B54B4533CD01D9E8FB781E5EECAF1775B28E758C6A7BFC85A8E',
  [bootstrapFixture]: '5DFD346240FF14C3040317A2D020F53EC334D8A95FF63A6453FE2146446FE0D4'
})
const hash = bytes => createHash('sha256').update(bytes).digest('hex').toUpperCase()
const sha = value => hash(JSON.stringify(value))
const pin = value => typeof value === 'string' && /^[A-F0-9]{64}$/.test(value) && !/^0+$/.test(value)
const sameNames = (actual, expected) => actual.length === expected.length &&
  actual.every((value, index) => value === expected[index])
const runtime = process.versions.node
const readAborted = Object.getOwnPropertyDescriptor(AbortSignal.prototype, 'aborted').get
const promiseThen = Promise.prototype.then
const used = new WeakSet()
const forbidden = new Set(['__proto__', 'constructor', 'prototype'])
const maxBytes = 32 * 1024 * 1024

function requireTrue(condition) {
  if (condition !== true) throw Error('held')
}

function field(object, key) {
  const descriptor = Object.getOwnPropertyDescriptor(object, key)
  requireTrue(descriptor?.enumerable === true && Object.hasOwn(descriptor, 'value') && !isProxy(descriptor.value))
  return descriptor.value
}

function record(input, names) {
  requireTrue(input !== null && typeof input === 'object' && !isProxy(input) &&
    Object.getPrototypeOf(input) === Object.prototype && Object.isFrozen(input) &&
    Reflect.ownKeys(input).length === names.length)
  return Object.fromEntries(names.map(name => [name, field(input, name)]))
}

function list(input, limit) {
  requireTrue(Array.isArray(input) && !isProxy(input) && Object.getPrototypeOf(input) === Array.prototype &&
    Object.isFrozen(input) && input.length <= limit && Reflect.ownKeys(input).length === input.length + 1)
  return Array.from({length: input.length}, (_, index) => field(input, String(index)))
}

// Check every descriptor before hashing JSON. Never invoke a supplied accessor
// or a foreign serialization method.
function immutable(value, depth = 0) {
  requireTrue(depth <= 8 && !isProxy(value))
  if (value === null || typeof value === 'boolean' || Number.isSafeInteger(value)) return
  if (typeof value === 'string') {
    requireTrue(value.length <= 512)
    return
  }
  if (Array.isArray(value)) {
    for (const child of list(value, 32)) immutable(child, depth + 1)
    return
  }
  requireTrue(value !== null && typeof value === 'object' && Object.isFrozen(value) &&
    Object.getPrototypeOf(value) === Object.prototype)
  const names = Reflect.ownKeys(value)
  requireTrue(names.length <= 40 && names.every(name => typeof name === 'string' && /^[A-Za-z][A-Za-z0-9_-]*$/.test(name) &&
    !forbidden.has(name)))
  for (const name of names) immutable(field(value, name), depth + 1)
}

function fixtures(assembly) {
  const path5 = freeze({
    entry: freeze({fixtureDigest: assembly.entryPath, loaderDigest: assembly.loader, count: 9}),
    command: freeze({fixtureDigest: assembly.commandPath, loaderDigest: assembly.loader, count: 6}),
    historical: freeze({fixtureDigest: assembly.entryPath, loaderDigest: assembly.historicalLoader, count: 1})
  })
  return freeze({
    inventory: freeze({digest: fixturePins[inventoryFixture], roots: freeze([inventoryFixture])}),
    entry: freeze({
      digest: sha(path5), roots: freeze([entryFixture, commandFixture, historicalName]), path5
    }),
    host: freeze({digest: fixturePins[hostFixture], roots: freeze([hostFixture])}),
    'attached-guard': freeze({digest: fixturePins[attachedFixture], roots: freeze([attachedFixture])}),
    lifecycle: freeze({digest: fixturePins[lifecycleFixture], roots: freeze([lifecycleFixture])}),
    bootstrap: freeze({digest: fixturePins[bootstrapFixture], roots: freeze([bootstrapFixture])}),
    'cli-provider': freeze({digest: assembly.joinedFixture})
  })
}

function readPlan(value) {
  immutable(value)
  const plan = record(value, ['version', 'baseline', 'manifestDigest', 'closureDigest', 'assembly', 'runtimes'])
  const assembly = freeze(record(plan.assembly, [...Object.keys(fixedAssembly), 'wiring', 'joinedFixture', 'fleet', 'boundary']))
  requireTrue(plan.version === 1 && plan.baseline === baseline && plan.manifestDigest === manifestPin &&
    plan.closureDigest === closurePin && Object.keys(fixedAssembly).every(name => assembly[name] === fixedAssembly[name]) &&
    assembly.fleet === fixedFleet && assembly.boundary === fixedBoundary)
  const registered = fixtures(assembly)
  const groups = list(plan.runtimes, runtimeNames.length).map((raw, index) => {
    const group = record(raw, ['runtime', 'binary', 'joinRequest', 'checks'])
    requireTrue(group.runtime === runtimeNames[index] && group.binary === runtimePins[group.runtime] && pin(group.joinRequest))
    const checks = list(group.checks, suites.length).map(value => record(value, ['check', 'fixtureDigest']))
    requireTrue(sameNames(checks.map(spec => spec.check), suites) &&
      checks.every(spec => spec.fixtureDigest === registered[spec.check].digest))
    return {...group, checks}
  })
  requireTrue(groups.length === runtimeNames.length)
  return {assembly, groups, registered, planDigest: sha(value)}
}

function localName(value) {
  return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._/-]{0,95}$/.test(value) &&
    value.split('/').every(part => part && part !== '.' && part !== '..')
}

function sourceBundle(registry, assembly) {
  const source = record(registry.source, ['baseline', 'files', 'bootstrap'])
  const expected = record(registry.expected, ['baseline', 'entries', 'bootstrap', 'manifestDigest', 'closureDigest'])
  requireTrue(source.baseline === baseline && expected.baseline === baseline &&
    expected.manifestDigest === manifestPin && expected.closureDigest === closurePin)
  const members = new Map()
  let remaining = maxBytes
  function match(body, pins, names) {
    const files = list(body, 96)
    const pinned = list(pins, 96)
    requireTrue(files.length === pinned.length && (!names || files.length === names.length))
    let previous = ''
    return files.map((raw, index) => {
      const file = record(raw, ['name', 'base64'])
      const reviewed = record(pinned[index], ['name', 'sha256'])
      requireTrue(localName(file.name) && file.name > previous && file.name === reviewed.name &&
        (!names || file.name === names[index]) && pin(reviewed.sha256) && !members.has(file.name) &&
        typeof file.base64 === 'string' && file.base64.length > 0 && file.base64.length % 4 === 0 &&
        file.base64.length <= 4 * Math.ceil(remaining / 3))
      const bytes = Buffer.from(file.base64, 'base64')
      requireTrue(bytes.length <= remaining && bytes.toString('base64') === file.base64 && hash(bytes) === reviewed.sha256)
      remaining -= bytes.length
      previous = file.name
      const value = freeze({name: file.name, sha256: reviewed.sha256, base64: file.base64})
      members.set(file.name, value)
      return value
    })
  }
  const main = match(source.files, expected.entries, releaseNames)
  match(source.bootstrap, expected.bootstrap, bootstrapNames)
  match(registry.modules, registry.modulePins)
  const observedManifest = main.map(row => row.sha256.toLowerCase() + '  ' + row.name + '\n').join('')
  requireTrue(hash(observedManifest) === manifestPin)
  const required = {
    'bootstrap-import.mjs': assembly.loader,
    'bootstrap-profile.mjs': assembly.selector,
    [historicalName]: assembly.historicalLoader,
    [historicalSelector]: assembly.selector,
    [runnerName]: 'D0937C8353ACD47717D15EECC4C6B6E4350435189E9C890367F6EB76E6AD90AB',
    [pipelineName]: assembly.pipeline,
    [wiringName]: assembly.wiring,
    [assertionName]: assembly.joinedFixture,
    [boundaryName]: assembly.boundary,
    [fleetName]: assembly.fleet,
    [accessName]: assembly.access,
    'compose-cli.mjs': assembly.cli,
    'compose-command.mjs': assembly.command,
    'compose-operator.mjs': assembly.operator,
    'compose-go-provider.mjs': assembly.goProvider,
    'compose-mediation.mjs': assembly.mediation,
    [entryFixture]: assembly.entryPath,
    [commandFixture]: assembly.commandPath,
    [pathFixtures]: assembly.pathFixtures,
    'compose-start-evidence.mjs': '2E4D4B0130E7A9F933B87D1D29FBCC4FC7035C7C6558B856E115376AD437A877',
    'compose-transport.mjs': '1384A1C763967D3666B778284C3242250595658099C9ECC92CA2752D99F1EC8C',
    'compose-fixtures.mjs': 'DB621DF37FB85A7CE6DA70E6141F5C155FD7486A666EB6942EAC20C3F8F2106E',
    'compose-path-fixtures.mjs': '3747F70A41DA9E29430E3993DA66154D0CA1CF6E26976F5597268FC5AAE7E50C',
    'compose-mediation-fixtures.mjs': '224564ADB4C8D8C2C56E5A2F77EBD7C02C172416F29A403CF327F0F63C78B3F7',
    'queue.mjs': '2EC7D5D9545A06D676B222B2C4C768841B07D9C2F3F40D9F48A9EF84192A28A5',
    ...fixturePins
  }
  for (const [name, expectedPin] of Object.entries(required)) requireTrue(members.get(name)?.sha256 === expectedPin)
  const files = freeze([...members.values()].sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
  const artifacts = freeze({
    wiring: members.get(wiringName).base64, joinedFixture: members.get(assertionName).base64,
    access: members.get(accessName).base64, fleet: members.get(fleetName).base64,
    boundary: members.get(boundaryName).base64
  })
  return {files, artifacts, modulesDigest: sha(files.map(({name, sha256}) => [name, sha256]))}
}

function retainedBindings(raw, group, planDigest, proofDigest, allowLive = false) {
  const records = list(raw, suites.length)
  requireTrue(records.length === suites.length)
  return records.map((entry, index) => {
    const {check, fixtureDigest} = group.checks[index]
    if (allowLive && entry !== null && typeof entry === 'object' && Object.hasOwn(entry, 'mode')) {
      const live = record(entry, ['mode', 'check', 'fixtureDigest'])
      requireTrue(check !== 'cli-provider' && live.mode === 'live' && live.check === check &&
        live.fixtureDigest === fixtureDigest)
      return null
    }
    const {result, resultPin} = record(entry, ['result', 'resultPin'])
    immutable(result)
    requireTrue(result !== null && typeof result === 'object' && result.planDigest === planDigest &&
      result.proofDigest === proofDigest && result.runtime === group.runtime && result.binary === group.binary &&
      result.check === check && result.fixtureDigest === fixtureDigest && pin(resultPin) &&
      sha(result) === resultPin)
    return freeze({
      runtime: group.runtime, binary: group.binary, check, fixtureDigest, run: null, retained: result, resultPin
    })
  })
}

function awaitOrdinary(value) {
  if (!isPromise(value)) return {value}
  requireTrue(Object.getPrototypeOf(value) === Promise.prototype && !Object.hasOwn(value, 'constructor'))
  return new Promise((resolve, reject) => {
    Reflect.apply(promiseThen, value, [result => resolve({value: result}), reject])
  })
}

// The protected issuer retains acceptedPlan by identity and authorizes the
// exact proof, source bundle, current binary, both retained sets and loader.
// current and prior cover their seven suites in plan order. A retained item
// carries its original {result, resultPin}. Only a current non-CLI suite can
// instead carry an explicit {mode:'live', check, fixtureDigest} authorization.
// retain(scope) is a synchronous fresh custody check. load(request) resolves
// only the pinned roots in scope.files and returns {request, callable} with
// the exact request identity. For suite requests it binds the reviewed
// in-process test harness without running tests during resolution. It keeps
// the historical roots isolated from the positive Entry and Command graph.
// No path lookup, execution fallback, or approval is supplied here.
export async function runComposeAggregate(verifiedPlan, approvedChecks) {
  let code = 'unaccepted-plan'
  try {
    requireTrue(arguments.length === 2)
    const registry = record(approvedChecks, [
      'acceptedPlan', 'planDigest', 'runtime', 'binary', 'proof', 'proofDigest', 'source',
      'expected', 'modules', 'modulePins', 'current', 'prior', 'signal', 'retain', 'load'
    ])
    requireTrue(registry.acceptedPlan === verifiedPlan && typeof registry.retain === 'function' &&
      typeof registry.load === 'function')
    code = 'joined-fixture-unapproved'
    immutable(verifiedPlan)
    const selected = field(verifiedPlan, 'assembly')
    requireTrue(selected.joinedFixture === selectedAssertion && selected.wiring === selectedWiring)
    code = 'unaccepted-plan'
    const plan = readPlan(verifiedPlan)
    requireTrue(registry.planDigest === plan.planDigest)
    code = 'runtime-unavailable'
    requireTrue(Object.hasOwn(runtimePins, runtime) && registry.runtime === runtime &&
      registry.binary === runtimePins[runtime] && process.permission?.has('child') === false &&
      process.permission?.has('worker') === false)
    const current = plan.groups.find(group => group.runtime === runtime)
    const other = plan.groups.find(group => group.runtime !== runtime)
    code = 'proof-mismatch'
    const proof = record(registry.proof, [
      'version', 'planDigest', 'manifestDigest', 'closureDigest', 'assemblyDigest', 'evidenceDigest'
    ])
    requireTrue(proof.version === 1 && proof.planDigest === plan.planDigest && proof.manifestDigest === manifestPin &&
      proof.closureDigest === closurePin && proof.assemblyDigest === sha(plan.assembly) &&
      proof.evidenceDigest === offlineInputDigest && registry.proofDigest === sha(registry.proof))
    code = 'prior-result-mismatch'
    const prior = retainedBindings(registry.prior, other, plan.planDigest, registry.proofDigest)
    code = 'current-result-mismatch'
    const retainedCurrent = retainedBindings(registry.current, current, plan.planDigest, registry.proofDigest, true)
    code = 'source-pin-mismatch'
    const {files, artifacts, modulesDigest} = sourceBundle(registry, plan.assembly)
    const scope = freeze({
      acceptedPlan: verifiedPlan, proof: registry.proof, planDigest: plan.planDigest, proofDigest: registry.proofDigest,
      runtime, binary: registry.binary, files, modulesDigest, currentResults: registry.current,
      prior: registry.prior, signal: registry.signal
    })
    let active = true
    function retain() {
      requireTrue(active && Reflect.apply(readAborted, registry.signal, []) === false)
      const accepted = Reflect.apply(registry.retain, undefined, [scope])
      if (isPromise(accepted)) {
        const response = awaitOrdinary(accepted)
        Reflect.apply(promiseThen, response, [undefined, () => undefined])
        throw Error('held')
      }
      requireTrue(accepted === true && Reflect.apply(readAborted, registry.signal, []) === false)
    }
    async function guarded(fn, args) {
      retain()
      const {value} = await awaitOrdinary(Reflect.apply(fn, undefined, args))
      retain()
      return {value}
    }
    async function resolve(request) {
      const {value} = await guarded(registry.load, [request])
      const binding = record(value, ['request', 'callable'])
      requireTrue(binding.request === request && typeof binding.callable === 'function')
      return {callable: binding.callable}
    }
    function importExport(name, exportName) {
      return resolve(freeze({scope, kind: 'export', roots: freeze([name]), exportName}))
    }

    code = 'custody-unavailable'
    requireTrue(!used.has(verifiedPlan))
    used.add(verifiedPlan)
    try {
      retain()
      code = 'pipeline-load-held'
      const {callable: verify} = await importExport(pipelineName, 'verifyComposePipeline')
      const {value: comparison} = await guarded(verify, [registry.source, registry.expected])
      code = 'static-candidate-mismatch'
      const checked = record(comparison, ['state', 'executable', 'candidate', 'discrepancies'])
      requireTrue(checked.state === 'matched' && checked.executable === false &&
        Object.isFrozen(checked.candidate) && field(checked.candidate, 'manifestDigest') === manifestPin &&
        field(checked.candidate, 'closureDigest') === closurePin && list(checked.discrepancies, 0).length === 0)

      code = 'suite-binding-held'
      const own = []
      for (const [index, {check, fixtureDigest}] of current.checks.entries()) {
        const retained = retainedCurrent[index]
        if (retained) {
          own.push(retained)
          continue
        }
        const recipe = plan.registered[check]
        const {callable: callback} = await resolve(freeze({
          scope, kind: 'suite', roots: recipe.roots, check, fixtureDigest,
          pathCases: recipe.path5 ?? null
        }))
        let invoked = false
        const run = async context => {
          requireTrue(!invoked)
          invoked = true
          for (const [name, expected] of [
            ['planDigest', plan.planDigest], ['proofDigest', registry.proofDigest],
            ['runtime', runtime], ['binary', registry.binary], ['check', check], ['fixtureDigest', fixtureDigest]
          ]) requireTrue(field(context, name) === expected)
          const {value} = await guarded(callback, [context])
          // Only the original result reaches R4. Never rename cases, fill
          // evidence fields or construct a replacement result for a callback.
          requireTrue(value !== null && typeof value === 'object' && !isProxy(value) &&
            !isPromise(value) && Object.isFrozen(value) && Object.getPrototypeOf(value) === Object.prototype &&
            !('then' in value))
          immutable(value)
          return value
        }
        own.push(freeze({runtime, binary: registry.binary, check, fixtureDigest, run, retained: null, resultPin: null}))
      }
      const bindings = freeze(runtime === runtimeNames[0] ? [...own, ...prior] : [...prior, ...own])
      const runnerRegistry = freeze({
        acceptedPlan: verifiedPlan, planDigest: plan.planDigest, source: registry.source, expected: registry.expected,
        proof: registry.proof, proofDigest: registry.proofDigest, artifacts, bindings
      })
      code = 'runner-load-held'
      const {callable: run} = await importExport(runnerName, 'runOfflinePlan')
      code = 'runner-held'
      const {value: report} = await guarded(run, [verifiedPlan, runnerRegistry])
      requireTrue(report !== null && typeof report === 'object' && !isProxy(report) &&
        Object.isFrozen(report) && ['held', 'confirmed'].includes(field(report, 'state')) &&
        field(report, 'executable') === false && field(report, 'planDigest') === plan.planDigest &&
        field(report, 'proofDigest') === registry.proofDigest)
      return freeze({state: report.state, executable: false, code: null, report})
    } finally {
      active = false
    }
  } catch {
    return freeze({state: 'held', executable: false, code, report: null})
  }
}
